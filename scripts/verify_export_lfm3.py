#!/usr/bin/env python3
"""
verify_export_lfm3.py -- check an .asmbin v5 (LFM3) export against the
checkpoint it was written from, without torch or transformers.

  1. header: magic/version, geometry against config.json, layer masks, the
     layer-table types, 64-byte alignment of every section, file_size
  2. tensors, byte for byte: every Q8_0 matrix is re-quantized from the
     checkpoint with the exporter's own row-split quantizer and compared with
     the bytes in the file (one row block at a time, so the 3.4 GB checkpoint
     needs no more RAM than one block), the fp32 norms are compared exactly,
     and the short-conv taps are compared after the [dim][1][k] -> tap-major
     [k][dim] transposition (an exact check: no tolerance is involved)
  3. semantics: the NumPy reference of scripts/lfm3_ref.py runs the file and
     the checkpoint quantized the same way in memory, so operand order, the
     per-layer-type RoPE tables, the sliding mask, the conv tap order and the
     sandwich norms are compared without any quantization noise; the
     quantization error against the float checkpoint is reported separately
  4. the incremental path (KV cache + conv window) must reproduce the full
     forward of the same file token by token

Step 3 loads every matrix of the checkpoint in float32, so on the real
LFM3-1.7B it needs several GB of RAM. --no-parity keeps only the exact byte
checks, which stream one row block at a time.

Usage:
  verify_export_lfm3.py --model-dir models/LFM3-1.7B --asmbin models/lfm3-1.7b-q8_0.asmbin
Exit status 2 if any check fails.
"""

import argparse
import mmap
import struct
import sys

import numpy as np

import export_weights as ex
import lfm3_ref as ref

COS_MIN = 0.9999       # file against the checkpoint quantized the same way (no noise)
MAX_DIFF = 1e-5        # ... relative to the logits' std: the same operands give the same result
NOISE_COS_MIN = 0.99   # the exported Q8_0 model against the float checkpoint
NOISE_REL_MAX = 0.25   # RMS(logit error) / std(logits) of that quantization
INCR_MAX = 1e-3        # incremental vs prefill, relative to logit std

fails = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}{(': ' + detail) if detail and not ok else ''}")
    if not ok:
        fails.append(name)


def quantize_like_file(w, scale_dtype):
    """The checkpoint weights as the file stores them: every Q8_0 matrix
    quantized and dequantized again, fp32 tensors (norms, conv taps) as they are."""
    def q(m, key):
        if m is None or key == "conv_w" or m.ndim != 2 or m.shape[1] % 32:
            return m
        raw = ex.quantize_matrix_q8_0_row_split(m, scale_dtype=scale_dtype)
        return ref.dequantize_q8_0_rows(raw, m.shape[0], m.shape[1], scale_dtype)

    out = {"embed": q(w["embed"], "embed"), "final_norm": w["final_norm"],
           "lm_head": q(w["lm_head"], "lm_head"), "layers": []}
    for wl in w["layers"]:
        out["layers"].append({k: (q(v, k) if isinstance(v, np.ndarray) else v) for k, v in wl.items()})
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--model-dir", required=True)
    ap.add_argument("--asmbin", required=True)
    ap.add_argument("--ids", default="",
                    help="comma-separated prompt token ids (default: a fixed small prompt inside vocab_size)")
    ap.add_argument("--no-parity", action="store_true",
                    help="only the header and byte-exact tensor checks (bounded RAM)")
    a = ap.parse_args()

    cfg = ref.config_of(a.model_dir)
    f = ref.read_asmbin(a.asmbin)
    h = f["header"]
    c = f["cfg"]

    with open(a.asmbin, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as data:
        # 1. Header and geometry
        check("magic and version", data[:4] == ex.MAGIC and h["version"] == ex.VERSION_V5,
              f"magic={data[:4]!r} version={h['version']}")
        geom = (c["dim"], c["hidden_dim"], c["n_layers"], c["n_heads"], c["n_kv_heads"], c["head_dim"],
                c["vocab_size"])
        want = (cfg["dim"], cfg["hidden_dim"], cfg["n_layers"], cfg["n_heads"], cfg["n_kv_heads"],
                cfg["head_dim"], cfg["vocab_size"])
        check("geometry matches config.json", geom == want, f"{geom} != {want}")
        check("layer types match config.json", c["layer_types"] == cfg["layer_types"])
        check("layer-type masks",
              h["conv_mask"] == sum(1 << l for l, t in enumerate(cfg["layer_types"]) if t == "conv")
              and h["sliding_mask"] == sum(1 << l for l, t in enumerate(cfg["layer_types"])
                                           if t == "sliding_attention"))
        check("conv kernel and window", c["conv_k"] == cfg["conv_k"]
              and c["sliding_window"] == cfg["sliding_window"], f"{c['conv_k']}/{c['sliding_window']}")
        check("sandwich norm flag", c["sandwich"] == cfg["sandwich"])
        check("RoPE bases", (cfg["rope_full"] is None or c["rope_full"] == cfg["rope_full"])
              and (cfg["rope_slide"] is None or c["rope_slide"] == cfg["rope_slide"]))
        aligned = all(h[k] % 64 == 0 for k in ("off_tokenizer", "off_embed", "off_layers", "off_layer_table",
                                               "off_final_norm")) and (h["off_lm_head"] % 64 == 0)
        check("sections are 64-byte aligned", aligned, str(h))
        check("file_size matches the file", h["file_size"] == len(data), f"{h['file_size']} != {len(data)}")

        # 2. Tensors, byte for byte
        ck = ex.Checkpoint(a.model_dir)
        dim, hidden_dim = cfg["dim"], cfg["hidden_dim"]
        hd, H, KV = cfg["head_dim"], cfg["n_heads"], cfg["n_kv_heads"]
        q_dim, kv_dim = H * hd, KV * hd
        scale = h["scale_dtype"]

        def check_q8(label, name, rows, K, off):
            """Re-quantize one tensor block by block and compare the file bytes.

            Returns the byte offset of the first difference, or None."""
            step = max(1, ex.CHUNK_ELEMS // K)
            pos = off
            for r0 in range(0, rows, step):
                m = ck.read_rows_f32(name, r0, min(r0 + step, rows))
                want = ex.quantize_matrix_q8_0_row_split(m, scale_dtype=scale)
                del m
                have = data[pos:pos + len(want)]
                if have != want:
                    i = next(i for i in range(len(want)) if have[i] != want[i])
                    check(f"{label}: {name}", False, f"byte {pos + i} differs")
                    return pos + i
                pos += len(want)
            check(f"{label}: {name}", True)
            return None

        def slot_bytes(label, off, specs, K):
            pos = off
            for name, rows in specs:
                check_q8(label, name, rows, K, pos)
                pos += rows * (K + (K // 32) * (2 if scale == "fp16" else 4))

        def check_f32(label, name, shape, off):
            raw = ck.read_f32(name).astype("<f4").tobytes()
            check(f"{label}: {name}", data[off:off + len(raw)] == raw)
            if len(raw) != 4 * int(np.prod(shape, dtype=np.int64)):
                check(f"{label}: {name} size", False, f"{len(raw)} bytes for {shape}")

        try:
            check_q8("embedding", "model.embed_tokens.weight", cfg["vocab_size"], dim, h["off_embed"])
            for l, kind in enumerate(cfg["layer_types"]):
                base = h["off_layer_table"] + l * ex.DESC_STRIDE
                ltype, qtypes = struct.unpack_from("<II", data, base)
                s = struct.unpack_from("<16Q", data, base + 8)
                p = f"model.layers.{l}."
                exp_type = (ex.LAYER_TYPE_SHORT_CONV if kind == "conv" else
                            ex.LAYER_TYPE_SLIDING_ATTN if kind == "sliding_attention" else ex.LAYER_TYPE_FULL_ATTN)
                check(f"layer {l} type", ltype == exp_type, f"{ltype} != {exp_type}")
                check(f"layer {l} qtypes", qtypes == 0, f"{qtypes}")
                check_f32(f"layer {l}", p + "operator_norm.weight", (dim,), s[0])
                check_f32(f"layer {l}", p + "ffn_norm.weight", (dim,), s[9])
                if cfg["sandwich"]:
                    check_f32(f"layer {l}", p + "post_operator_norm.weight", (dim,), s[1])
                    check_f32(f"layer {l}", p + "post_ffn_norm.weight", (dim,), s[10])
                if kind == "conv":
                    slot_bytes(f"layer {l} in_proj", s[2], [(p + "conv.in_proj.weight", 3 * dim)], dim)
                    slot_bytes(f"layer {l} out_proj", s[3], [(p + "conv.out_proj.weight", dim)], dim)
                    cw = ck.read_f32(p + "conv.conv.weight")
                    if cw.shape != (dim, 1, cfg["conv_k"]):
                        check(f"layer {l} conv taps shape", False, str(cw.shape))
                    else:
                        taps = np.ascontiguousarray(cw[:, 0, :].T).astype("<f4").tobytes()
                        check(f"layer {l} conv taps", data[s[6]:s[6] + len(taps)] == taps)
                else:
                    slot_bytes(f"layer {l} qkv", s[2], [(p + "self_attn.q_proj.weight", q_dim),
                                                        (p + "self_attn.k_proj.weight", kv_dim),
                                                        (p + "self_attn.v_proj.weight", kv_dim)], dim)
                    slot_bytes(f"layer {l} o_proj", s[3], [(p + "self_attn.o_proj.weight", dim)], q_dim)
                    slot_bytes(f"layer {l} gate_proj", s[6], [(p + "self_attn.gate_proj.weight", H)], dim)
                    check_f32(f"layer {l}", p + "self_attn.q_norm.weight", (hd,), s[7])
                    check_f32(f"layer {l}", p + "self_attn.k_norm.weight", (hd,), s[8])
                slot_bytes(f"layer {l} w1|w3", s[4], [(p + "feed_forward.w1.weight", hidden_dim),
                                                      (p + "feed_forward.w3.weight", hidden_dim)], dim)
                slot_bytes(f"layer {l} w2", s[5], [(p + "feed_forward.w2.weight", dim)], hidden_dim)
            check_f32("final", "model.embedding_norm.weight", (dim,), h["off_final_norm"])
            if cfg["tied"]:
                check("tied lm_head", h["off_lm_head"] == 0)
            else:
                slot_bytes("lm_head", h["off_lm_head"], [("lm_head.weight", cfg["vocab_size"])], dim)

            # 3. Semantics: the checkpoint quantized the way the file stores it must
            # reproduce the file's own forward exactly; quantization noise against
            # the float checkpoint is reported separately.
            if a.no_parity:
                print("     parity skipped (--no-parity)")
            else:
                w_src = ref.weights_from_checkpoint(a.model_dir, cfg)
                if a.ids:
                    ids = [int(t) for t in a.ids.split(",") if t != ""]
                else:
                    ids = [1, 2, 3, 271, 7, 11, 13, 17, 19, 23]
                ids = [t % cfg["vocab_size"] for t in ids]
                logits_src = ref.forward(cfg, w_src, ids)
                logits_q = ref.forward(c, f["weights"], ids)
                logits_qdq = ref.forward(cfg, quantize_like_file(w_src, scale), ids)
                del w_src
                diff = logits_qdq - logits_q
                std = float(np.std(logits_src))
                cos = float(np.sum(logits_qdq * logits_q) /
                            np.sqrt(np.sum(logits_qdq ** 2) * np.sum(logits_q ** 2)))
                print(f"     logits: std={std:.4f} max|file-q|={float(np.max(np.abs(diff))):.3e} "
                      f"cos={cos:.6f}")
                check("logits match the checkpoint quantized the same way",
                      cos >= COS_MIN and float(np.max(np.abs(diff))) <= MAX_DIFF * max(std, 1.0),
                      f"cos={cos:.6f} max|diff|={float(np.max(np.abs(diff))):.3e}")
                noise = logits_src - logits_q
                noise_rms = float(np.sqrt(np.mean(noise * noise)))
                noise_cos = float(np.sum(logits_src * logits_q) /
                                  np.sqrt(np.sum(logits_src ** 2) * np.sum(logits_q ** 2)))
                print(f"     quantization: rms_err={noise_rms:.4f} "
                      f"({100 * noise_rms / max(std, 1e-9):.1f}% of std) cos={noise_cos:.6f}")
                check("Q8_0 stays close to the float checkpoint",
                      noise_cos >= NOISE_COS_MIN and noise_rms <= NOISE_REL_MAX * max(std, 1e-9),
                      f"rms={noise_rms:.4f} cos={noise_cos:.6f}")

                # 4. Incremental path against the prefill of the same file
                st = ref.State(c)
                inc = np.stack([ref.step(c, f["weights"], st, t) for t in ids])
                idiff = float(np.max(np.abs(inc - logits_q)))
                check("incremental equals prefill", idiff <= INCR_MAX * max(std, 1.0),
                      f"max|diff|={idiff:.3e}")
        finally:
            ck.close()

        # 5. Tokenizer ids the loader will read
        t = f["tokenizer"]
        check("token ids inside vocab_size", 0 < t["argmax_limit"] <= cfg["vocab_size"],
              f"argmax_limit={t['argmax_limit']} vocab={cfg['vocab_size']}")
        check("chat ids present", t["im_start"] > 0 and t["im_end"] > 0 and t["user"] > 0
              and t["assistant"] > 0 and t["nl"] > 0 and t["nl2"] > 0, str(t))

    if fails:
        print(f"\n{len(fails)} check(s) failed")
        return 2
    print("\nAll checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
