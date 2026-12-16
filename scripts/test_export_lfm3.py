#!/usr/bin/env python3
"""
test_export_lfm3.py -- scripts/export_weights.py and scripts/lfm3_ref.py on
fabricated LFM3 checkpoints (scripts/make_synth_hf.py --arch lfm3), no real
weights and no torch needed:

  1. export of the tiny model, then verify_export_lfm3.py: every Q8_0 matrix
     byte for byte, every fp32 norm and conv-tap block exactly, the logits of
     the file against the checkpoint quantized the same way (they must be
     identical, so a misordered operand cannot hide), and the incremental path
     against the prefill
  2. header contents: version 5, the conv/sliding masks of the layer-type
     pattern, conv_L_cache, sliding_window, one RoPE base and rotated width per
     attention type, the per-head-gate and sandwich flags, and a descriptor
     type per layer
  3. determinism (two exports are byte-identical), sharded checkpoints
     (3 shards export the same file as a single model.safetensors), the
     verifier's --no-parity mode, and a flipped byte in a Q8_0 matrix, in the
     conv taps or in a norm, which the verifier must reject
  4. --scale-dtype fp32, and an untied lm_head written after the final norm
  5. the primitives: the depthwise causal conv against explicit loops, the
     attention (RoPE, GQA repeat, sliding mask, per-head gate) against an
     independent loop implementation, and the zero-tail partial RoPE
  6. refusals with exit status 2: conv_bias, an unknown or missing layer type,
     a dimension that is not a multiple of 32, partial_rotary_factor outside
     (0, 1], a sliding layer without sliding_window, a conv layer without
     conv_L_cache, a non-default rope type, a tie_word_embeddings=false config
     without lm_head.weight, and the Q4_0 / imatrix options v5 does not write
  7. the reader refuses a truncated file and a descriptor that disagrees with
     the layer-type masks

Usage: test_export_lfm3.py --work DIR
"""

import argparse
import copy
import json
import os
import shutil
import struct
import subprocess
import sys

import numpy as np

import export_weights as ex
import lfm3_ref as ref

HERE = os.path.dirname(os.path.abspath(__file__))
EXPORT = os.path.join(HERE, "export_weights.py")
MAKE = os.path.join(HERE, "make_synth_hf.py")
VERIFY = os.path.join(HERE, "verify_export_lfm3.py")
ROOT = os.path.dirname(HERE)

fails = []


def run(cmd):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT)


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}{(': ' + detail) if detail and not ok else ''}")
    if not ok:
        fails.append(name)


def make(d, *args):
    shutil.rmtree(d, ignore_errors=True)
    r = run([sys.executable, MAKE, "--out", d, *args])
    if r.returncode:
        sys.exit(f"make_synth_hf failed: {r.stderr.decode()}")


def export(d, out, *extra):
    if os.path.exists(out):
        os.remove(out)
    return run([sys.executable, EXPORT, "--model-dir", d, "--out", out, *extra])


def load_cfg(d):
    with open(os.path.join(d, "config.json"), "r") as f:
        return json.load(f)


def write_cfg(d, cfg):
    """A config-only directory: the v5 refusals happen before any tensor is read."""
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "config.json"), "w") as f:
        json.dump(cfg, f)


def clone_with_cfg(src, dst, **changes):
    """A full copy of a checkpoint with config.json fields replaced."""
    shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(src, dst)
    cfg = load_cfg(dst)
    cfg.update(changes)
    with open(os.path.join(dst, "config.json"), "w") as f:
        json.dump(cfg, f)
    return cfg


def expect_refusal(name, d, needle, *extra):
    r = export(d, os.path.join(WORK, "refused.asmbin"), *extra)
    msg = (r.stdout + r.stderr).decode(errors="replace")
    check(name, r.returncode == 2 and needle in msg, f"exit={r.returncode} msg={msg.strip()[-300:]}")


def conv_reference(c, wl, x):
    """short_conv with the depthwise convolution written as explicit loops."""
    T, dim, k = x.shape[0], c["dim"], c["conv_k"]
    bcx = x @ wl["in_proj"].T
    b, cc, xx = bcx[:, :dim], bcx[:, dim:2 * dim], bcx[:, 2 * dim:]
    h = b * xx
    out = np.zeros_like(h)
    for t in range(T):
        for ch in range(dim):
            s = np.float32(0.0)
            for j in range(k):
                i = t - (k - 1) + j
                if i >= 0:
                    s += wl["conv_w"][j, ch] * h[i, ch]
            out[t, ch] = s
    return (cc * out) @ wl["out_proj"].T


def attention_reference(c, wl, x, positions, window=0):
    """Attention with explicit loops: per-head RMSNorm, pair-wise RoPE on the
    rotated prefix only, GQA head mapping, the sliding mask and the output gate."""
    T, H, KV, hd = x.shape[0], c["n_heads"], c["n_kv_heads"], c["head_dim"]
    eps = np.float32(c["eps"])

    def norm(a, w):
        a = a.reshape(T, -1, hd)
        out = np.empty_like(a)
        for t in range(T):
            for h in range(a.shape[1]):
                z = a[t, h]
                out[t, h] = w * z / np.sqrt(np.mean(z * z) + eps)
        return out

    q = norm(x @ wl["q"].T, wl["q_norm"])
    k = norm(x @ wl["k"].T, wl["k_norm"])
    v = (x @ wl["v"].T).reshape(T, KV, hd)

    r = c["rope_full"] if wl["type"] == "full_attention" else c["rope_slide"]
    theta, rot = r["theta"], r["rot_dim"]
    half = hd // 2

    def rotate(a):
        out = a.copy()
        for t in range(T):
            for i in range(rot // 2):
                f = float(positions[t]) / (theta ** (2.0 * i / hd))
                cs, sn = np.cos(f), np.sin(f)
                for h in range(a.shape[1]):
                    x1, x2 = a[t, h, i], a[t, h, i + half]
                    out[t, h, i] = x1 * cs - x2 * sn
                    out[t, h, i + half] = x2 * cs + x1 * sn
        return out

    q, k = rotate(q), rotate(k)
    rep = H // KV
    out = np.zeros((T, H * hd), dtype=np.float32)
    gate = 1.0 / (1.0 + np.exp(-(x @ wl["gate"].T)))
    for t in range(T):
        for h in range(H):
            kh = k[t, h // rep]
            lo = 0 if not window else max(0, t - window + 1)
            scores = np.array([float(q[t, h] @ k[s, h // rep]) * hd ** -0.5 for s in range(lo, t + 1)],
                              dtype=np.float32)
            scores -= scores.max()
            w = np.exp(scores)
            w = w / w.sum()
            acc = np.zeros(hd, dtype=np.float32)
            for i, s in enumerate(range(lo, t + 1)):
                acc += w[i] * v[s, h // rep]
            out[t, h * hd:(h + 1) * hd] = acc * gate[t, h]
    return out @ wl["o"].T


WORK = ""


def main():
    global WORK
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--work", required=True)
    a = ap.parse_args()
    WORK = os.path.abspath(a.work)
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)

    model = os.path.join(WORK, "lfm3tiny")
    make(model, "--arch", "lfm3", "--shape", "lfm3tiny", "--dtype", "F32", "--seed", "7")
    cfg = ref.config_of(model)

    # 1. Export and verification
    out = os.path.join(WORK, "lfm3tiny-q8.asmbin")
    r = export(model, out)
    check("export tiny model", r.returncode == 0, (r.stdout + r.stderr).decode()[-400:])
    r = run([sys.executable, VERIFY, "--model-dir", model, "--asmbin", out])
    out_text = (r.stdout + r.stderr).decode(errors="replace")
    check("verify_export_lfm3 passes", r.returncode == 0,
          "\n".join(line for line in out_text.splitlines() if line.startswith("FAIL")) or out_text[-400:])

    f = ref.read_asmbin(out)
    h, c = f["header"], f["cfg"]

    # 2. Header contents
    check("version is 5", h["version"] == ex.VERSION_V5, str(h["version"]))
    conv_mask = sum(1 << l for l, t in enumerate(cfg["layer_types"]) if t == "conv")
    slide_mask = sum(1 << l for l, t in enumerate(cfg["layer_types"]) if t == "sliding_attention")
    check("conv/sliding masks", h["conv_mask"] == conv_mask and h["sliding_mask"] == slide_mask,
          f"{h['conv_mask']:x}/{h['sliding_mask']:x} != {conv_mask:x}/{slide_mask:x}")
    check("layer types round-trip", c["layer_types"] == cfg["layer_types"], str(c["layer_types"]))
    check("conv kernel and window", (c["conv_k"], c["sliding_window"]) == (cfg["conv_k"], cfg["sliding_window"]),
          f"{c['conv_k']}/{c['sliding_window']}")
    check("RoPE per attention type",
          c["rope_full"] == cfg["rope_full"] and c["rope_slide"] == cfg["rope_slide"],
          f"{c['rope_full']} {c['rope_slide']}")
    check("rot_dim is half the head on full attention", c["rope_full"]["rot_dim"] == c["head_dim"] // 2,
          str(c["rope_full"]))
    check("sliding RoPE rotates the whole head", c["rope_slide"]["rot_dim"] == c["head_dim"],
          str(c["rope_slide"]))
    check("flags: tied, QK-norm, fp16 scales",
          h["flags"] == ex.FLAG_TIED_EMB | ex.FLAG_QK_NORM | ex.FLAG_FP16_SCALES, hex(h["flags"]))
    check("flags2: per-head gate and sandwich norms",
          h["flags2"] == ex.FLAG2_PER_HEAD_GATE | ex.FLAG2_SANDWICH_NORM, hex(h["flags2"]))
    check("max_seq_len from --max-seq-len", h["max_seq_len"] == 4096, str(h["max_seq_len"]))
    with open(out, "rb") as fh:
        data = fh.read()
    desc_types = [struct.unpack_from("<I", data, h["off_layer_table"] + l * ex.DESC_STRIDE)[0]
                  for l in range(cfg["n_layers"])]
    want_types = [ex.LAYER_TYPE_SHORT_CONV if t == "conv" else
                  ex.LAYER_TYPE_SLIDING_ATTN if t == "sliding_attention" else ex.LAYER_TYPE_FULL_ATTN
                  for t in cfg["layer_types"]]
    check("descriptor type per layer", desc_types == want_types, f"{desc_types} != {want_types}")
    check("tied model has no lm_head offset", h["off_lm_head"] == 0)
    check("tokenizer section is present", 0 < h["off_tokenizer"] < h["off_embed"]
          and h["off_embed"] < h["off_layers"] < h["off_final_norm"])

    # 3. Determinism, shards, and the verifier's streaming / --no-parity modes
    out2 = os.path.join(WORK, "again.asmbin")
    r = export(model, out2)
    check("export is deterministic", r.returncode == 0 and open(out, "rb").read() == open(out2, "rb").read())
    sharded = os.path.join(WORK, "sharded")
    make(sharded, "--arch", "lfm3", "--shape", "lfm3tiny", "--dtype", "F32", "--seed", "7", "--shards", "3")
    out3 = os.path.join(WORK, "sharded.asmbin")
    r = export(sharded, out3)
    check("3 shards export the same file", r.returncode == 0
          and open(out, "rb").read() == open(out3, "rb").read(), (r.stdout + r.stderr).decode()[-300:])

    r = run([sys.executable, VERIFY, "--model-dir", model, "--asmbin", out, "--no-parity"])
    text = (r.stdout + r.stderr).decode(errors="replace")
    check("verify --no-parity passes on the byte checks", r.returncode == 0,
          "\n".join(line for line in text.splitlines() if line.startswith("FAIL")) or text[-300:])
    check("--no-parity skips the forward", "parity skipped" in text)
    hdr = ref.read_asmbin(out, weights=False)
    check("read_asmbin(weights=False) keeps the header and the descriptor types",
          hdr["weights"] is None and hdr["cfg"]["layer_types"] == cfg["layer_types"]
          and hdr["header"] == h, str(hdr["header"]))

    # A single flipped byte must fail the verifier: one Q8_0 matrix, one fp32 block.
    conv_l = next(l for l, t in enumerate(cfg["layer_types"]) if t == "conv")
    desc = struct.unpack_from("<16Q", data, h["off_layer_table"] + conv_l * ex.DESC_STRIDE + 8)
    for name, off in (("a Q8_0 matrix", desc[2] + 17), ("the conv taps", desc[6] + 5),
                      ("the final norm", h["off_final_norm"] + 3)):
        bad = bytearray(data)
        bad[off] ^= 0x40
        p = os.path.join(WORK, "flipped.asmbin")
        with open(p, "wb") as fh:
            fh.write(bad)
        r = run([sys.executable, VERIFY, "--model-dir", model, "--asmbin", p, "--no-parity"])
        check(f"the verifier catches a flipped byte in {name}", r.returncode == 2,
              (r.stdout + r.stderr).decode(errors="replace")[-300:])

    # 4. fp32 scales and an untied lm_head
    out_f32 = os.path.join(WORK, "lfm3tiny-f32.asmbin")
    r = export(model, out_f32, "--scale-dtype", "fp32")
    check("--scale-dtype fp32 exports", r.returncode == 0, (r.stdout + r.stderr).decode()[-300:])
    if r.returncode == 0:
        hf32 = ref.read_asmbin(out_f32)["header"]
        check("fp32 scales clear the FP16 flag", hf32["flags"] & ex.FLAG_FP16_SCALES == 0, hex(hf32["flags"]))
        r = run([sys.executable, VERIFY, "--model-dir", model, "--asmbin", out_f32])
        check("verify accepts fp32 scales", r.returncode == 0, (r.stdout + r.stderr).decode()[-400:])

    untied = os.path.join(WORK, "untied")
    make(untied, "--arch", "lfm3", "--shape", "lfm3tiny", "--dtype", "F32", "--seed", "7", "--untied")
    out_un = os.path.join(WORK, "lfm3tiny-untied.asmbin")
    r = export(untied, out_un)
    check("untied lm_head exports", r.returncode == 0, (r.stdout + r.stderr).decode()[-300:])
    if r.returncode == 0:
        hun = ref.read_asmbin(out_un)["header"]
        check("untied lm_head is after the final norm",
              hun["off_lm_head"] > hun["off_final_norm"] and hun["off_lm_head"] % 64 == 0, str(hun))
        check("untied clears the tied flag", hun["flags"] & ex.FLAG_TIED_EMB == 0, hex(hun["flags"]))
        r = run([sys.executable, VERIFY, "--model-dir", untied, "--asmbin", out_un])
        check("verify accepts the untied file", r.returncode == 0, (r.stdout + r.stderr).decode()[-400:])

    # 5. Primitives against explicit loops
    rng = np.random.default_rng(3)
    w = ref.weights_from_checkpoint(model, cfg)
    T = 5
    x = rng.standard_normal((T, cfg["dim"])).astype(np.float32)
    pos = np.arange(T, dtype=np.int64)
    conv_layer = next(wl for wl in w["layers"] if wl["type"] == "conv")
    d = np.max(np.abs(ref.short_conv(cfg, conv_layer, x) - conv_reference(cfg, conv_layer, x)))
    check("gated short conv matches explicit loops", d <= 2e-5 * max(1.0, float(np.max(np.abs(x)))), f"{d:.3e}")
    for layer_type, window in (("full_attention", 0), ("sliding_attention", cfg["sliding_window"])):
        wl = next(wl for wl in w["layers"] if wl["type"] == layer_type)
        d = np.max(np.abs(ref.attention(cfg, wl, x, pos, window) -
                           attention_reference(cfg, wl, x, pos, window)))
        check(f"{layer_type} attention matches explicit loops", d <= 2e-5, f"{d:.3e}")
    slide_wl = next(wl for wl in w["layers"] if wl["type"] == "sliding_attention")
    wide = ref.attention(cfg, slide_wl, x, pos, 0)
    narrow = ref.attention(cfg, slide_wl, x, pos, 2)
    check("the sliding mask changes the result", not np.allclose(wide, narrow, atol=1e-5))
    check("a window wider than the prompt is full attention",
          np.max(np.abs(ref.attention(cfg, slide_wl, x, pos, T) - wide)) <= 2e-5)

    cos0, sin0 = ref.rope_tables(cfg, "full_attention", np.array([0]))
    check("RoPE at position 0 is the identity", np.allclose(cos0, 1.0) and np.allclose(sin0, 0.0))
    cos1, sin1 = ref.rope_tables(cfg, "full_attention", np.array([1]))
    hd, rot = cfg["head_dim"], cfg["rope_full"]["rot_dim"]
    # HF's zero-tail pairing rotates dims [0, angles) with their partners in the
    # second half [hd/2, hd/2 + angles); the tail of each half keeps cos=1, sin=0.
    idle = np.concatenate([np.arange(rot // 2, hd // 2), np.arange(hd // 2 + rot // 2, hd)])
    check("partial RoPE leaves the tail of each half unrotated",
          np.allclose(sin1[0, idle], 0.0) and np.allclose(cos1[0, idle], 1.0),
          f"sin={sin1[0, idle]}")
    lo = np.arange(rot // 2)
    check("partial RoPE rotates the head-dimension partners",
          np.allclose(sin1[0, lo + hd // 2], sin1[0, lo]) and np.allclose(cos1[0, lo + hd // 2], cos1[0, lo]),
          f"sin={sin1[0, lo + hd // 2]} vs {sin1[0, lo]}")
    theta = cfg["rope_full"]["theta"]
    check("RoPE frequencies follow the full head width",
          abs(float(sin1[0, 1]) - np.sin(1.0 / (theta ** (2.0 / cfg["head_dim"])))) <= 1e-6,
          str(float(sin1[0, 1])))

    st = ref.State(cfg)
    ids = [3, 5, 7, 11, 13, 17]
    prefill = ref.forward(cfg, w, ids)
    inc = np.stack([ref.step(cfg, w, st, t) for t in ids])
    d = float(np.max(np.abs(prefill - inc)))
    check("incremental equals prefill", d <= 1e-3, f"{d:.3e}")
    check("state advances by one token per step", st.n == len(ids), str(st.n))

    # 6. Refusals (exit 2)
    base = load_cfg(model)
    expect_refusal("Q4_0 is not written yet", model, "Q8_0 only", "--quant", "q4_0")
    expect_refusal("--imatrix is refused", model, "Q8_0 only", "--imatrix", "x.npz")
    d = os.path.join(WORK, "bad-conv-bias")
    write_cfg(d, dict(base, conv_bias=True))
    expect_refusal("conv_bias is refused", d, "conv_bias")
    d = os.path.join(WORK, "bad-types-short")
    write_cfg(d, dict(base, layer_types=base["layer_types"][:-1]))
    expect_refusal("a missing layer type is refused", d, "layer_types has")
    d = os.path.join(WORK, "bad-type")
    types = list(base["layer_types"])
    types[2] = "linear_attention"
    write_cfg(d, dict(base, layer_types=types))
    expect_refusal("an unknown layer type is refused", d, "unknown layer types")
    d = os.path.join(WORK, "bad-dim")
    write_cfg(d, dict(base, hidden_size=65))
    expect_refusal("a dimension outside the 32-block is refused", d, "multiples of 32")
    d = os.path.join(WORK, "bad-rope")
    rope = copy.deepcopy(base["rope_parameters"])
    rope["full_attention"]["partial_rotary_factor"] = 1.5
    write_cfg(d, dict(base, rope_parameters=rope))
    expect_refusal("partial_rotary_factor outside (0, 1] is refused", d, "partial_rotary_factor")
    d = os.path.join(WORK, "bad-window")
    write_cfg(d, dict(base, sliding_window=0))
    expect_refusal("a sliding layer without a window is refused", d, "sliding_window")
    d = os.path.join(WORK, "bad-conv-k")
    write_cfg(d, dict(base, conv_L_cache=1))
    expect_refusal("conv_L_cache below 2 is refused", d, "conv_L_cache")
    d = os.path.join(WORK, "bad-rope-type")
    rope = copy.deepcopy(base["rope_parameters"])
    rope["sliding_attention"]["rope_type"] = "dynamic"
    write_cfg(d, dict(base, rope_parameters=rope))
    expect_refusal("a non-default rope type is refused", d, "plain RoPE")

    clone_with_cfg(model, os.path.join(WORK, "untied-no-head"), tie_word_embeddings=False)
    expect_refusal("untied without lm_head.weight is refused", os.path.join(WORK, "untied-no-head"),
                   "no lm_head.weight")
    clone_with_cfg(untied, os.path.join(WORK, "tied-but-different"), tie_word_embeddings=True)
    expect_refusal("a tied config whose lm_head differs is refused", os.path.join(WORK, "tied-but-different"),
                   "differs")
    clone_with_cfg(model, os.path.join(WORK, "small-vocab"), vocab_size=1000)
    expect_refusal("tokenizer ids past vocab_size are refused", os.path.join(WORK, "small-vocab"),
                   "expected token id in")

    # 7. Reader refusals
    for name, blob, needle in (
            ("a truncated file", data[:len(data) // 2], "header says"),
            ("a wrong version", data[:4] + struct.pack("<I", 3) + data[8:], "reader reads v5")):
        p = os.path.join(WORK, "broken.asmbin")
        with open(p, "wb") as fh:
            fh.write(blob)
        try:
            ref.read_asmbin(p)
            check(f"the reader refuses {name}", False, "no error")
        except ref.RefError as e:
            check(f"the reader refuses {name}", needle in str(e), str(e))
    p = os.path.join(WORK, "bad-desc.asmbin")
    broken = bytearray(data)
    struct.pack_into("<I", broken, h["off_layer_table"] + 2 * ex.DESC_STRIDE, ex.LAYER_TYPE_SHORT_CONV)
    with open(p, "wb") as fh:
        fh.write(broken)
    try:
        ref.read_asmbin(p)
        check("the reader refuses a descriptor that contradicts the masks", False, "no error")
    except ref.RefError as e:
        check("the reader refuses a descriptor that contradicts the masks", "masks say" in str(e), str(e))

    if fails:
        print(f"\n{len(fails)} check(s) failed")
        return 1
    print("\nAll checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
