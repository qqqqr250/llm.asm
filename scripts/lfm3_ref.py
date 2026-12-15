#!/usr/bin/env python3
"""
lfm3_ref.py -- float32 NumPy reference forward for LFM3 and a reader of the
.asmbin v5 file scripts/export_weights.py writes for it.

The reference follows LiquidAI's modeling_lfm3.py operation for operation:
RMSNorm with a plain weight (no +1 baked in), a gated depthwise short
convolution of kernel conv_L_cache, attention with QK RMSNorm, a per-head
sigmoid output gate and zero-tail partial RoPE, a sliding window on the
sliding_attention layers, the sandwich post-norms, and a final embedding_norm
before the tied LM head.

Two weight sources feed the same forward:
  * weights_from_checkpoint() reads the Hugging Face safetensors in float32,
  * read_asmbin() dequantizes a v5 file (Q8_0 projections, fp32 norms and taps).
scripts/verify_export_lfm3.py compares the two, so the exporter is checked
against the maths rather than against itself. NumPy only: no torch, no
transformers, and no downloaded checkpoint are needed.

The incremental path (State/step) is the KV-cache and conv-window scheduling
the engines have to reproduce; scripts/test_export_lfm3.py checks it against
the full forward token by token.
"""

import json
import os
import struct
from contextlib import closing

import numpy as np

import export_weights as ex


class RefError(Exception):
    pass


# ---------------------------------------------------------------------------
# Weight sources
# ---------------------------------------------------------------------------

def config_of(model_dir: str) -> dict:
    """The v5 geometry of a checkpoint directory (validated by the exporter)."""
    with open(os.path.join(model_dir, "config.json"), "r") as f:
        raw = json.load(f)
    return ex.read_config_lfm3(raw, os.path.basename(os.path.normpath(model_dir)))


def weights_from_checkpoint(model_dir: str, c: dict) -> dict:
    """Float32 weights in the layout the forward below consumes."""
    pre = "model."
    ck = ex.Checkpoint(model_dir)

    def f(ck, name, shape):
        a = ck.read_f32(pre + name)
        if a.shape != tuple(shape):
            raise RefError(f"{name}: got {a.shape}, expected {tuple(shape)}")
        return a

    with closing(ck):
        w = {"embed": f(ck, "embed_tokens.weight", (c["vocab_size"], c["dim"])),
             "final_norm": f(ck, "embedding_norm.weight", (c["dim"],)),
             "lm_head": None, "layers": []}
        if not c["tied"]:
            head = ck.read_f32("lm_head.weight")
            if head.shape != (c["vocab_size"], c["dim"]):
                raise RefError(f"lm_head.weight: got {head.shape}, expected {(c['vocab_size'], c['dim'])}")
            w["lm_head"] = head

        dim, hid = c["dim"], c["hidden_dim"]
        H, KV, hd = c["n_heads"], c["n_kv_heads"], c["head_dim"]
        for l, kind in enumerate(c["layer_types"]):
            p = f"layers.{l}."
            wl = {"type": kind,
                  "operator_norm": f(ck, p + "operator_norm.weight", (dim,)),
                  "ffn_norm": f(ck, p + "ffn_norm.weight", (dim,)),
                  "post_operator_norm": f(ck, p + "post_operator_norm.weight", (dim,))
                  if c["sandwich"] else None,
                  "post_ffn_norm": f(ck, p + "post_ffn_norm.weight", (dim,)) if c["sandwich"] else None,
                  "w1": f(ck, p + "feed_forward.w1.weight", (hid, dim)),
                  "w3": f(ck, p + "feed_forward.w3.weight", (hid, dim)),
                  "w2": f(ck, p + "feed_forward.w2.weight", (dim, hid))}
            if kind == "conv":
                cw = f(ck, p + "conv.conv.weight", (dim, 1, c["conv_k"]))
                wl.update(in_proj=f(ck, p + "conv.in_proj.weight", (3 * dim, dim)),
                          out_proj=f(ck, p + "conv.out_proj.weight", (dim, dim)),
                          conv_w=np.ascontiguousarray(cw[:, 0, :].T))  # tap-major, tap k-1 = current token
            else:
                a = p + "self_attn."
                wl.update(q=f(ck, a + "q_proj.weight", (H * hd, dim)),
                          k=f(ck, a + "k_proj.weight", (KV * hd, dim)),
                          v=f(ck, a + "v_proj.weight", (KV * hd, dim)),
                          o=f(ck, a + "o_proj.weight", (dim, H * hd)),
                          gate=f(ck, a + "gate_proj.weight", (H, dim)),
                          q_norm=f(ck, a + "q_norm.weight", (hd,)),
                          k_norm=f(ck, a + "k_norm.weight", (hd,)))
            w["layers"].append(wl)
    return w


def dequantize_q8_0_rows(buf: bytes, M: int, K: int, scale_dtype: str = "fp16") -> np.ndarray:
    """Per-row split Q8_0 bytes -> [M, K] float32 (the export_weights layout)."""
    esize = 2 if scale_dtype == "fp16" else 4
    nb = K // 32
    stride = K + nb * esize
    if len(buf) != M * stride:
        raise RefError(f"Q8_0 block: got {len(buf)} bytes, expected {M * stride}")
    a = np.frombuffer(buf, dtype=np.uint8).reshape(M, stride)
    q = a[:, :K].view(np.int8).astype(np.float32).reshape(M, nb, 32)
    s = np.frombuffer(np.ascontiguousarray(a[:, K:]).tobytes(),
                      dtype="<f2" if esize == 2 else "<f4").reshape(M, nb).astype(np.float32)
    return (q * s[:, :, None]).reshape(M, K)


def read_asmbin(path: str, weights: bool = True) -> dict:
    """Read an .asmbin v5 (LFM3) file into the same structure as the checkpoint reader.

    Tensors are read from the file at their offsets, one tensor at a time, so
    the 1.8 GB export of the real model never sits in memory beside its
    dequantized copy. weights=False reads only the header, the tokenizer ids
    and the descriptor types: enough to inspect a file without dequantizing it."""
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        if size < ex.HEADER_SIZE_V5:
            raise RefError(f"{path}: {size} bytes is smaller than a v5 header")
        header = fh.read(ex.HEADER_SIZE_V5)
        if header[:4] != ex.MAGIC:
            raise RefError(f"{path}: not an .asmbin file (magic {header[:4]!r})")
        version = struct.unpack_from("<I", header, 4)[0]
        if version != ex.VERSION_V5:
            raise RefError(f"{path}: .asmbin v{version}; this reader reads v{ex.VERSION_V5} (LFM3)")

        (_magic, _ver, dim, hidden_dim, n_layers, n_heads, n_kv_heads, head_dim, vocab_size, max_seq_len,
         eps, rope_full_theta, rope_slide_theta, window, conv_k, flags) = struct.unpack_from(
            "<4sIIIIIIIIIfffIII", header, 0)
        (off_tokenizer, off_embed, off_layers, _layer_stride, off_final_norm, file_size, off_lm_head,
         _r0) = struct.unpack_from("<QQQQQQQQ", header, 64)
        (off_layer_table, conv_mask, slide_mask, rot_full, rot_slide, flags2, _r1, _r2,
         _r3) = struct.unpack_from("<QQQIIIIII", header, 128)
        tids = dict(zip(("endoftext", "im_start", "im_end", "think_start", "think_end", "user", "assistant",
                         "nl", "nl2", "argmax_limit"), struct.unpack_from("<10I", header, 176)))
        if file_size != size:
            raise RefError(f"{path}: header says {file_size} bytes, file has {size}")
        if n_layers > 64:
            raise RefError(f"{path}: {n_layers} layers do not fit the 64-bit type masks")

        layer_types = []
        for l in range(n_layers):
            if (conv_mask >> l) & 1:
                layer_types.append("conv")
            elif (slide_mask >> l) & 1:
                layer_types.append("sliding_attention")
            else:
                layer_types.append("full_attention")

        c = dict(dim=dim, hidden_dim=hidden_dim, n_layers=n_layers, n_heads=n_heads, n_kv_heads=n_kv_heads,
                 head_dim=head_dim, vocab_size=vocab_size, eps=eps, conv_k=conv_k, sliding_window=window,
                 layer_types=layer_types, sandwich=bool(flags2 & ex.FLAG2_SANDWICH_NORM),
                 head_gate=bool(flags2 & ex.FLAG2_PER_HEAD_GATE), tied=bool(flags & ex.FLAG_TIED_EMB),
                 rope_full={"theta": rope_full_theta, "rot_dim": rot_full} if rot_full else None,
                 rope_slide={"theta": rope_slide_theta, "rot_dim": rot_slide} if rot_slide else None,
                 max_seq_len=max_seq_len)

        scale_dtype = "fp16" if flags & ex.FLAG_FP16_SCALES else "fp32"

        for d in (dim, hidden_dim, head_dim):
            if d <= 0:
                raise RefError(f"{path}: header dimension {d} is not positive")

        def read_at(off, n, what):
            if off < ex.HEADER_SIZE_V5 or off + n > size:
                raise RefError(f"{path}: {what} at {off} ({n} bytes) runs past the end of the file")
            fh.seek(off)
            b = fh.read(n)
            if len(b) != n:
                raise RefError(f"{path}: {what} at {off} is short: {len(b)} of {n} bytes")
            return b

        def q8(off, rows, K, what):
            esize = 2 if scale_dtype == "fp16" else 4
            return dequantize_q8_0_rows(read_at(off, rows * (K + (K // 32) * esize), what),
                                        rows, K, scale_dtype)

        def f32(off, shape, what):
            n = int(np.prod(shape, dtype=np.int64))
            return np.frombuffer(read_at(off, 4 * n, what), dtype="<f4").astype(np.float32).reshape(shape)

        w = {"embed": None, "final_norm": None, "lm_head": None, "layers": []}
        q_dim, kv_dim = n_heads * head_dim, n_kv_heads * head_dim
        if weights:
            w["embed"] = q8(off_embed, vocab_size, dim, "embedding")
            w["final_norm"] = f32(off_final_norm, (dim,), "final norm")
            w["lm_head"] = q8(off_lm_head, vocab_size, dim, "lm_head") if off_lm_head else None

        for l in range(n_layers):
            desc = read_at(off_layer_table + l * ex.DESC_STRIDE, ex.DESC_STRIDE, f"layer {l} descriptor")
            ltype, _qtypes = struct.unpack_from("<II", desc, 0)
            s = struct.unpack_from("<16Q", desc, 8)
            expect = ex.LAYER_TYPE_SHORT_CONV if layer_types[l] == "conv" else (
                ex.LAYER_TYPE_SLIDING_ATTN if layer_types[l] == "sliding_attention" else ex.LAYER_TYPE_FULL_ATTN)
            if ltype != expect:
                raise RefError(f"{path}: layer {l} is type {ltype}, the masks say {expect}")
            wl = {"type": layer_types[l]}
            if weights:
                wl.update(operator_norm=f32(s[0], (dim,), f"layer {l} operator_norm"),
                          post_operator_norm=f32(s[1], (dim,), f"layer {l} post_operator_norm") if s[1] else None,
                          ffn_norm=f32(s[9], (dim,), f"layer {l} ffn_norm"),
                          post_ffn_norm=f32(s[10], (dim,), f"layer {l} post_ffn_norm") if s[10] else None,
                          w2=q8(s[5], dim, hidden_dim, f"layer {l} w2"))
                gateup = q8(s[4], 2 * hidden_dim, dim, f"layer {l} w1|w3")
                wl["w1"], wl["w3"] = gateup[:hidden_dim], gateup[hidden_dim:]
                if layer_types[l] == "conv":
                    wl.update(in_proj=q8(s[2], 3 * dim, dim, f"layer {l} in_proj"),
                              out_proj=q8(s[3], dim, dim, f"layer {l} out_proj"),
                              conv_w=f32(s[6], (conv_k, dim), f"layer {l} conv taps"))
                else:
                    qkv = q8(s[2], q_dim + 2 * kv_dim, dim, f"layer {l} qkv")
                    wl.update(q=qkv[:q_dim], k=qkv[q_dim:q_dim + kv_dim], v=qkv[q_dim + kv_dim:],
                              o=q8(s[3], dim, q_dim, f"layer {l} o_proj"),
                              gate=q8(s[6], n_heads, dim, f"layer {l} gate_proj"),
                              q_norm=f32(s[7], (head_dim,), f"layer {l} q_norm"),
                              k_norm=f32(s[8], (head_dim,), f"layer {l} k_norm"))
            w["layers"].append(wl)

    return {"path": path, "cfg": c, "weights": w if weights else None, "tokenizer": tids, "header": {
        "version": version, "off_tokenizer": off_tokenizer, "off_embed": off_embed,
        "off_layers": off_layers, "off_layer_table": off_layer_table, "off_final_norm": off_final_norm,
        "off_lm_head": off_lm_head, "file_size": file_size, "flags": flags, "flags2": flags2,
        "conv_mask": conv_mask, "sliding_mask": slide_mask, "scale_dtype": scale_dtype,
        "max_seq_len": max_seq_len}}


# ---------------------------------------------------------------------------
# Forward
# ---------------------------------------------------------------------------

def _rms(x: np.ndarray, w: np.ndarray, eps: float) -> np.ndarray:
    x = np.asarray(x, dtype=np.float32)
    var = np.mean(x * x, axis=-1, keepdims=True, dtype=np.float32)
    return (x / np.sqrt(var + np.float32(eps))) * w.astype(np.float32)


def _silu(x: np.ndarray) -> np.ndarray:
    with np.errstate(over="ignore"):
        return x / (np.float32(1.0) + np.exp(-x))


def _sigmoid(x: np.ndarray) -> np.ndarray:
    with np.errstate(over="ignore"):
        return np.float32(1.0) / (np.float32(1.0) + np.exp(-x))


def _rotate_half(x: np.ndarray) -> np.ndarray:
    h = x.shape[-1] // 2
    return np.concatenate([-x[..., h:], x[..., :h]], axis=-1)


def rope_tables(c: dict, layer_type: str, positions: np.ndarray):
    """cos/sin [T, head_dim] of one attention type.

    LFM3 keeps the frequency progression of the full head dimension and zeroes
    the tail of the inverse frequencies, so the unrotated dimensions come out as
    cos=1, sin=0 instead of being squeezed into a shorter rotation."""
    r = c["rope_full"] if layer_type == "full_attention" else c["rope_slide"]
    if r is None:
        raise RefError(f"layer type {layer_type!r} has no RoPE entry")
    hd = c["head_dim"]
    angles = r["rot_dim"] // 2
    idx = np.arange(0, 2 * angles, 2, dtype=np.float64) / hd
    inv = 1.0 / (float(r["theta"]) ** idx)
    inv = np.concatenate([inv, np.zeros(hd // 2 - angles)])
    freqs = np.asarray(positions, dtype=np.float64).reshape(-1, 1) * inv[None, :]
    emb = np.concatenate([freqs, freqs], axis=-1)
    return np.cos(emb).astype(np.float32), np.sin(emb).astype(np.float32)


def short_conv(c: dict, wl: dict, x: np.ndarray) -> np.ndarray:
    """Gated depthwise causal convolution: y = C * (B * x conv taps) then out_proj."""
    T = x.shape[0]
    dim, k = c["dim"], c["conv_k"]
    bcx = x @ wl["in_proj"].T
    b, cc, xx = bcx[:, :dim], bcx[:, dim:2 * dim], bcx[:, 2 * dim:]
    h = b * xx
    out = np.zeros_like(h)
    for j in range(k):  # tap j multiplies h[t - (k-1) + j], tap k-1 is the current token
        shift = k - 1 - j
        if shift == 0:
            out += h * wl["conv_w"][j]
        else:
            out[shift:] += h[:T - shift] * wl["conv_w"][j]
    return (cc * out) @ wl["out_proj"].T


def attention(c: dict, wl: dict, x: np.ndarray, positions: np.ndarray, window: int = 0) -> np.ndarray:
    T = x.shape[0]
    H, KV, hd = c["n_heads"], c["n_kv_heads"], c["head_dim"]
    q = _rms((x @ wl["q"].T).reshape(T, H, hd), wl["q_norm"], c["eps"])
    k = _rms((x @ wl["k"].T).reshape(T, KV, hd), wl["k_norm"], c["eps"])
    v = (x @ wl["v"].T).reshape(T, KV, hd)
    cos, sin = rope_tables(c, wl["type"], positions)
    q = q * cos[:, None, :] + _rotate_half(q) * sin[:, None, :]
    k = k * cos[:, None, :] + _rotate_half(k) * sin[:, None, :]
    if KV != H:
        rep = H // KV
        k = np.repeat(k, rep, axis=1)  # head h reads kv head h // rep, like repeat_kv
        v = np.repeat(v, rep, axis=1)
    s = np.einsum("thd,shd->hts", q, k) * np.float32(hd ** -0.5)
    idx = np.arange(T)
    blocked = idx[None, :] > idx[:, None]  # future tokens
    if window:
        blocked = blocked | (idx[None, :] < idx[:, None] - (window - 1))
    s = np.where(blocked[None], np.float32(-np.inf), s)
    s = s - np.max(s, axis=-1, keepdims=True)
    e = np.exp(s)
    a = e / np.sum(e, axis=-1, keepdims=True)
    o = np.einsum("hts,shd->thd", a, v)
    if c["head_gate"]:
        o = o * _sigmoid(x @ wl["gate"].T)[:, :, None]
    return o.reshape(T, H * hd) @ wl["o"].T


def mlp(c: dict, wl: dict, x: np.ndarray) -> np.ndarray:
    return (_silu(x @ wl["w1"].T) * (x @ wl["w3"].T)) @ wl["w2"].T


def layer_forward(c: dict, wl: dict, x: np.ndarray, positions: np.ndarray) -> np.ndarray:
    residual = x
    h = _rms(x, wl["operator_norm"], c["eps"])
    if wl["type"] == "conv":
        y = short_conv(c, wl, h)
    else:
        y = attention(c, wl, h, positions, c["sliding_window"] if wl["type"] == "sliding_attention" else 0)
    if wl["post_operator_norm"] is not None:
        y = _rms(y, wl["post_operator_norm"], c["eps"])
    x = residual + y
    ffn = mlp(c, wl, _rms(x, wl["ffn_norm"], c["eps"]))
    if wl["post_ffn_norm"] is not None:
        ffn = _rms(ffn, wl["post_ffn_norm"], c["eps"])
    return x + ffn


def forward(c: dict, w: dict, ids, positions=None) -> np.ndarray:
    """Logits [T, vocab] of a whole prompt."""
    ids = np.asarray(ids, dtype=np.int64)
    if ids.ndim != 1 or ids.size == 0:
        raise RefError("ids must be a non-empty 1-D array")
    if ids.min() < 0 or ids.max() >= c["vocab_size"]:
        raise RefError(f"token id {int(ids.max())} is outside vocab_size={c['vocab_size']}")
    pos = np.arange(ids.size, dtype=np.int64) if positions is None else np.asarray(positions, dtype=np.int64)
    if pos.shape != ids.shape:
        raise RefError("positions must match the ids")
    x = w["embed"][ids].astype(np.float32)
    for wl in w["layers"]:
        x = layer_forward(c, wl, x, pos)
    x = _rms(x, w["final_norm"], c["eps"])
    head = w["lm_head"] if w["lm_head"] is not None else w["embed"]
    return x @ head.T.astype(np.float32)


class State:
    """KV cache per attention layer and the last conv_k-1 gated conv inputs per conv layer."""

    def __init__(self, c: dict):
        self.cfg = c
        self.keys = [None] * c["n_layers"]
        self.values = [None] * c["n_layers"]
        self.windows = [None] * c["n_layers"]
        self.n = 0


def step(c: dict, w: dict, st: State, token: int, position=None) -> np.ndarray:
    """Logits [vocab] of one token appended to the state."""
    if st is None or st.cfg is not c:
        raise RefError("step() needs a State built for this config")
    if not 0 <= int(token) < c["vocab_size"]:
        raise RefError(f"token id {token} is outside vocab_size={c['vocab_size']}")
    pos = st.n if position is None else int(position)
    p = np.array([pos], dtype=np.int64)
    x = w["embed"][int(token)].reshape(1, -1).astype(np.float32)
    dim, hd = c["dim"], c["head_dim"]
    H, KV = c["n_heads"], c["n_kv_heads"]

    for i, wl in enumerate(w["layers"]):
        residual = x
        h = _rms(x, wl["operator_norm"], c["eps"])
        if wl["type"] == "conv":
            k = c["conv_k"]
            bcx = h @ wl["in_proj"].T
            b, cc, xx = bcx[:, :dim], bcx[:, dim:2 * dim], bcx[:, 2 * dim:]
            hg = b * xx  # [1, dim], the conv input
            prev = st.windows[i]
            hist = np.zeros((k - 1, dim), dtype=np.float32)
            if prev is not None:
                hist[k - 1 - prev.shape[0]:] = prev
            seq = np.concatenate([hist, hg], axis=0)  # [k, dim], oldest first
            y = np.zeros((1, dim), dtype=np.float32)
            for j in range(k):
                y += seq[j][None, :] * wl["conv_w"][j]
            st.windows[i] = seq[-(k - 1):] if k > 1 else None
            y = (cc * y) @ wl["out_proj"].T
        else:
            q = _rms((h @ wl["q"].T).reshape(1, H, hd), wl["q_norm"], c["eps"])
            k1 = _rms((h @ wl["k"].T).reshape(1, KV, hd), wl["k_norm"], c["eps"])
            v1 = (h @ wl["v"].T).reshape(1, KV, hd)
            cos, sin = rope_tables(c, wl["type"], p)
            q = q * cos[:, None, :] + _rotate_half(q) * sin[:, None, :]
            k1 = k1 * cos[:, None, :] + _rotate_half(k1) * sin[:, None, :]
            kk = k1 if st.keys[i] is None else np.concatenate([st.keys[i], k1], axis=0)
            vv = v1 if st.values[i] is None else np.concatenate([st.values[i], v1], axis=0)
            st.keys[i], st.values[i] = kk, vv
            if KV != H:
                rep = H // KV
                kr, vr = np.repeat(kk, rep, axis=1), np.repeat(vv, rep, axis=1)
            else:
                kr, vr = kk, vv
            s = np.einsum("thd,shd->hts", q, kr) * np.float32(hd ** -0.5)
            n = kk.shape[0]
            if wl["type"] == "sliding_attention" and c["sliding_window"]:
                # the query is token n-1: it may read keys n-window .. n-1
                blocked = np.arange(n)[None, :] < n - c["sliding_window"]
                s = np.where(blocked[None], np.float32(-np.inf), s)
            s = s - np.max(s, axis=-1, keepdims=True)
            e = np.exp(s)
            a = e / np.sum(e, axis=-1, keepdims=True)
            o = np.einsum("hts,shd->thd", a, vr)
            if c["head_gate"]:
                o = o * _sigmoid(h @ wl["gate"].T)[:, :, None]
            y = o.reshape(1, H * hd) @ wl["o"].T
        if wl["post_operator_norm"] is not None:
            y = _rms(y, wl["post_operator_norm"], c["eps"])
        x = residual + y
        ffn = mlp(c, wl, _rms(x, wl["ffn_norm"], c["eps"]))
        if wl["post_ffn_norm"] is not None:
            ffn = _rms(ffn, wl["post_ffn_norm"], c["eps"])
        x = x + ffn

    st.n += 1
    x = _rms(x, w["final_norm"], c["eps"])
    head = w["lm_head"] if w["lm_head"] is not None else w["embed"]
    return (x @ head.T.astype(np.float32))[0]
