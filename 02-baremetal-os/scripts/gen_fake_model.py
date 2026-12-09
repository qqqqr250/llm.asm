#!/usr/bin/env python3
"""Generate a synthetic .asmbin v2 model for OS REPL / loader testing.

The file is accepted by the kernel's model_check (shared/transformer.asm) and
is small enough to embed in a FAT32 ESP installer image (~24 MiB), so
/disks, /install and /apt can be exercised from a real UEFI boot without a
real Qwen3 checkpoint.

What it contains:
  - Q8_0 (v2: fp16 block scales, scale_shift 4) weights, all rows zero
  - 2 layers, dim 64, hidden 128, 4 heads x head_dim 32, 1 kv head
  - tied embedding head (off_lm_head = 0), vocab > TOK_THINK_END
  - a complete tokenizer section: byte->token table, offsets, bytes and the
    8 MiB merge hash table (all slots empty, i.e. byte-level tokens only)
  - norms initialised to 1.0 so the zero weights give finite activations

Layout written (all sections 64-byte aligned), matching the pointer walk in
transformer_forward and model_check:

    header (128 B)
    tokenizer section: 64 B header | b2t | offsets | bytes | ht
    embed              [vocab, dim]                 Q8_0
    per layer:
      norms            2*(dim + head_dim) f32
      q_proj           [q_dim,   dim]               Q8_0
      k_proj           [kv_dim,  dim]               Q8_0
      v_proj           [kv_dim,  dim]               Q8_0
      o_proj           [dim,     q_dim]             Q8_0
      gate_proj        [hidden,  dim]               Q8_0
      up_proj          [hidden,  dim]               Q8_0
      down_proj        [dim,     hidden]            Q8_0
    final norm         f32[dim]

Usage: python3 gen_fake_model.py OUTPUT [vocab] [layers]
"""

import struct
import sys

# --- header (mirrors shared/constants.inc) ---
ASMBIN_MAGIC = 0x4C4D5341          # "ASML"
ASMBIN_HEADER_BYTES = 128
ASMBIN_VERSION_V2 = 2
HDR_FLAG_TIED_EMB = 1
HDR_FLAG_QK_NORM = 2
HDR_FLAG_FP16_SCALES = 4

MODEL_HT_MASK = 0x7FFFF            # 2^19 - 1 slots (HT_SHIFT 45)
TOK_HEADER_BYTES = 64
TOK_B2T_BYTES = 1024               # uint32 byte_to_tok[256]
HT_ENTRY = struct.Struct("<QII")   # {uint64 key, uint32 merged_id, uint32 rank}
HT_EMPTY_RANK = 0xFFFFFFFF
TOK_THINK_END = 151668

DIM = 64
HIDDEN = 128
LAYERS = 2
HEADS = 4
KV_HEADS = 1
HEAD_DIM = 32
MAX_SEQ = 512
EOS_1 = 151645                     # <|im_end|>
EOS_2 = 151643                     # <|endoftext|>
RMS_EPS = 1e-6
ROPE_THETA = 1e6


def align64(n):
    return (n + 63) & ~63


def row_stride(k):
    """Q8_0 v2 row: K int8 weights + K/32 fp16 scales."""
    return k + (k >> 4)


def q8_rows(rows, k):
    return rows * row_stride(k)


def main():
    vocab = int(sys.argv[2]) if len(sys.argv) > 2 else 200000
    layers = int(sys.argv[3]) if len(sys.argv) > 3 else LAYERS
    out_path = sys.argv[1] if len(sys.argv) > 1 else "fake.asmbin"

    assert HEADS % KV_HEADS == 0
    assert vocab > TOK_THINK_END, "model_check rejects vocab <= TOK_THINK_END"
    q_dim = HEADS * HEAD_DIM
    kv_dim = KV_HEADS * HEAD_DIM

    # --- tokenizer section ---------------------------------------------------
    # byte_to_tok: token id per input byte; tokens 0..255 are that byte.
    b2t = struct.pack("<256I", *range(256))

    # Token bytes: one byte per single-byte token, "tok<N>" for the rest.
    # tok_offsets must not descend and its last entry is the pool length.
    pool = bytearray()
    offsets = []
    for i in range(vocab):
        offsets.append(len(pool))
        if i < 256:
            pool.append(i)
        else:
            pool += b"tok%d" % i
    offsets.append(len(pool))
    tok_offsets = struct.pack("<%dI" % (vocab + 1), *offsets)
    assert offsets[-1] < (1 << 32)

    # Merge hash table: every slot empty (rank 0xFFFFFFFF) -> no BPE merges.
    ht = HT_ENTRY.pack(0, 0, HT_EMPTY_RANK) * (MODEL_HT_MASK + 1)
    assert len(ht) == (MODEL_HT_MASK + 1) * 16

    tok = bytearray(TOK_HEADER_BYTES)
    for field_off, blob in (
            (0, b2t),                # TOKH_OFF_B2T
            (8, tok_offsets),        # TOKH_OFF_OFFSETS
            (16, pool),              # TOKH_OFF_BYTES
            (24, ht)):               # TOKH_OFF_HT
        struct.pack_into("<Q", tok, field_off, len(tok))
        tok += blob
        tok += bytes(align64(len(tok)) - len(tok))

    # --- section offsets -----------------------------------------------------
    off_tok = ASMBIN_HEADER_BYTES
    off_embed = align64(off_tok + len(tok))
    off_layers = align64(off_embed + q8_rows(vocab, DIM))

    norm_bytes = 2 * (DIM + HEAD_DIM) * 4          # in, post, q, k (f32)
    layer = norm_bytes
    for rows, k in ((q_dim, DIM), (kv_dim, DIM), (kv_dim, DIM),
                    (DIM, q_dim), (HIDDEN, DIM), (HIDDEN, DIM),
                    (DIM, HIDDEN)):
        layer = align64(layer) + q8_rows(rows, k)
    layer_stride = align64(layer)

    off_final = align64(off_layers + layers * layer_stride)
    file_size = align64(off_final + DIM * 4)

    # --- header --------------------------------------------------------------
    flags = HDR_FLAG_TIED_EMB | HDR_FLAG_QK_NORM | HDR_FLAG_FP16_SCALES
    header = struct.pack(
        "<4sIIIIIIIIIffIIIIQQQQQQ16s",
        b"ASML", ASMBIN_VERSION_V2,
        DIM, HIDDEN, layers, HEADS, KV_HEADS, HEAD_DIM, vocab, MAX_SEQ,
        RMS_EPS, ROPE_THETA,
        EOS_1, EOS_2, MODEL_HT_MASK, flags,
        off_tok, off_embed, off_layers, layer_stride, off_final, file_size,
        struct.pack("<QI4x", 0, 0))       # off_lm_head = 0 (tied), Q4 mask 0

    # --- payload -------------------------------------------------------------
    data = bytearray(file_size)
    data[:ASMBIN_HEADER_BYTES] = header
    data[off_tok:off_tok + len(tok)] = tok

    norm_start = off_layers
    for _ in range(layers):
        # Norms are 1.0 so rmsnorm of the zero weights stays finite.
        data[norm_start:norm_start + norm_bytes] = (
            struct.pack("<%df" % (2 * (DIM + HEAD_DIM)),
                        *([1.0] * (2 * (DIM + HEAD_DIM)))))
        norm_start += layer_stride
    data[off_final:off_final + DIM * 4] = struct.pack("<%df" % DIM, *([1.0] * DIM))

    with open(out_path, "wb") as f:
        f.write(data)

    print(f"wrote {out_path}: {file_size} bytes")
    print(f"  vocab={vocab} layers={layers} dim={DIM} hidden={HIDDEN} "
          f"heads={HEADS}x{HEAD_DIM} kv_heads={KV_HEADS}")
    print(f"  off_tok={off_tok} (+{len(tok)})  off_embed={off_embed}  "
          f"off_layers={off_layers}  layer_stride={layer_stride}")
    print(f"  off_final={off_final}  file_size={file_size}")


if __name__ == "__main__":
    main()
