# .asmbin v5: LFM3 layout

Written by `scripts/export_weights.py` when `config.json` describes an LFM3 text decoder (`model_type: "lfm3"`, `architectures: ["Lfm3ForCausalLM"]`, e.g. `LiquidAI/LFM3-1.7B`). Qwen3 keeps producing v1/v2/v4 and Qwen3.5 v3, byte for byte.

LFM3 is a hybrid: most layers are gated depthwise **short convolutions**, the rest are attention layers — some over the whole prompt (`full_attention`), some over the last `sliding_window` tokens (`sliding_attention`). One file therefore carries two layer types with different tensor sets, one RoPE base per attention type, and a rotated width that differs between them.

**Status:** v5 is export and reference only. No engine reads it yet. `scripts/lfm3_ref.py` runs a v5 file in float32 NumPy, `scripts/verify_export_lfm3.py` checks an export against the checkpoint it came from (byte for byte plus logits), and `scripts/test_export_lfm3.py` covers both on a fabricated tiny model.

All integers are little endian. Every tensor and section start is 64-byte aligned; offsets are absolute from the start of the file.

## Header (256 bytes)

| off | type | field | LFM3-1.7B value |
|---|---|---|---|
| 0 | char[4] | magic | `ASML` |
| 4 | u32 | version | 5 |
| 8 | u32 | dim | 2048 |
| 12 | u32 | hidden_dim | 7680 (MLP intermediate size) |
| 16 | u32 | n_layers | 24 |
| 20 | u32 | n_heads | 16 |
| 24 | u32 | n_kv_heads | 4 |
| 28 | u32 | head_dim | 128 |
| 32 | u32 | vocab_size | 128000 (embedding rows) |
| 36 | u32 | max_seq_len | 4096 (`--max-seq-len`) |
| 40 | f32 | norm_eps | 1e-5 |
| 44 | f32 | rope_theta_full | 1e6 (`full_attention`) |
| 48 | f32 | rope_theta_sliding | 1e4 (`sliding_attention`); 0 when there are no such layers |
| 52 | u32 | sliding_window | 256; 0 when there are no `sliding_attention` layers |
| 56 | u32 | conv_k | 7 (`conv_L_cache`); 0 when there are no conv layers |
| 60 | u32 | flags | 7 = TIED_EMB(1) \| QK_NORM(2) \| FP16_SCALES(4) |
| 64 | u64 | off_tokenizer | |
| 72 | u64 | off_embed | Q8_0 `[vocab_size][dim]`, tied with the LM head |
| 80 | u64 | off_layers | start of layer 0's data |
| 88 | u64 | layer_stride | 0 — layers are not uniform, use the table |
| 96 | u64 | off_final_norm | `embedding_norm`, f32 `[dim]` |
| 104 | u64 | file_size | |
| 112 | u64 | off_lm_head | 0 when tied; untied: Q8_0 `[vocab_size][dim]`, after the final norm |
| 120 | u64 | reserved | 0 |
| 128 | u64 | off_layer_table | 256 |
| 136 | u64 | conv_mask | bit `l` = 1 → layer `l` is a short-conv layer |
| 144 | u64 | sliding_mask | bit `l` = 1 → layer `l` is a sliding-attention layer |
| 152 | u32 | rot_dim_full | 64 = `2 * (int(0.5 * head_dim) // 2)` |
| 156 | u32 | rot_dim_sliding | 128 (full rotary); 0 when there are no such layers |
| 160 | u32 | flags2 | 24 = PER_HEAD_GATE(8) \| SANDWICH_NORM(16); bits 1–2 and 4 are v3's gate/norm-baking/extended-quant flags and stay 0 |
| 164 | u32 | reserved | 0 |
| 168 | u64 | reserved | 0 |
| 176 | u32 | tok_endoftext | 124895 `<\|endoftext\|>` |
| 180 | u32 | tok_im_start | 124899 `<\|im_start\|>` |
| 184 | u32 | tok_im_end | 124900 `<\|im_end\|>` (eos) |
| 188 | u32 | tok_think_start | 124901 `<think>` |
| 192 | u32 | tok_think_end | 124902 `</think>` |
| 196 | u32 | tok_user | 5922 |
| 200 | u32 | tok_assistant | 63514 |
| 204 | u32 | tok_nl | 207 (`\n`) |
| 208 | u32 | tok_nl2 | 8 (`\n\n`) |
| 212 | u32 | argmax_limit | 125033 (token ids ≥ this are never sampled; the vocabulary has gaps) |
| 216..255 | | reserved | 0 |

Layer types (`u32` at the start of each descriptor): `0` full attention, `1` short convolution, `2` sliding-window attention. The masks at 136/144 and the descriptor types must agree; the reader refuses a file where they do not.

## Layer descriptor table (at `off_layer_table`, 136 bytes per layer)

`<u32 type, u32 qtypes, u64 offset[16]>`. `qtypes` is 0 in v5 (every projection is Q8_0). Unused slots are 0.

| slot | all layers | type 0 / 2 (attention) | type 1 (short conv) |
|---|---|---|---|
| 0 | `operator_norm` f32[dim] | | |
| 1 | `post_operator_norm` f32[dim] | | |
| 2 | `W_in` Q8 | rows `[q \| k \| v]`: q has `n_heads*head_dim` rows, k and v `n_kv_heads*head_dim` each, head-major | `in_proj` rows `[B \| C \| x]`, 3·dim rows |
| 3 | `W_out` Q8 | `o_proj` `[dim, n_heads*head_dim]` | `out_proj` `[dim, dim]` |
| 4 | `W_gateup` Q8 | rows `[w1 (gate) \| w3 (up)]`, 2·hidden_dim rows | same |
| 5 | `W_down` Q8 | `w2` `[dim, hidden_dim]` | same |
| 6 | | `gate_proj` Q8 `[n_heads, dim]` — one sigmoid gate per head | conv taps f32 `[conv_k][dim]`, **tap-major** |
| 7 | | `q_norm` f32[head_dim] | 0 |
| 8 | | `k_norm` f32[head_dim] | 0 |
| 9 | `ffn_norm` f32[dim] | | |
| 10 | `post_ffn_norm` f32[dim] | | |
| 11-15 | reserved | 0 | 0 |

Norms are the checkpoint's plain RMSNorm weights: unlike Qwen3.5 there is no `1 + w` baking, so `flags2` never sets `NORMS_1PW_BAKED`.

## Semantics the reader must reproduce

* **RMSNorm**: `w * x / sqrt(mean(x^2) + norm_eps)` on the last axis, in float32.
* **Short conv** (per channel, causal, zero padded on the left):
  `h[t] = B[t] * x[t]` where `[B|C|x] = in_proj(norm(x))`;
  `out[t] = sum_j taps[j][ch] * h[t - (conv_k - 1) + j]` with `taps[conv_k-1]` multiplying the current token;
  `y[t] = C[t] * out[t]`; output `= out_proj(y)`.
* **Attention**: `q = q_norm(q_proj(norm(x)))`, `k = k_norm(k_proj(norm(x)))`, `v = v_proj(norm(x))`, reshaped head-major; RoPE in float32 on q and k; `softmax(q·k / sqrt(head_dim))` over the allowed keys; value head `h` reads kv head `h / (n_heads / n_kv_heads)`; the result is multiplied by `sigmoid(gate_proj(norm(x)))[head]` before `o_proj`.
* **Sliding window**: a query at position `t` may attend to keys `t - sliding_window < s <= t`. Full-attention layers have no such limit.
* **RoPE** (`rot_dim` from the header, one base per attention type): the inverse frequencies follow the full head width,
  `inv[i] = 1 / theta^(2i / head_dim)` for `i < rot_dim/2`, and are zero past that. With `emb = [inv * pos, inv * pos]`,
  `q_rot = q * cos(emb) + rotate_half(q) * sin(emb)`. Rotated dimensions are `[0, rot_dim/2)` and their partners
  `[head_dim/2, head_dim/2 + rot_dim/2)`; the tail of each half keeps `cos = 1, sin = 0`.
* **Sandwich norm**: `x += post_operator_norm(op(operator_norm(x)))`, `x += post_ffn_norm(mlp(ffn_norm(x)))`.
* **Head**: `embedding_norm` after the last layer, then logits against the (tied) embedding matrix; ids `>= argmax_limit` are never sampled.

## What checks it

`scripts/verify_export_lfm3.py --model-dir DIR --asmbin FILE` re-quantizes every matrix from the checkpoint and compares the bytes, compares every fp32 block exactly, then runs the NumPy reference on the file and on the checkpoint quantized the same way in memory — the two must agree exactly, which no byte check alone can show for a reordered operand — and finally checks the incremental (KV cache + conv window) path against the prefill. The byte checks stream one row block at a time; `--no-parity` drops the forward pass (which needs every matrix in float32) and keeps the exact checks. `scripts/test_export_lfm3.py` runs all of it, plus flipped bytes, header fields, refusals and the incremental path, on a fabricated `lfm3tiny` checkpoint.
