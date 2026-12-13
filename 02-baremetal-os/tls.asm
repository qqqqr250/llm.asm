; ============================================================================
; 02-baremetal-os/tls.asm - TLS 1.3 client (RFC 8446)
;
; Scope: TLS_AES_128_GCM_SHA256 with X25519 key exchange, no PSK, no client
; certificate. The handshake verifies the server's Finished MAC, so the
; channel is integrity protected against passive attackers and the transcript
; is authenticated. Certificate chains are NOT verified: the SHA-256
; fingerprint of the leaf certificate is printed so it can be pinned out of
; band. (A full chain/signature validator is future work.)
;
; The record layer rides on the TCP client in net.asm. net_tcp_input calls
; tls_rx_feed() for payload bytes while tls_active is set, and decrypted
; application data is handed to net_http_rx().
; ============================================================================

BITS 64
default rel

extern console_write
extern console_write_cstr
extern console_putc
extern sha256
extern sha256_init
extern sha256_update
extern sha256_final
extern hmac_sha256
extern hkdf_extract
extern tls_expand_label
extern aes128_init
extern aes128_gcm_seal
extern aes128_gcm_open
extern x25519
extern x25519_base
extern net_tcp_send_data
extern net_poll_once
extern net_now_ms
extern pit_delay_us
extern net_http_rx
extern tcp_done

global tls_connect
global tls_write
global tls_close
global tls_rx_feed
global tls_active

; ---------------------------------------------------------------------------
; Constants
; ---------------------------------------------------------------------------
TLS_STATE_IDLE      equ 0
TLS_STATE_HELLO     equ 1
TLS_STATE_HANDSHAKE equ 2
TLS_STATE_APP       equ 3

TLS_IN_CAP          equ 18432
TLS_HS_CAP          equ 17408

; ---------------------------------------------------------------------------
; Data
; ---------------------------------------------------------------------------
section .data

lbl_derived:    db "derived", 0
lbl_c_hs:       db "c hs traffic", 0
lbl_s_hs:       db "s hs traffic", 0
lbl_c_ap:       db "c ap traffic", 0
lbl_s_ap:       db "s ap traffic", 0
lbl_key:        db "key", 0
lbl_iv:         db "iv", 0
lbl_finished:   db "finished", 0

alpn_http11:    db "http/1.1"

tls_hrr_random:
    db 0xcf,0x21,0xad,0x74,0xe5,0x9a,0x61,0x11,0xbe,0x1d,0x8c,0x02,0x1e,0x65,0xb8,0x91
    db 0xc2,0xa2,0x11,0x16,0x7a,0xbb,0x8c,0x5e,0x07,0x9e,0x09,0xe2,0xc8,0xa8,0x33,0x9c

msg_tls_ok:     db "[tls] TLS 1.3 established (TLS_AES_128_GCM_SHA256, x25519)", 10, 0
msg_tls_cert:   db "[tls] server certificate SHA-256: ", 0
msg_tls_nover:  db "[tls] certificate signatures are not verified; compare the fingerprint", 10, 0
msg_tls_fail:   db "[tls] handshake failed", 10, 0
msg_tls_alert:  db "[tls] server sent a fatal alert", 10, 0
msg_tls_hrr:    db "[tls] HelloRetryRequest is not supported", 10, 0
msg_tls_badmac: db "[tls] bad record or MAC", 10, 0
msg_tls_ovf:    db "[tls] record buffer overflow", 10, 0
hexdigits:      db "0123456789abcdef"

; ---------------------------------------------------------------------------
; BSS
; ---------------------------------------------------------------------------
section .bss

align 8
tls_active:         resb 1
tls_state:          resb 1
tls_error:          resb 1
tls_server_finished: resb 1
tls_cert_requested: resb 1
tls_inner_type:     resb 1
tls_pad:            resb 3

tls_in_len:         resd 1
tls_hs_len:         resd 1
tls_hs_pos:         resd 1
tls_ch_len:         resd 1
tls_ch_hs_len:      resd 1

tls_rng_state:      resq 1
tls_cur:            resq 1
tls_seq:            resq 1

; crypto material
tls_client_random:  resb 32
tls_session_id:     resb 32
tls_priv:           resb 32
tls_pub:            resb 32
tls_peer_pub:       resb 32
tls_shared:         resb 32
tls_empty_hash:     resb 32
tls_zero32:         resb 32
tls_early:          resb 32
tls_derived:        resb 32
tls_hs_secret:      resb 32
tls_th:             resb 32
tls_c_hs:           resb 32
tls_s_hs:           resb 32
tls_master:         resb 32
tls_c_ap:           resb 32
tls_s_ap:           resb 32
tls_c_fin:          resb 32
tls_s_fin:          resb 32
tls_verify:         resb 32
tls_cert_fp:        resb 32
tls_transcript:     resb 112

tls_c_hs_key:       resb 16
tls_c_hs_iv:        resb 12
tls_s_hs_key:       resb 16
tls_s_hs_iv:        resb 12
tls_c_ap_key:       resb 16
tls_c_ap_iv:        resb 12
tls_s_ap_key:       resb 16
tls_s_ap_iv:        resb 12
tls_c_hs_ctx:       resb 192
tls_s_hs_ctx:       resb 192
tls_c_ap_ctx:       resb 192
tls_s_ap_ctx:       resb 192
tls_c_hs_seq:       resq 1
tls_s_hs_seq:       resq 1
tls_c_ap_seq:       resq 1
tls_s_ap_seq:       resq 1

tls_host:           resb 128
tls_ch_buf:         resb 1024
tls_rec_out:        resb 16640
tls_in_buf:         resb TLS_IN_CAP
tls_hs_buf:         resb TLS_HS_CAP
tls_hs_msg:         resb 128

; ---------------------------------------------------------------------------
section .text

; uint32 tls_get16(rdi=p)
tls_get16:
    movzx   eax, word [rdi]
    xchg    al, ah
    ret

; uint32 tls_get24(rdi=p)
tls_get24:
    movzx   eax, byte [rdi]
    shl     eax, 16
    movzx   ecx, byte [rdi + 1]
    shl     ecx, 8
    or      eax, ecx
    movzx   ecx, byte [rdi + 2]
    or      eax, ecx
    ret

; Builder primitives use tls_cur as a write cursor.
; void tls_w8(edi=byte)
tls_w8:
    mov     rax, [rel tls_cur]
    mov     [rax], dil
    inc     rax
    mov     [rel tls_cur], rax
    ret

; void tls_w16(edi=value) big-endian
tls_w16:
    mov     rax, [rel tls_cur]
    mov     edx, edi
    mov     [rax], dh
    mov     [rax + 1], dl
    add     rax, 2
    mov     [rel tls_cur], rax
    ret

; void tls_w24(edi=value) big-endian
tls_w24:
    mov     r8, [rel tls_cur]
    mov     eax, edi
    mov     edx, eax
    shr     edx, 16
    mov     [r8], dl
    mov     edx, eax
    shr     edx, 8
    mov     [r8 + 1], dl
    mov     [r8 + 2], al
    add     r8, 3
    mov     [rel tls_cur], r8
    ret

; void tls_wbytes(rdi=data, esi=len)
tls_wbytes:
    mov     rax, [rel tls_cur]
    mov     rcx, rsi
    mov     rsi, rdi
    mov     rdi, rax
    rep movsb
    mov     [rel tls_cur], rdi
    ret

; void tls_patch16(rdi=p, esi=value) big-endian
tls_patch16:
    mov     eax, esi
    xchg    al, ah
    mov     [rdi], ax
    ret

; ---------------------------------------------------------------------------
; Randomness: RDRAND on the AVX2 build, xorshift64* on the baseline builds.
; The SSE2 (Westmere) and AVX1 (Sandy Bridge) profiles predate RDRAND, so the
; instruction is not emitted there at all: isa-check rejects it statically, and
; on those CPUs it would fault even behind a runtime feature test.
; void tls_random(rdi=out, esi=len)  (len should be a multiple of 8)
; ---------------------------------------------------------------------------
tls_random:
    push    rbx
    push    r12
    mov     rbx, rdi
    mov     r12d, esi
    mov     rax, [rel tls_rng_state]
    test    rax, rax
    jnz     .loop
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    mov     [rel tls_rng_state], rax
.loop:
    test    r12d, r12d
    jz      .done
%if !AVX1 && !SSE2
    mov     ecx, 8
.try:
    rdrand  rax
    jc      .got
    dec     ecx
    jnz     .try
%endif
.mix:
    mov     rdx, rax
    shl     rdx, 13
    xor     rax, rdx
    mov     rdx, rax
    shr     rdx, 7
    xor     rax, rdx
    mov     rdx, rax
    shl     rdx, 17
    xor     rax, rdx
    mov     [rel tls_rng_state], rax
.got:
    mov     [rbx], rax
    add     rbx, 8
    sub     r12d, 8
    jmp     .loop
.done:
    pop     r12
    pop     rbx
    ret

; ---------------------------------------------------------------------------
; Transcript
; ---------------------------------------------------------------------------
; void tls_transcript_hash(rdi=out32) - non-destructive snapshot
tls_transcript_hash:
    push    rbx
    push    r12
    sub     rsp, 128
    mov     r12, rdi
    lea     rdi, [rsp]
    lea     rsi, [rel tls_transcript]
    mov     ecx, 112
    rep movsb
    lea     rdi, [rsp]
    mov     rsi, r12
    call    sha256_final
    add     rsp, 128
    pop     r12
    pop     rbx
    ret

; void tls_derive_key_iv(rdi=secret32, rsi=keyout, rdx=ivout)
tls_derive_key_iv:
    push    rbx
    push    r12
    push    r13
    mov     r12, rdi
    mov     r13, rsi
    mov     rbx, rdx
    mov     rdi, r12
    lea     rsi, [rel lbl_key]
    xor     edx, edx
    xor     ecx, ecx
    mov     r8, r13
    mov     r9d, 16
    call    tls_expand_label
    mov     rdi, r12
    lea     rsi, [rel lbl_iv]
    xor     edx, edx
    xor     ecx, ecx
    mov     r8, rbx
    mov     r9d, 12
    call    tls_expand_label
    pop     r13
    pop     r12
    pop     rbx
    ret

; void tls_derive_hs(void) - install handshake keys after ServerHello
tls_derive_hs:
    push    rbx
    push    r12
    push    r13

    xor     edi, edi
    xor     esi, esi
    lea     rdx, [rel tls_zero32]
    mov     ecx, 32
    lea     r8, [rel tls_early]
    call    hkdf_extract

    lea     rdi, [rel tls_early]
    lea     rsi, [rel lbl_derived]
    lea     rdx, [rel tls_empty_hash]
    mov     ecx, 32
    lea     r8, [rel tls_derived]
    mov     r9d, 32
    call    tls_expand_label

    lea     rdi, [rel tls_derived]
    mov     esi, 32
    lea     rdx, [rel tls_shared]
    mov     ecx, 32
    lea     r8, [rel tls_hs_secret]
    call    hkdf_extract

    lea     rdi, [rel tls_th]
    call    tls_transcript_hash

    lea     rdi, [rel tls_hs_secret]
    lea     rsi, [rel lbl_c_hs]
    lea     rdx, [rel tls_th]
    mov     ecx, 32
    lea     r8, [rel tls_c_hs]
    mov     r9d, 32
    call    tls_expand_label

    lea     rdi, [rel tls_hs_secret]
    lea     rsi, [rel lbl_s_hs]
    lea     rdx, [rel tls_th]
    mov     ecx, 32
    lea     r8, [rel tls_s_hs]
    mov     r9d, 32
    call    tls_expand_label

    lea     rdi, [rel tls_c_hs]
    lea     rsi, [rel tls_c_hs_key]
    lea     rdx, [rel tls_c_hs_iv]
    call    tls_derive_key_iv
    lea     rdi, [rel tls_s_hs]
    lea     rsi, [rel tls_s_hs_key]
    lea     rdx, [rel tls_s_hs_iv]
    call    tls_derive_key_iv

    lea     rdi, [rel tls_c_hs]
    lea     rsi, [rel lbl_finished]
    xor     edx, edx
    xor     ecx, ecx
    lea     r8, [rel tls_c_fin]
    mov     r9d, 32
    call    tls_expand_label
    lea     rdi, [rel tls_s_hs]
    lea     rsi, [rel lbl_finished]
    xor     edx, edx
    xor     ecx, ecx
    lea     r8, [rel tls_s_fin]
    mov     r9d, 32
    call    tls_expand_label

    lea     rdi, [rel tls_c_hs_ctx]
    lea     rsi, [rel tls_c_hs_key]
    call    aes128_init
    lea     rdi, [rel tls_s_hs_ctx]
    lea     rsi, [rel tls_s_hs_key]
    call    aes128_init

    mov     qword [rel tls_c_hs_seq], 0
    mov     qword [rel tls_s_hs_seq], 0

    pop     r13
    pop     r12
    pop     rbx
    ret

; void tls_derive_app(void) - after client Finished
tls_derive_app:
    push    rbx
    push    r12
    push    r13

    lea     rdi, [rel tls_hs_secret]
    lea     rsi, [rel lbl_derived]
    lea     rdx, [rel tls_empty_hash]
    mov     ecx, 32
    lea     r8, [rel tls_derived]
    mov     r9d, 32
    call    tls_expand_label

    lea     rdi, [rel tls_derived]
    mov     esi, 32
    lea     rdx, [rel tls_zero32]
    mov     ecx, 32
    lea     r8, [rel tls_master]
    call    hkdf_extract

    lea     rdi, [rel tls_th]
    call    tls_transcript_hash

    lea     rdi, [rel tls_master]
    lea     rsi, [rel lbl_c_ap]
    lea     rdx, [rel tls_th]
    mov     ecx, 32
    lea     r8, [rel tls_c_ap]
    mov     r9d, 32
    call    tls_expand_label
    lea     rdi, [rel tls_master]
    lea     rsi, [rel lbl_s_ap]
    lea     rdx, [rel tls_th]
    mov     ecx, 32
    lea     r8, [rel tls_s_ap]
    mov     r9d, 32
    call    tls_expand_label

    lea     rdi, [rel tls_c_ap]
    lea     rsi, [rel tls_c_ap_key]
    lea     rdx, [rel tls_c_ap_iv]
    call    tls_derive_key_iv
    lea     rdi, [rel tls_s_ap]
    lea     rsi, [rel tls_s_ap_key]
    lea     rdx, [rel tls_s_ap_iv]
    call    tls_derive_key_iv

    lea     rdi, [rel tls_c_ap_ctx]
    lea     rsi, [rel tls_c_ap_key]
    call    aes128_init
    lea     rdi, [rel tls_s_ap_ctx]
    lea     rsi, [rel tls_s_ap_key]
    call    aes128_init

    mov     qword [rel tls_c_ap_seq], 0
    mov     qword [rel tls_s_ap_seq], 0

    pop     r13
    pop     r12
    pop     rbx
    ret

; ---------------------------------------------------------------------------
; ClientHello
; ---------------------------------------------------------------------------
tls_build_clienthello:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    ; Clear record header space (patched later).
    lea     rax, [rel tls_ch_buf]
    mov     qword [rax], 0

    lea     r12, [rel tls_ch_buf + 5]     ; handshake start
    mov     byte [r12], 1                 ; ClientHello
    mov     byte [r12 + 1], 0
    mov     byte [r12 + 2], 0
    mov     byte [r12 + 3], 0
    lea     r13, [r12 + 4]                ; body start
    mov     [rel tls_cur], r13

    call    tls_w16_imm_0303
    ; client random
    lea     rdi, [rel tls_client_random]
    mov     esi, 32
    call    tls_wbytes
    ; legacy session id
    mov     edi, 32
    call    tls_w8
    lea     rdi, [rel tls_session_id]
    mov     esi, 32
    call    tls_wbytes
    ; cipher suites: TLS_AES_128_GCM_SHA256
    mov     edi, 2
    call    tls_w16
    mov     edi, 0x1301
    call    tls_w16
    ; compression methods: null
    mov     edi, 1
    call    tls_w8
    xor     edi, edi
    call    tls_w8
    ; extensions length placeholder
    mov     r14, [rel tls_cur]
    xor     edi, edi
    call    tls_w16

    ; --- server_name ---
    lea     rdi, [rel tls_host]
    call    tls_strlen
    mov     r15, rax
    mov     edi, 0
    call    tls_w16
    lea     edi, [r15 + 5]
    call    tls_w16
    lea     edi, [r15 + 3]
    call    tls_w16
    xor     edi, edi
    call    tls_w8
    mov     edi, r15d
    call    tls_w16
    lea     rdi, [rel tls_host]
    mov     esi, r15d
    call    tls_wbytes

    ; --- supported_groups: x25519 ---
    mov     edi, 0x000a
    call    tls_w16
    mov     edi, 4
    call    tls_w16
    mov     edi, 2
    call    tls_w16
    mov     edi, 0x001d
    call    tls_w16

    ; --- signature_algorithms ---
    mov     edi, 0x000d
    call    tls_w16
    mov     edi, 16
    call    tls_w16
    mov     edi, 14
    call    tls_w16
    mov     edi, 0x0804
    call    tls_w16
    mov     edi, 0x0805
    call    tls_w16
    mov     edi, 0x0806
    call    tls_w16
    mov     edi, 0x0403
    call    tls_w16
    mov     edi, 0x0503
    call    tls_w16
    mov     edi, 0x0603
    call    tls_w16
    mov     edi, 0x0807
    call    tls_w16

    ; --- supported_versions: TLS 1.3 ---
    mov     edi, 0x002b
    call    tls_w16
    mov     edi, 3
    call    tls_w16
    mov     edi, 2
    call    tls_w8
    mov     edi, 0x0304
    call    tls_w16

    ; --- key_share: x25519 ---
    mov     edi, 0x0033
    call    tls_w16
    mov     edi, 38
    call    tls_w16
    mov     edi, 36
    call    tls_w16
    mov     edi, 0x001d
    call    tls_w16
    mov     edi, 32
    call    tls_w16
    lea     rdi, [rel tls_pub]
    mov     esi, 32
    call    tls_wbytes

    ; --- ALPN h2? no: http/1.1 ---
    mov     edi, 0x0010
    call    tls_w16
    mov     edi, 11
    call    tls_w16
    mov     edi, 9
    call    tls_w16
    mov     edi, 8
    call    tls_w8
    lea     rdi, [rel alpn_http11]
    mov     esi, 8
    call    tls_wbytes

    ; patch extensions length
    mov     rax, [rel tls_cur]
    sub     rax, r14
    sub     rax, 2
    mov     rsi, rax
    mov     rdi, r14
    call    tls_patch16

    ; patch handshake length (body length)
    mov     rax, [rel tls_cur]
    lea     rcx, [r12 + 4]
    sub     rax, rcx
    mov     rdi, r12
    add     rdi, 1
    mov     esi, eax
    call    tls_w24_ret

    ; handshake total = 4 + body
    mov     rax, [rel tls_cur]
    sub     rax, r12
    mov     [rel tls_ch_hs_len], eax

    ; record header
    lea     rdi, [rel tls_ch_buf]
    mov     byte [rdi], 22
    mov     byte [rdi + 1], 3
    mov     byte [rdi + 2], 3
    mov     esi, eax
    add     esi, 5
    mov     [rel tls_ch_len], esi
    mov     eax, [rel tls_ch_hs_len]
    xchg    al, ah
    mov     [rdi + 3], ax

    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; helper: write 0x0303 and return
tls_w16_imm_0303:
    mov     edi, 0x0303
    call    tls_w16
    ret

; void tls_w24_ret(rdi=p, esi=value) - patch a 24-bit big-endian field
tls_w24_ret:
    mov     eax, esi
    mov     edx, eax
    shr     edx, 16
    mov     [rdi], dl
    mov     edx, eax
    shr     edx, 8
    mov     [rdi + 1], dl
    mov     [rdi + 2], al
    ret

; uint64 tls_strlen(rdi=s)
tls_strlen:
    xor     eax, eax
.lp:
    cmp     byte [rdi + rax], 0
    je      .done
    inc     rax
    cmp     rax, 127
    jb      .lp
.done:
    ret

; ---------------------------------------------------------------------------
; Record layer
; ---------------------------------------------------------------------------
; Build nonce = iv XOR seq into rdi (12 bytes).
; void tls_nonce(rdi=nonce12, rsi=iv12, rdx=seqptr)
tls_nonce:
    mov     rax, [rsi]
    mov     [rdi], rax
    mov     eax, [rsi + 8]
    mov     [rdi + 8], eax
    mov     rax, [rdx]
    bswap   rax
    xor     [rdi + 4], rax
    ret

; int tls_seal_record(rdi=out, esi=inner_type, rdx=content, ecx=len,
;                     r8=ctx, r9=iv, r10=seqptr) -> eax total / 0
tls_seal_record:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 112
    mov     r12, rdi
    mov     r13, rdx
    mov     r14d, ecx
    mov     r15, r8
    mov     rbx, r9
    mov     rbp, r10
    mov     [rsp + 104], esi        ; inner type

    mov     byte [r12], 23
    mov     byte [r12 + 1], 3
    mov     byte [r12 + 2], 3
    lea     eax, [r14 + 17]         ; content + inner type + tag
    xchg    al, ah
    mov     [r12 + 3], ax

    lea     rdi, [r12 + 5]
    mov     rsi, r13
    mov     ecx, r14d
    rep movsb

    ; TLSInnerPlaintext = content || inner type (type goes last)
    mov     al, [rsp + 104]
    mov     [r12 + 5 + r14], al

    lea     rdi, [rsp]
    mov     rsi, rbx
    mov     rdx, rbp
    call    tls_nonce

    lea     rax, [rsp]
    mov     [rsp + 16], rax         ; nonce
    mov     qword [rsp + 24], 12
    mov     [rsp + 32], r12         ; aad = header
    mov     qword [rsp + 40], 5
    lea     rax, [r12 + 5]
    mov     [rsp + 48], rax         ; input
    lea     rax, [r14 + 1]
    mov     [rsp + 56], rax
    mov     [rsp + 64], rax         ; not used, overwritten below
    lea     rax, [r12 + 5]
    mov     [rsp + 64], rax         ; output = input (in place)
    lea     rax, [r12 + 6]
    add     rax, r14
    mov     [rsp + 72], rax         ; tag
    mov     rax, [rsp + 56]
    ; fix: rsp+40 overlaps? layout: nonce 0..15, args at 16..79
    ; args: +16 nonce, +24 noncelen, +32 aad, +40 aadlen, +48 in,
    ;       +56 inlen, +64 out, +72 tag
    mov     qword [rsp + 56], rax

    mov     rdi, r15
    lea     rsi, [rsp + 16]
    call    aes128_gcm_seal
    test    eax, eax
    jz      .fail
    inc     qword [rbp]
    lea     eax, [r14 + 22]
    jmp     .out
.fail:
    xor     eax, eax
.out:
    add     rsp, 112
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; int tls_open_record(rdi=rec, esi=total, rdx=ctx, rcx=iv, r8=seqptr)
;   -> eax content length, or -1. Inner type in tls_inner_type.
tls_open_record:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 112
    mov     r12, rdi
    mov     r13d, esi
    mov     r14, rdx
    mov     r15, rcx
    mov     rbx, r8

    sub     r13d, 21                ; ciphertext length (content + inner)
    js      .fail

    lea     rdi, [rsp]
    mov     rsi, r15
    mov     rdx, rbx
    call    tls_nonce

    lea     rax, [rsp]
    mov     [rsp + 16], rax
    mov     qword [rsp + 24], 12
    mov     [rsp + 32], r12
    mov     qword [rsp + 40], 5
    lea     rax, [r12 + 5]
    mov     [rsp + 48], rax
    mov     [rsp + 56], r13
    mov     [rsp + 64], rax
    lea     rax, [r12 + 5]
    add     rax, r13
    mov     [rsp + 72], rax

    mov     rdi, r14
    lea     rsi, [rsp + 16]
    call    aes128_gcm_open
    test    eax, eax
    jz      .fail
    inc     qword [rbx]

    test    r13d, r13d
    jz      .fail
    lea     rax, [r12 + 4]
    add     rax, r13
    mov     al, [rax]
    mov     [rel tls_inner_type], al
    mov     eax, r13d
    dec     eax
    jmp     .out
.fail:
    mov     eax, -1
.out:
    add     rsp, 112
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ---------------------------------------------------------------------------
; ServerHello
; ---------------------------------------------------------------------------
; void tls_parse_server_hello(rdi=msg, esi=len)
tls_parse_server_hello:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    cmp     esi, 4 + 35
    jb      .fail
    cmp     byte [rdi], 2
    jne     .fail

    lea     rbx, [rdi + 4]          ; body
    ; HRR detection
    lea     rsi, [rbx + 2]
    lea     rdi, [rel tls_hrr_random]
    mov     ecx, 32
.hrr_cmp:
    mov     al, [rsi]
    cmp     al, [rdi]
    jne     .not_hrr
    inc     rsi
    inc     rdi
    dec     ecx
    jnz     .hrr_cmp
    lea     rdi, [rel msg_tls_hrr]
    call    console_write_cstr
    jmp     .fail
.not_hrr:

    movzx   eax, byte [rbx + 34]    ; session id length
    lea     r12, [rbx + 35]
    add     r12, rax                ; cipher suite
    movzx   eax, word [r12]
    xchg    al, ah
    cmp     ax, 0x1301
    jne     .fail
    lea     r12, [r12 + 3]          ; extensions length
    movzx   eax, word [r12]
    xchg    al, ah
    add     r12, 2
    lea     r14, [r12 + rax]        ; extensions end

    xor     r15d, r15d              ; keyshare found
.ext_loop:
    cmp     r12, r14
    jae     .ext_done
    mov     rdi, r12
    call    tls_get16
    mov     r13d, eax               ; ext type
    mov     rdi, r12
    add     rdi, 2
    call    tls_get16               ; ext len
    lea     rbx, [r12 + 4]          ; data
    cmp     r13d, 0x0033
    jne     .not_ks
    ; key_share
    mov     rdi, rbx
    call    tls_get16
    cmp     ax, 0x001d
    jne     .ext_next
    mov     rdi, rbx
    add     rdi, 2
    call    tls_get16
    cmp     ax, 32
    jne     .ext_next
    lea     rsi, [rbx + 4]
    lea     rdi, [rel tls_peer_pub]
    mov     ecx, 32
    rep movsb
    mov     r15d, 1
    jmp     .ext_next
.not_ks:
.ext_next:
    mov     rdi, r12
    add     rdi, 2
    call    tls_get16
    lea     r12, [r12 + 4]
    add     r12, rax
    jmp     .ext_loop
.ext_done:
    test    r15d, r15d
    jz      .fail

    lea     rdi, [rel tls_shared]
    lea     rsi, [rel tls_priv]
    lea     rdx, [rel tls_peer_pub]
    call    x25519

    call    tls_derive_hs
    mov     byte [rel tls_state], TLS_STATE_HANDSHAKE
    jmp     .ok
.fail:
    mov     byte [rel tls_error], 1
.ok:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ---------------------------------------------------------------------------
; Certificate message -> leaf fingerprint
; void tls_cert_fingerprint(rdi=msg, esi=len)
; ---------------------------------------------------------------------------
tls_cert_fingerprint:
    push    rbx
    push    r12
    push    r13
    mov     r12, rdi
    mov     r13d, esi
    cmp     r13d, 4 + 4
    jb      .done
    lea     rbx, [r12 + 4]          ; body
    movzx   eax, byte [rbx]         ; context length
    lea     rbx, [rbx + 1]
    add     rbx, rax
    ; certificate_list length
    mov     rdi, rbx
    call    tls_get24
    add     rbx, 3
    ; first entry
    mov     rdi, rbx
    call    tls_get24
    mov     rsi, rax                ; cert length
    add     rbx, 3
    ; bounds check against message end
    lea     rax, [r12 + r13]        ; msg end
    lea     rcx, [rbx + rsi]
    cmp     rcx, rax
    ja      .done
    test    rsi, rsi
    jz      .done
    mov     rdi, rbx
    lea     rdx, [rel tls_cert_fp]
    call    sha256
.done:
    pop     r13
    pop     r12
    pop     rbx
    ret

; ---------------------------------------------------------------------------
; Handshake message processing (decrypted flight)
; ---------------------------------------------------------------------------
tls_hs_process:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
.loop:
    mov     eax, [rel tls_hs_len]
    mov     ecx, [rel tls_hs_pos]
    sub     eax, ecx
    cmp     eax, 4
    jb      .done
    lea     rbx, [rel tls_hs_buf]
    add     rbx, rcx
    movzx   r12d, byte [rbx]        ; type
    lea     rdi, [rbx + 1]
    call    tls_get24
    mov     r13d, eax               ; body len
    lea     ecx, [r13d + 4]         ; message len
    mov     eax, [rel tls_hs_len]
    sub     eax, [rel tls_hs_pos]
    cmp     eax, ecx
    jb      .done

    cmp     r12d, 20                ; Finished
    je      .finished

    ; transcript += message
    lea     rdi, [rel tls_transcript]
    mov     rsi, rbx
    mov     edx, ecx
    call    sha256_update

    cmp     r12d, 11                ; Certificate
    jne     .not_cert
    mov     rdi, rbx
    lea     esi, [r13d + 4]
    call    tls_cert_fingerprint
    jmp     .advance
.not_cert:
    cmp     r12d, 13                ; CertificateRequest
    jne     .advance
    mov     byte [rel tls_cert_requested], 1
.advance:
    mov     eax, r13d
    add     eax, 4
    add     [rel tls_hs_pos], eax
    jmp     .loop

.finished:
    cmp     r13d, 32
    jne     .bad
    lea     rdi, [rel tls_th]
    call    tls_transcript_hash
    lea     rdi, [rel tls_s_fin]
    mov     esi, 32
    lea     rdx, [rel tls_th]
    mov     ecx, 32
    lea     r8, [rel tls_verify]
    call    hmac_sha256
    ; constant-time compare
    mov     rax, [rbx + 4]
    xor     rax, [rel tls_verify]
    mov     rcx, [rbx + 12]
    xor     rcx, [rel tls_verify + 8]
    or      rax, rcx
    mov     rcx, [rbx + 20]
    xor     rcx, [rel tls_verify + 16]
    or      rax, rcx
    mov     rcx, [rbx + 28]
    xor     rcx, [rel tls_verify + 24]
    or      rax, rcx
    jnz     .bad
    ; transcript += Finished
    lea     rdi, [rel tls_transcript]
    mov     rsi, rbx
    mov     edx, 36
    call    sha256_update
    mov     byte [rel tls_server_finished], 1
    add     [rel tls_hs_pos], 36
    jmp     .loop

.bad:
    mov     byte [rel tls_error], 1
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ---------------------------------------------------------------------------
; Record processing
; ---------------------------------------------------------------------------
; void tls_process_record(rdi=rec, esi=total)
tls_process_record:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     rbx, rdi
    mov     r12d, esi

    movzx   r13d, byte [rbx]
    cmp     r13d, 20                ; ChangeCipherSpec (compat)
    je      .done
    cmp     r13d, 21                ; Alert
    je      .alert

    cmp     byte [rel tls_state], TLS_STATE_HELLO
    je      .plain_hello

    ; Encrypted record: pick the traffic keys for the current phase.
    cmp     byte [rel tls_state], TLS_STATE_APP
    jae     .use_app
    lea     rdx, [rel tls_s_hs_ctx]
    lea     rcx, [rel tls_s_hs_iv]
    lea     r8, [rel tls_s_hs_seq]
    jmp     .decrypt
.use_app:
    lea     rdx, [rel tls_s_ap_ctx]
    lea     rcx, [rel tls_s_ap_iv]
    lea     r8, [rel tls_s_ap_seq]
.decrypt:
    mov     rdi, rbx
    mov     esi, r12d
    call    tls_open_record
    test    eax, eax
    js      .badmac
    mov     r13d, eax               ; content length
    movzx   r14d, byte [rel tls_inner_type]
    cmp     r14d, 23
    je      .appdata
    cmp     r14d, 22
    je      .handshake
    cmp     r14d, 21
    je      .alert
    jmp     .done

.appdata:
    cmp     byte [rel tls_state], TLS_STATE_APP
    jne     .badmac
    lea     rdi, [rbx + 5]
    mov     esi, r13d
    call    net_http_rx
    jmp     .done

.handshake:
    cmp     byte [rel tls_state], TLS_STATE_APP
    jae     .done                   ; post-handshake messages: ignore
    mov     eax, [rel tls_hs_len]
    add     eax, r13d
    cmp     eax, TLS_HS_CAP
    ja      .overflow
    lea     rdi, [rel tls_hs_buf]
    mov     eax, [rel tls_hs_len]
    add     rdi, rax
    lea     rsi, [rbx + 5]
    mov     ecx, r13d
    rep movsb
    add     [rel tls_hs_len], r13d
    call    tls_hs_process
    jmp     .done

.plain_hello:
    cmp     r13d, 22
    jne     .done
    mov     r14d, r12d
    sub     r14d, 5
    test    r14d, r14d
    jle     .done
    ; transcript += ServerHello
    lea     rdi, [rel tls_transcript]
    lea     rsi, [rbx + 5]
    mov     edx, r14d
    call    sha256_update
    lea     rdi, [rbx + 5]
    mov     esi, r14d
    call    tls_parse_server_hello
    jmp     .done

.alert:
    ; Ignore close_notify (level/description 1,0); anything else is fatal.
    mov     eax, r12d
    sub     eax, 5
    cmp     eax, 2
    jb      .fatal_alert
    cmp     byte [rbx + 6], 0
    jne     .fatal_alert
    ; close_notify: peer is done sending
    mov     byte [rel tcp_done], 1
    jmp     .done
.fatal_alert:
    mov     byte [rel tls_error], 1
    mov     byte [rel tls_active], 0
    lea     rdi, [rel msg_tls_alert]
    call    console_write_cstr
    jmp     .done

.badmac:
    mov     byte [rel tls_error], 1
    lea     rdi, [rel msg_tls_badmac]
    call    console_write_cstr
    jmp     .done
.overflow:
    mov     byte [rel tls_error], 1
    lea     rdi, [rel msg_tls_ovf]
    call    console_write_cstr
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ---------------------------------------------------------------------------
; RX entry: append bytes and drain complete records.
; void tls_rx_feed(rdi=data, esi=len)
; ---------------------------------------------------------------------------
tls_rx_feed:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi
    test    r13d, r13d
    jz      .done

    mov     eax, [rel tls_in_len]
    mov     ecx, TLS_IN_CAP
    sub     ecx, eax
    cmp     ecx, r13d
    jb      .overflow
    lea     rdi, [rel tls_in_buf]
    add     rdi, rax
    mov     rsi, r12
    mov     ecx, r13d
    rep movsb
    add     [rel tls_in_len], r13d

.drain:
    mov     eax, [rel tls_in_len]
    cmp     eax, 5
    jb      .done
    lea     rbx, [rel tls_in_buf]
    mov     rdi, rbx
    add     rdi, 3
    call    tls_get16
    mov     r14d, eax               ; payload length
    mov     r15d, r14d
    add     r15d, 5                 ; total
    cmp     eax, TLS_IN_CAP - 5
    ja      .overflow
    mov     eax, [rel tls_in_len]
    cmp     eax, r15d
    jb      .done

    mov     rdi, rbx
    mov     esi, r15d
    call    tls_process_record

    ; consume
    mov     eax, [rel tls_in_len]
    sub     eax, r15d
    mov     [rel tls_in_len], eax
    test    eax, eax
    jz      .drain
    ; move remainder to the front
    mov     rdi, rbx
    lea     rsi, [rbx + r15]
    mov     ecx, eax
    rep movsb
    jmp     .drain
.overflow:
    mov     byte [rel tls_error], 1
    lea     rdi, [rel msg_tls_ovf]
    call    console_write_cstr
    mov     dword [rel tls_in_len], 0
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ---------------------------------------------------------------------------
; Plain record sender
; void tls_send_plain(edi=type, rsi=data, edx=len) -> eax 0/-1
; ---------------------------------------------------------------------------
tls_send_plain:
    push    rbx
    push    r12
    push    r13
    mov     r12d, edi
    mov     r13, rsi
    mov     ebx, edx
    lea     rdi, [rel tls_rec_out]
    mov     byte [rdi], r12b
    mov     byte [rdi + 1], 3
    mov     byte [rdi + 2], 3
    mov     eax, ebx
    xchg    al, ah
    mov     [rdi + 3], ax
    lea     rdi, [rel tls_rec_out + 5]
    mov     rsi, r13
    mov     ecx, ebx
    rep movsb
    lea     rdi, [rel tls_rec_out]
    lea     esi, [rbx + 5]
    call    net_tcp_send_data
    pop     r13
    pop     r12
    pop     rbx
    ret

; void tls_print_cert(void)
tls_print_cert:
    push    rbx
    push    r12
    push    r13
    lea     rdi, [rel msg_tls_cert]
    call    console_write_cstr
    lea     rbx, [rel tls_cert_fp]
    lea     r13, [rel hexdigits]
    mov     r12d, 32
.lp:
    movzx   eax, byte [rbx]
    mov     ecx, eax
    shr     ecx, 4
    movzx   edi, byte [r13 + rcx]
    call    console_putc
    movzx   eax, byte [rbx]
    mov     ecx, eax
    and     ecx, 15
    movzx   edi, byte [r13 + rcx]
    call    console_putc
    inc     rbx
    dec     r12d
    jnz     .lp
    mov     edi, 10
    call    console_putc
    lea     rdi, [rel msg_tls_nover]
    call    console_write_cstr
    pop     r13
    pop     r12
    pop     rbx
    ret

; ---------------------------------------------------------------------------
; int tls_connect(rdi=hostname) -> eax 0 ok / -1
; Assumes the TCP connection is already established.
; ---------------------------------------------------------------------------
tls_connect:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    ; copy hostname for SNI
    lea     rsi, [rdi]
    lea     rdi, [rel tls_host]
    mov     ecx, 127
.copy:
    mov     al, [rsi]
    test    al, al
    jz      .copied
    mov     [rdi], al
    inc     rsi
    inc     rdi
    dec     ecx
    jnz     .copy
    mov     byte [rdi], 0
.copied:
    mov     byte [rdi], 0

    ; reset state
    mov     byte [rel tls_active], 1
    mov     byte [rel tls_state], TLS_STATE_IDLE
    mov     byte [rel tls_error], 0
    mov     byte [rel tls_server_finished], 0
    mov     byte [rel tls_cert_requested], 0
    mov     dword [rel tls_in_len], 0
    mov     dword [rel tls_hs_len], 0
    mov     dword [rel tls_hs_pos], 0
    mov     qword [rel tls_c_hs_seq], 0
    mov     qword [rel tls_s_hs_seq], 0
    mov     qword [rel tls_c_ap_seq], 0
    mov     qword [rel tls_s_ap_seq], 0
    mov     qword [rel tls_rng_state], 0

    ; empty transcript hash constant
    xor     edi, edi
    xor     esi, esi
    lea     rdx, [rel tls_empty_hash]
    call    sha256

    ; random material
    lea     rdi, [rel tls_client_random]
    mov     esi, 32
    call    tls_random
    lea     rdi, [rel tls_session_id]
    mov     esi, 32
    call    tls_random
    lea     rdi, [rel tls_priv]
    mov     esi, 32
    call    tls_random
    lea     rdi, [rel tls_pub]
    lea     rsi, [rel tls_priv]
    call    x25519_base

    ; transcript starts with ClientHello
    lea     rdi, [rel tls_transcript]
    call    sha256_init
    call    tls_build_clienthello
    lea     rdi, [rel tls_transcript]
    lea     rsi, [rel tls_ch_buf + 5]
    mov     edx, [rel tls_ch_hs_len]
    call    sha256_update

    mov     byte [rel tls_state], TLS_STATE_HELLO

    ; send ClientHello
    lea     rdi, [rel tls_ch_buf]
    mov     esi, [rel tls_ch_len]
    call    net_tcp_send_data
    test    eax, eax
    js      .fail

    ; middlebox-compat ChangeCipherSpec
    mov     edi, 20
    lea     rsi, [rel ccs_byte]
    mov     edx, 1
    call    tls_send_plain
    test    eax, eax
    js      .fail

    ; wait for ServerHello
    call    net_now_ms
    lea     r15, [rax + 20000]
.wait_sh:
    call    net_poll_once
    cmp     byte [rel tls_state], TLS_STATE_HANDSHAKE
    jae     .got_sh
    cmp     byte [rel tls_error], 0
    jne     .fail
    call    net_now_ms
    cmp     rax, r15
    jae     .fail
    mov     edi, 1000
    call    pit_delay_us
    jmp     .wait_sh

.got_sh:
    ; wait for server Finished
    call    net_now_ms
    lea     r15, [rax + 20000]
.wait_fin:
    call    net_poll_once
    cmp     byte [rel tls_server_finished], 0
    jne     .got_fin
    cmp     byte [rel tls_error], 0
    jne     .fail
    call    net_now_ms
    cmp     rax, r15
    jae     .fail
    mov     edi, 1000
    call    pit_delay_us
    jmp     .wait_fin

.got_fin:
    ; Optional empty client Certificate when the server asked for one.
    cmp     byte [rel tls_cert_requested], 0
    je      .send_finished
    lea     rdi, [rel tls_hs_msg]
    mov     byte [rdi], 11
    mov     byte [rdi + 1], 0
    mov     byte [rdi + 2], 0
    mov     byte [rdi + 3], 4
    mov     dword [rdi + 4], 0
    lea     rdi, [rel tls_transcript]
    lea     rsi, [rel tls_hs_msg]
    mov     edx, 8
    call    sha256_update
    lea     rdi, [rel tls_rec_out]
    mov     esi, 22
    lea     rdx, [rel tls_hs_msg]
    mov     ecx, 8
    lea     r8, [rel tls_c_hs_ctx]
    lea     r9, [rel tls_c_hs_iv]
    lea     r10, [rel tls_c_hs_seq]
    call    tls_seal_record
    test    eax, eax
    jz      .fail
    lea     rdi, [rel tls_rec_out]
    mov     esi, eax
    call    net_tcp_send_data
    test    eax, eax
    js      .fail

.send_finished:
    ; client Finished verify_data
    lea     rdi, [rel tls_th]
    call    tls_transcript_hash
    lea     rdi, [rel tls_c_fin]
    mov     esi, 32
    lea     rdx, [rel tls_th]
    mov     ecx, 32
    lea     r8, [rel tls_verify]
    call    hmac_sha256

    lea     rdi, [rel tls_hs_msg]
    mov     byte [rdi], 20
    mov     byte [rdi + 1], 0
    mov     byte [rdi + 2], 0
    mov     byte [rdi + 3], 32
    lea     rdi, [rel tls_hs_msg + 4]
    lea     rsi, [rel tls_verify]
    mov     ecx, 32
    rep movsb

    ; Application traffic secrets use the transcript through the *server*
    ; Finished, so derive them before appending the client Finished.
    call    tls_derive_app

    ; transcript += client Finished
    lea     rdi, [rel tls_transcript]
    lea     rsi, [rel tls_hs_msg]
    mov     edx, 36
    call    sha256_update

    ; send encrypted Finished under the client handshake key
    lea     rdi, [rel tls_rec_out]
    mov     esi, 22
    lea     rdx, [rel tls_hs_msg]
    mov     ecx, 36
    lea     r8, [rel tls_c_hs_ctx]
    lea     r9, [rel tls_c_hs_iv]
    lea     r10, [rel tls_c_hs_seq]
    call    tls_seal_record
    test    eax, eax
    jz      .fail
    lea     rdi, [rel tls_rec_out]
    mov     esi, eax
    call    net_tcp_send_data
    test    eax, eax
    js      .fail

    ; application traffic keys
    mov     byte [rel tls_state], TLS_STATE_APP

    lea     rdi, [rel msg_tls_ok]
    call    console_write_cstr
    call    tls_print_cert

    xor     eax, eax
    jmp     .out

.fail:
    mov     byte [rel tls_active], 0
    lea     rdi, [rel msg_tls_fail]
    call    console_write_cstr
    mov     eax, -1
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ---------------------------------------------------------------------------
; int tls_write(rdi=data, esi=len) -> eax 0/-1
; ---------------------------------------------------------------------------
tls_write:
    push    rbx
    push    r12
    push    r13
    push    r14
    mov     r12, rdi
    mov     r13d, esi
.loop:
    test    r13d, r13d
    jz      .ok
    mov     r14d, 8192
    cmp     r13d, r14d
    jae     .chunk
    mov     r14d, r13d
.chunk:
    lea     rdi, [rel tls_rec_out]
    mov     esi, 23
    mov     rdx, r12
    mov     ecx, r14d
    lea     r8, [rel tls_c_ap_ctx]
    lea     r9, [rel tls_c_ap_iv]
    lea     r10, [rel tls_c_ap_seq]
    call    tls_seal_record
    test    eax, eax
    jz      .fail
    lea     rdi, [rel tls_rec_out]
    mov     esi, eax
    call    net_tcp_send_data
    test    eax, eax
    js      .fail
    add     r12, r14
    sub     r13d, r14d
    jmp     .loop
.ok:
    xor     eax, eax
    jmp     .out
.fail:
    mov     eax, -1
.out:
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ---------------------------------------------------------------------------
; void tls_close(void) - send close_notify, then let TCP close.
; ---------------------------------------------------------------------------
tls_close:
    push    rbx
    cmp     byte [rel tls_active], 0
    je      .done
    cmp     byte [rel tls_state], TLS_STATE_APP
    jb      .clear
    lea     rdi, [rel tls_rec_out]
    mov     esi, 23
    lea     rdx, [rel close_notify]
    mov     ecx, 2
    lea     r8, [rel tls_c_ap_ctx]
    lea     r9, [rel tls_c_ap_iv]
    lea     r10, [rel tls_c_ap_seq]
    call    tls_seal_record
    test    eax, eax
    jz      .clear
    lea     rdi, [rel tls_rec_out]
    mov     esi, eax
    call    net_tcp_send_data
.clear:
    mov     byte [rel tls_active], 0
.done:
    pop     rbx
    ret

section .data
ccs_byte:      db 1
close_notify:  db 1, 0
