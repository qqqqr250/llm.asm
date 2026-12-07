; ============================================================================
; 02-baremetal-os/crypto.asm - SHA-256, HMAC-SHA256, HKDF and the TLS 1.3
; HKDF-Expand-Label helper used by the TLS 1.3 client.
;
; Everything here is plain 64-bit code with the SysV register convention used
; by the rest of the kernel. No allocation, no libc: buffers are caller-owned.
; ============================================================================

BITS 64
default rel

extern console_write_cstr
extern console_putc

global sha256_init
global sha256_update
global sha256_final
global sha256
global hmac_sha256
global hkdf_extract
global hkdf_expand
global tls_expand_label
global aes128_init
global aes128_encrypt
global aes128_ctr_xor
global aes128_gcm_seal
global aes128_gcm_open
global crypto_selftest

; ---------------------------------------------------------------------------
; SHA-256
; ---------------------------------------------------------------------------
; context layout (112 bytes):
;   +0   32  h[8]
;   +32  64  buf[64]
;   +96   8  total bytes fed
;   +104  4  bytes currently in buf

section .text

; void sha256_init(rdi=ctx)
sha256_init:
    mov     eax, 0x6a09e667
    mov     [rdi + 0], eax
    mov     eax, 0xbb67ae85
    mov     [rdi + 4], eax
    mov     eax, 0x3c6ef372
    mov     [rdi + 8], eax
    mov     eax, 0xa54ff53a
    mov     [rdi + 12], eax
    mov     eax, 0x510e527f
    mov     [rdi + 16], eax
    mov     eax, 0x9b05688c
    mov     [rdi + 20], eax
    mov     eax, 0x1f83d9ab
    mov     [rdi + 24], eax
    mov     eax, 0x5be0cd19
    mov     [rdi + 28], eax
    mov     dword [rdi + 104], 0
    mov     qword [rdi + 96], 0
    ret

; void sha256_block(rdi=ctx, rsi=block64)
sha256_block:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 272                ; w[64] (256) + saved ctx (8) + pad
    mov     rbp, rsp                ; w base
    mov     [rsp + 256], rdi        ; keep ctx

    ; w[0..15] = big-endian block words
    xor     ecx, ecx
.load:
    mov     eax, [rsi + rcx * 4]
    bswap   eax
    mov     [rbp + rcx * 4], eax
    inc     ecx
    cmp     ecx, 16
    jb      .load

    ; w[16..63]
    mov     ecx, 16
.extend:
    mov     eax, [rbp + rcx * 4 - 60]      ; w[i-15]
    mov     edx, eax
    ror     eax, 7
    ror     edx, 18
    xor     eax, edx
    mov     edx, [rbp + rcx * 4 - 60]
    shr     edx, 3
    xor     eax, edx                        ; s0
    add     eax, [rbp + rcx * 4 - 64]       ; + w[i-16]
    mov     edx, [rbp + rcx * 4 - 8]        ; w[i-2]
    mov     edi, edx
    ror     edx, 17
    ror     edi, 19
    xor     edx, edi
    mov     edi, [rbp + rcx * 4 - 8]
    shr     edi, 10
    xor     edx, edi                        ; s1(w[i-2])
    add     eax, edx
    add     eax, [rbp + rcx * 4 - 28]       ; + w[i-7]
    mov     [rbp + rcx * 4], eax
    inc     ecx
    cmp     ecx, 64
    jb      .extend

    mov     rbx, [rsp + 256]
    mov     r8d,  [rbx + 0]
    mov     r9d,  [rbx + 4]
    mov     r10d, [rbx + 8]
    mov     r11d, [rbx + 12]
    mov     r12d, [rbx + 16]
    mov     r13d, [rbx + 20]
    mov     r14d, [rbx + 24]
    mov     r15d, [rbx + 28]

    lea     rsi, [rel sha256_k]
    xor     ecx, ecx
.round:
    ; T1 = h + S1(e) + Ch(e,f,g) + K[i] + w[i]
    mov     eax, r12d
    ror     eax, 6
    mov     edx, r12d
    ror     edx, 11
    xor     eax, edx
    mov     edx, r12d
    ror     edx, 25
    xor     eax, edx                        ; S1(e)
    mov     edx, r12d
    and     edx, r13d                       ; e & f
    mov     edi, r12d
    not     edi
    and     edi, r14d                       ; ~e & g
    xor     edx, edi                        ; Ch
    add     eax, edx
    add     eax, r15d                       ; + h
    add     eax, [rsi + rcx * 4]            ; + K[i]
    add     eax, [rbp + rcx * 4]            ; + w[i]

    ; T2 = S0(a) + Maj(a,b,c)
    mov     edx, r8d
    ror     edx, 2
    mov     edi, r8d
    ror     edi, 13
    xor     edx, edi
    mov     edi, r8d
    ror     edi, 22
    xor     edx, edi                        ; S0(a)
    mov     edi, r8d
    and     edi, r9d                        ; a & b
    mov     ebx, r8d
    or      ebx, r9d                        ; a | b
    and     ebx, r10d                       ; c & (a|b)
    or      edi, ebx                        ; Maj
    add     edx, edi

    mov     r15d, r14d
    mov     r14d, r13d
    mov     r13d, r12d
    mov     r12d, r11d
    add     r12d, eax                       ; e = d + T1
    mov     r11d, r10d
    mov     r10d, r9d
    mov     r9d, r8d
    mov     r8d, eax
    add     r8d, edx                        ; a = T1 + T2

    inc     ecx
    cmp     ecx, 64
    jb      .round

    mov     rbx, [rsp + 256]
    add     [rbx + 0], r8d
    add     [rbx + 4], r9d
    add     [rbx + 8], r10d
    add     [rbx + 12], r11d
    add     [rbx + 16], r12d
    add     [rbx + 20], r13d
    add     [rbx + 24], r14d
    add     [rbx + 28], r15d

    add     rsp, 272
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; void sha256_update(rdi=ctx, rsi=data, rdx=len)
sha256_update:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13, rsi
    mov     r14, rdx
    test    r14, r14
    jz      .done
.loop:
    mov     r15d, 64
    sub     r15d, [r12 + 104]       ; space left in buf
    cmp     r14, r15
    jae     .chunk
    mov     r15, r14
.chunk:
    lea     rdi, [r12 + 32]
    mov     ecx, [r12 + 104]
    add     rdi, rcx
    mov     rsi, r13
    mov     rcx, r15
    rep movsb
    add     [r12 + 104], r15d
    add     r13, r15
    sub     r14, r15
    add     [r12 + 96], r15
    cmp     dword [r12 + 104], 64
    jb      .next
    mov     rdi, r12
    lea     rsi, [r12 + 32]
    call    sha256_block
    mov     dword [r12 + 104], 0
.next:
    test    r14, r14
    jnz     .loop
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void sha256_final(rdi=ctx, rsi=out32)
sha256_final:
    push    rbx
    push    r12
    mov     r12, rdi
    mov     rbx, rsi

    mov     ecx, [r12 + 104]
    lea     rdi, [r12 + 32]
    add     rdi, rcx
    mov     byte [rdi], 0x80
    inc     ecx
    cmp     ecx, 56
    jbe     .pad

    lea     rdi, [r12 + 32]
    add     rdi, rcx
    mov     edx, 64
    sub     edx, ecx
    xor     eax, eax
    mov     ecx, edx
    rep stosb
    mov     rdi, r12
    lea     rsi, [r12 + 32]
    call    sha256_block
    xor     ecx, ecx
.pad:
    lea     rdi, [r12 + 32]
    add     rdi, rcx
    mov     edx, 56
    sub     edx, ecx
    xor     eax, eax
    mov     ecx, edx
    rep stosb

    mov     rax, [r12 + 96]
    shl     rax, 3
    bswap   rax
    mov     [r12 + 32 + 56], rax

    mov     rdi, r12
    lea     rsi, [r12 + 32]
    call    sha256_block

    xor     ecx, ecx
.out:
    mov     eax, [r12 + rcx * 4]
    bswap   eax
    mov     [rbx + rcx * 4], eax
    inc     ecx
    cmp     ecx, 8
    jb      .out
    pop     r12
    pop     rbx
    ret

; void sha256(rdi=data, rsi=len, rdx=out32)
sha256:
    push    rbx
    push    r12
    push    r13
    sub     rsp, 128
    mov     r12, rdi
    mov     r13, rsi
    mov     rbx, rdx
    mov     rdi, rsp
    call    sha256_init
    mov     rdi, rsp
    mov     rsi, r12
    mov     rdx, r13
    call    sha256_update
    mov     rdi, rsp
    mov     rsi, rbx
    call    sha256_final
    add     rsp, 128
    pop     r13
    pop     r12
    pop     rbx
    ret

; ---------------------------------------------------------------------------
; HMAC-SHA256
; ---------------------------------------------------------------------------
; void hmac_sha256(rdi=key, rsi=keylen, rdx=data, rcx=datalen, r8=out32)
hmac_sha256:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 320                ; ctx(112) @0, ipad(64) @112, opad(64) @176, k(32) @240
    mov     r12, rdi                ; key
    mov     r13, rsi                ; keylen
    mov     r14, rdx                ; data
    mov     r15, rcx                ; datalen
    mov     rbx, r8                 ; out

    ; k = key or SHA256(key) if too long
    cmp     r13, 64
    jbe     .short_key
    mov     rdi, r12
    mov     rsi, r13
    lea     rdx, [rsp + 240]
    call    sha256
    lea     r12, [rsp + 240]
    mov     r13, 32
.short_key:
    ; zero pad buffer and copy key
    lea     rdi, [rsp + 112]
    xor     eax, eax
    mov     ecx, 128
    rep stosb
    lea     rdi, [rsp + 112]
    mov     rsi, r12
    mov     rcx, r13
    rep movsb

    ; ipad @112, opad @176
    xor     ecx, ecx
.pads:
    mov     al, [rsp + 112 + rcx]
    mov     dl, al
    xor     al, 0x36
    mov     [rsp + 112 + rcx], al
    xor     dl, 0x5c
    mov     [rsp + 176 + rcx], dl
    inc     ecx
    cmp     ecx, 64
    jb      .pads

    ; inner
    mov     rdi, rsp
    call    sha256_init
    mov     rdi, rsp
    lea     rsi, [rsp + 112]
    mov     edx, 64
    call    sha256_update
    mov     rdi, rsp
    mov     rsi, r14
    mov     rdx, r15
    call    sha256_update
    mov     rdi, rsp
    lea     rsi, [rsp + 240]
    call    sha256_final

    ; outer
    mov     rdi, rsp
    call    sha256_init
    mov     rdi, rsp
    lea     rsi, [rsp + 176]
    mov     edx, 64
    call    sha256_update
    mov     rdi, rsp
    lea     rsi, [rsp + 240]
    mov     edx, 32
    call    sha256_update
    mov     rdi, rsp
    mov     rsi, rbx
    call    sha256_final

    add     rsp, 320
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; ---------------------------------------------------------------------------
; HKDF (RFC 5869)
; ---------------------------------------------------------------------------
; void hkdf_extract(rdi=salt, rsi=saltlen, rdx=ikm, rcx=ikmlen, r8=out32)
; A zero-length salt becomes 32 zero bytes, as TLS 1.3 requires.
hkdf_extract:
    push    rbx
    mov     rbx, r8
    test    rsi, rsi
    jnz     .have_salt
    lea     rdi, [rel crypto_zero32]
    mov     esi, 32
.have_salt:
    ; hmac(salt, ikm) -> out
    mov     r8, rbx
    call    hmac_sha256
    pop     rbx
    ret

; void hkdf_expand(rdi=prk, rsi=info, rdx=infolen, rcx=out, r8=outlen)
; T(i) = HMAC(prk, T(i-1) || info || i)
hkdf_expand:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 224                ; msg(128) @0, t(32) @128, hmac ctx scratch
    mov     r12, rdi                ; prk
    mov     r13, rsi                ; info
    mov     r14, rdx                ; infolen
    mov     r15, rcx                ; out
    mov     rbx, r8                 ; remaining
    xor     ebp, ebp                ; tlen of previous block (0 or 32)
    mov     byte [rsp + 160], 1     ; counter

    test    rbx, rbx
    jz      .done
.blk:
    ; msg = T(i-1) || info || i
    lea     rdi, [rsp]
    lea     rsi, [rsp + 128]
    mov     rcx, rbp
    rep movsb
    mov     rsi, r13
    mov     rcx, r14
    rep movsb
    mov     al, [rsp + 160]
    mov     [rdi], al
    inc     rdi
    ; msg length = rbp + infolen + 1
    mov     rcx, rdi
    lea     rax, [rsp]
    sub     rcx, rax
    mov     r10, rcx                ; save msglen

    ; t = HMAC(prk, msg)
    mov     rdi, r12
    mov     esi, 32
    lea     rdx, [rsp]
    mov     rcx, r10
    lea     r8, [rsp + 128]
    call    hmac_sha256

    ; copy min(32, remaining) to out
    mov     rcx, 32
    cmp     rbx, rcx
    jae     .full
    mov     rcx, rbx
.full:
    mov     rdi, r15
    lea     rsi, [rsp + 128]
    push    rcx
    rep movsb
    pop     rcx
    add     r15, rcx
    sub     rbx, rcx

    mov     ebp, 32
    inc     byte [rsp + 160]
    test    rbx, rbx
    jnz     .blk
.done:
    add     rsp, 224
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; ---------------------------------------------------------------------------
; TLS 1.3 HKDF-Expand-Label
; ---------------------------------------------------------------------------
; void tls_expand_label(rdi=secret32, rsi=label NUL-terminated,
;                       rdx=context, rcx=contextlen, r8=out, r9d=outlen)
; info = u16 outlen || u8 (6+label_len) || "tls13 " || label ||
;        u8 contextlen || context
tls_expand_label:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 192
    mov     r12, rdi                ; secret
    mov     r13, rsi                ; label
    mov     r14, rdx                ; context
    mov     r15, rcx                ; contextlen
    mov     rbx, r8                 ; out
    mov     [rsp + 184], r9d        ; outlen

    ; label length
    mov     rdi, r13
    call    crypto_strlen
    mov     r10, rax                ; label len

    lea     rdi, [rsp]
    ; u16 outlen
    mov     eax, [rsp + 184]
    xchg    al, ah
    mov     [rdi], ax
    add     rdi, 2
    ; u8 full label length
    lea     eax, [r10 + 6]
    mov     [rdi], al
    inc     rdi
    ; "tls13 "
    mov     dword [rdi], 0x696c7431       ; "1tli"? fix below
    ; write explicitly to avoid endian confusion
    mov     byte [rdi + 0], 't'
    mov     byte [rdi + 1], 'l'
    mov     byte [rdi + 2], 's'
    mov     byte [rdi + 3], '1'
    mov     byte [rdi + 4], '3'
    mov     byte [rdi + 5], ' '
    add     rdi, 6
    ; label
    push    r10
    mov     rsi, r13
    mov     rcx, r10
    rep movsb
    pop     r10
    ; u8 contextlen + context
    mov     [rdi], r15b
    inc     rdi
    mov     rsi, r14
    mov     rcx, r15
    rep movsb

    ; infolen
    mov     rcx, rdi
    lea     rax, [rsp]
    sub     rcx, rax
    mov     rdx, rcx                ; infolen

    mov     rdi, r12
    lea     rsi, [rsp]
    mov     rcx, rbx
    mov     r8d, [rsp + 184]
    call    hkdf_expand

    add     rsp, 192
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; uint64 crypto_strlen(rdi=s)
crypto_strlen:
    xor     eax, eax
.lp:
    cmp     byte [rdi + rax], 0
    je      .done
    inc     rax
    jmp     .lp
.done:
    ret

; ---------------------------------------------------------------------------
; AES-128 (FIPS-197) and AES-128-GCM (NIST SP 800-38D)
; ---------------------------------------------------------------------------
; Context layout (192 bytes):
;   +0   176  round keys (11 x 16 bytes)
;   +176  16  GHASH key H = AES(key, 0^128), two 64-bit halves (big-endian)
;
; GCM argument block (64 bytes):
;   +0   nonce ptr      (12 bytes; other lengths rejected)
;   +8   nonce length
;   +16  aad ptr
;   +24  aad length
;   +32  input ptr
;   +40  input length
;   +48  output ptr
;   +56  tag ptr (16 bytes; seal writes it, open reads it)

; void aes128_init(rdi=ctx, rsi=key16)
aes128_init:
    push    rbx
    push    r12
    push    r13
    sub     rsp, 32
    mov     r12, rdi
    mov     rax, [rsi]
    mov     [r12], rax
    mov     rax, [rsi + 8]
    mov     [r12 + 8], rax

    lea     r13, [rel aes_sbox]
    mov     ecx, 4                  ; next word index
    mov     ebx, 1                  ; next rcon index
.expand:
    mov     eax, [r12 + rcx * 4 - 4]
    bswap   eax                     ; w[i-1] as a big-endian value
    test    ecx, 3
    jnz     .xor_prev
    rol     eax, 8                  ; RotWord
    mov     [rsp], eax
    xor     r8d, r8d
.sub:
    movzx   edx, byte [rsp + r8]
    mov     dl, [r13 + rdx]         ; SubWord
    mov     [rsp + r8], dl
    inc     r8d
    cmp     r8d, 4
    jb      .sub
    mov     eax, [rsp]
    lea     r9, [rel aes_rcon]
    movzx   edx, byte [r9 + rbx - 1]
    shl     edx, 24
    xor     eax, edx
    inc     ebx
.xor_prev:
    mov     edx, [r12 + rcx * 4 - 16]
    bswap   edx
    xor     eax, edx
    bswap   eax
    mov     [r12 + rcx * 4], eax
    inc     ecx
    cmp     ecx, 44
    jb      .expand

    ; H = AES(key, 0^128)
    xor     eax, eax
    mov     [rsp + 8], rax
    mov     [rsp + 16], rax
    mov     rdi, r12
    lea     rsi, [rsp + 8]
    lea     rdx, [r12 + 176]
    call    aes128_encrypt

    add     rsp, 32
    pop     r13
    pop     r12
    pop     rbx
    ret

; void aes128_encrypt(rdi=ctx, rsi=in16, rdx=out16)
aes128_encrypt:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 32                 ; state @0, temp @16
    mov     r12, rdi
    mov     r13, rdx
    mov     rax, [rsi]
    mov     [rsp], rax
    mov     rax, [rsi + 8]
    mov     [rsp + 8], rax

    mov     rax, [r12]              ; AddRoundKey(0)
    xor     [rsp], rax
    mov     rax, [r12 + 8]
    xor     [rsp + 8], rax

    lea     r14, [rel aes_sbox]
    mov     r15d, 1
.round:
    ; SubBytes
    xor     ecx, ecx
.sb:
    movzx   eax, byte [rsp + rcx]
    mov     al, [r14 + rax]
    mov     [rsp + rcx], al
    inc     ecx
    cmp     ecx, 16
    jb      .sb

    ; ShiftRows (via temp)
    mov     rax, [rsp]
    mov     [rsp + 16], rax
    mov     rax, [rsp + 8]
    mov     [rsp + 24], rax
    mov     al, [rsp + 16 + 0]
    mov     [rsp + 0], al
    mov     al, [rsp + 16 + 4]
    mov     [rsp + 4], al
    mov     al, [rsp + 16 + 8]
    mov     [rsp + 8], al
    mov     al, [rsp + 16 + 12]
    mov     [rsp + 12], al
    mov     al, [rsp + 16 + 5]
    mov     [rsp + 1], al
    mov     al, [rsp + 16 + 9]
    mov     [rsp + 5], al
    mov     al, [rsp + 16 + 13]
    mov     [rsp + 9], al
    mov     al, [rsp + 16 + 1]
    mov     [rsp + 13], al
    mov     al, [rsp + 16 + 10]
    mov     [rsp + 2], al
    mov     al, [rsp + 16 + 14]
    mov     [rsp + 6], al
    mov     al, [rsp + 16 + 2]
    mov     [rsp + 10], al
    mov     al, [rsp + 16 + 6]
    mov     [rsp + 14], al
    mov     al, [rsp + 16 + 15]
    mov     [rsp + 3], al
    mov     al, [rsp + 16 + 3]
    mov     [rsp + 7], al
    mov     al, [rsp + 16 + 7]
    mov     [rsp + 11], al
    mov     al, [rsp + 16 + 11]
    mov     [rsp + 15], al

    ; MixColumns (all rounds except the last)
    cmp     r15d, 10
    je      .add_rk
    xor     ebx, ebx
.mix_col:
    lea     rsi, [rsp + rbx * 4]
    movzx   eax, byte [rsi + 0]
    movzx   ecx, byte [rsi + 1]
    movzx   edx, byte [rsi + 2]
    movzx   edi, byte [rsi + 3]
    mov     r8d, eax
    xor     r8d, ecx
    xor     r8d, edx
    xor     r8d, edi                ; t
    mov     r9d, eax
    xor     r9d, ecx
    mov     r10d, r9d
    shl     r9d, 1
    and     r9d, 0xff
    test    r10b, 0x80
    jz      .m0
    xor     r9d, 0x1b
.m0:
    xor     r9d, eax
    xor     r9d, r8d
    mov     [rsi + 0], r9b
    mov     r9d, ecx
    xor     r9d, edx
    mov     r10d, r9d
    shl     r9d, 1
    and     r9d, 0xff
    test    r10b, 0x80
    jz      .m1
    xor     r9d, 0x1b
.m1:
    xor     r9d, ecx
    xor     r9d, r8d
    mov     [rsi + 1], r9b
    mov     r9d, edx
    xor     r9d, edi
    mov     r10d, r9d
    shl     r9d, 1
    and     r9d, 0xff
    test    r10b, 0x80
    jz      .m2
    xor     r9d, 0x1b
.m2:
    xor     r9d, edx
    xor     r9d, r8d
    mov     [rsi + 2], r9b
    mov     r9d, edi
    xor     r9d, eax
    mov     r10d, r9d
    shl     r9d, 1
    and     r9d, 0xff
    test    r10b, 0x80
    jz      .m3
    xor     r9d, 0x1b
.m3:
    xor     r9d, edi
    xor     r9d, r8d
    mov     [rsi + 3], r9b
    inc     ebx
    cmp     ebx, 4
    jb      .mix_col

.add_rk:
    mov     eax, r15d
    shl     eax, 4
    lea     rbx, [r12 + rax]
    mov     rax, [rbx]
    xor     [rsp], rax
    mov     rax, [rbx + 8]
    xor     [rsp + 8], rax
    inc     r15d
    cmp     r15d, 11
    jb      .round

    mov     rax, [rsp]
    mov     [r13], rax
    mov     rax, [rsp + 8]
    mov     [r13 + 8], rax
    add     rsp, 32
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void aes128_ctr_xor(rdi=ctx, rsi=counter16, rdx=buf, rcx=len)
; XORs buf in place with the AES-CTR keystream and increments the 128-bit
; big-endian counter block.
aes128_ctr_xor:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 32
    mov     r12, rdi
    mov     r13, rsi
    mov     r14, rdx
    mov     r15, rcx
    test    r15, r15
    jz      .done
.loop:
    mov     rdi, r12
    mov     rsi, r13
    lea     rdx, [rsp]
    call    aes128_encrypt
    mov     ebx, 16
    cmp     r15, rbx
    jae     .full
    mov     rbx, r15
.full:
    xor     ecx, ecx
.xor:
    mov     al, [rsp + rcx]
    xor     [r14 + rcx], al
    inc     ecx
    cmp     ecx, ebx
    jb      .xor
    add     r14, rbx
    sub     r15, rbx
    mov     ecx, 15
.inc:
    inc     byte [r13 + rcx]
    jnz     .inc_done
    dec     ecx
    jns     .inc
.inc_done:
    test    r15, r15
    jnz     .loop
.done:
    add     rsp, 32
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void ghash_mul(rdi=Y (2 qwords), rsi=H (2 qwords))
; Y = Y * H in GF(2^128), MSB-first bit order.
ghash_mul:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, [rdi]              ; Y hi
    mov     r13, [rdi + 8]          ; Y lo
    mov     r14, [rsi]              ; H hi (bytes are big-endian)
    mov     r15, [rsi + 8]          ; H lo
    bswap   r14
    bswap   r15
    xor     r8d, r8d                ; Z hi
    xor     r9d, r9d                ; Z lo
    mov     r10, r14                ; V hi
    mov     r11, r15                ; V lo
    xor     ebx, ebx                ; bit index
.bit:
    mov     rax, r12
    mov     ecx, ebx
    cmp     ecx, 64
    jb      .have
    mov     rax, r13
    sub     ecx, 64
.have:
    mov     edx, 63
    sub     edx, ecx
    mov     ecx, edx
    shr     rax, cl
    test    al, 1
    jz      .no_add
    xor     r8, r10
    xor     r9, r11
.no_add:
    mov     rax, r11
    and     eax, 1
    shrd    r11, r10, 1
    shr     r10, 1
    test    eax, eax
    jz      .no_red
    mov     rax, 0xE100000000000000
    xor     r10, rax
.no_red:
    inc     ebx
    cmp     ebx, 128
    jb      .bit
    mov     [rdi], r8
    mov     [rdi + 8], r9
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void ghash_blocks(rdi=Y, rsi=H, rdx=data, rcx=len)
; Absorbs data (zero padded to whole blocks) into Y.
ghash_blocks:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 16
    mov     r12, rdi
    mov     r13, rsi
    mov     r14, rdx
    mov     r15, rcx
.loop:
    test    r15, r15
    jz      .done
    cmp     r15, 16
    jb      .partial
    mov     rax, [r14]
    bswap   rax
    xor     [r12], rax
    mov     rax, [r14 + 8]
    bswap   rax
    xor     [r12 + 8], rax
    add     r14, 16
    sub     r15, 16
    jmp     .mul
.partial:
    xor     eax, eax
    mov     [rsp], rax
    mov     [rsp + 8], rax
    xor     ecx, ecx
.cp:
    mov     al, [r14 + rcx]
    mov     [rsp + rcx], al
    inc     ecx
    cmp     ecx, r15d
    jb      .cp
    mov     rax, [rsp]
    bswap   rax
    xor     [r12], rax
    mov     rax, [rsp + 8]
    bswap   rax
    xor     [r12 + 8], rax
    xor     r15d, r15d
.mul:
    mov     rdi, r12
    mov     rsi, r13
    call    ghash_mul
    jmp     .loop
.done:
    add     rsp, 16
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void gcm_start(rdi=args, rsi=J0 out16)
; Builds J0 = nonce || 00000001 for the 12-byte TLS nonce.
gcm_start:
    xor     eax, eax
    mov     [rsi], rax
    mov     [rsi + 8], rax
    mov     rdx, [rdi]              ; nonce ptr
    mov     rcx, [rdx]
    mov     [rsi], rcx
    mov     ecx, [rdx + 8]
    mov     [rsi + 8], ecx
    mov     dword [rsi + 12], 0x01000000
    ret

; int aes128_gcm_seal(rdi=ctx, rsi=args) -> eax 1 ok / 0 bad nonce
aes128_gcm_seal:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 96                 ; J0 @0, Y @16, ctr @32, lenblk @48, tmp @64
    mov     r12, rdi
    mov     r13, rsi
    cmp     qword [r13 + 8], 12
    jne     .fail

    mov     rdi, r13
    lea     rsi, [rsp]
    call    gcm_start

    ; Y = 0
    xor     eax, eax
    mov     [rsp + 16], rax
    mov     [rsp + 24], rax

    ; GHASH(AAD)
    lea     rdi, [rsp + 16]
    lea     rsi, [r12 + 176]
    mov     rdx, [r13 + 16]
    mov     rcx, [r13 + 24]
    call    ghash_blocks

    ; counter = J0 + 1
    mov     rax, [rsp]
    mov     [rsp + 32], rax
    mov     rax, [rsp + 8]
    mov     [rsp + 40], rax
    mov     ecx, 15
.inc:
    inc     byte [rsp + 32 + rcx]
    jnz     .inc_done
    dec     ecx
    jns     .inc
.inc_done:

    ; output = input (copy if distinct), then CTR-encrypt in place
    mov     r14, [r13 + 32]
    mov     r15, [r13 + 40]
    mov     rbx, [r13 + 48]
    cmp     rbx, r14
    je      .same
    mov     rdi, rbx
    mov     rsi, r14
    mov     rcx, r15
    rep movsb
.same:
    mov     rdi, r12
    lea     rsi, [rsp + 32]
    mov     rdx, rbx
    mov     rcx, r15
    call    aes128_ctr_xor

    ; GHASH(ciphertext)
    lea     rdi, [rsp + 16]
    lea     rsi, [r12 + 176]
    mov     rdx, rbx
    mov     rcx, r15
    call    ghash_blocks

    ; length block: bitlen(aad) || bitlen(ct), big-endian
    mov     rax, [r13 + 24]
    shl     rax, 3
    bswap   rax
    mov     [rsp + 48], rax
    mov     rax, r15
    shl     rax, 3
    bswap   rax
    mov     [rsp + 56], rax
    lea     rdi, [rsp + 16]
    lea     rsi, [r12 + 176]
    lea     rdx, [rsp + 48]
    mov     ecx, 16
    call    ghash_blocks

    ; tag = AES(J0) xor Y
    mov     rdi, r12
    lea     rsi, [rsp]
    lea     rdx, [rsp + 64]
    call    aes128_encrypt
    mov     r14, [r13 + 56]
    mov     rax, [rsp + 16]         ; Y is an integer; the tag is big-endian
    bswap   rax
    xor     rax, [rsp + 64]
    mov     [r14], rax
    mov     rax, [rsp + 24]
    bswap   rax
    xor     rax, [rsp + 72]
    mov     [r14 + 8], rax

    mov     eax, 1
    jmp     .out
.fail:
    xor     eax, eax
.out:
    add     rsp, 96
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; int aes128_gcm_open(rdi=ctx, rsi=args) -> eax 1 ok / 0 bad
aes128_gcm_open:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 96
    mov     r12, rdi
    mov     r13, rsi
    cmp     qword [r13 + 8], 12
    jne     .fail

    mov     rdi, r13
    lea     rsi, [rsp]
    call    gcm_start

    xor     eax, eax
    mov     [rsp + 16], rax
    mov     [rsp + 24], rax

    ; GHASH(AAD)
    lea     rdi, [rsp + 16]
    lea     rsi, [r12 + 176]
    mov     rdx, [r13 + 16]
    mov     rcx, [r13 + 24]
    call    ghash_blocks

    ; GHASH(ciphertext)
    lea     rdi, [rsp + 16]
    lea     rsi, [r12 + 176]
    mov     rdx, [r13 + 32]
    mov     rcx, [r13 + 40]
    call    ghash_blocks

    ; length block
    mov     rax, [r13 + 24]
    shl     rax, 3
    bswap   rax
    mov     [rsp + 48], rax
    mov     rax, [r13 + 40]
    shl     rax, 3
    bswap   rax
    mov     [rsp + 56], rax
    lea     rdi, [rsp + 16]
    lea     rsi, [r12 + 176]
    lea     rdx, [rsp + 48]
    mov     ecx, 16
    call    ghash_blocks

    ; expected tag = AES(J0) xor Y
    mov     rdi, r12
    lea     rsi, [rsp]
    lea     rdx, [rsp + 64]
    call    aes128_encrypt
    mov     rax, [rsp + 16]
    bswap   rax
    xor     rax, [rsp + 64]
    mov     [rsp + 80], rax
    mov     rax, [rsp + 24]
    bswap   rax
    xor     rax, [rsp + 72]
    mov     [rsp + 88], rax

    ; constant-time compare against the supplied tag
    mov     r14, [r13 + 56]
    mov     rax, [rsp + 80]
    xor     rax, [r14]
    mov     rcx, [rsp + 88]
    xor     rcx, [r14 + 8]
    or      rax, rcx
    jnz     .fail

    ; decrypt: out = in (copy if distinct), then CTR
    mov     r14, [r13 + 32]
    mov     r15, [r13 + 40]
    mov     rbx, [r13 + 48]
    cmp     rbx, r14
    je      .same
    mov     rdi, rbx
    mov     rsi, r14
    mov     rcx, r15
    rep movsb
.same:
    mov     rax, [rsp]
    mov     [rsp + 32], rax
    mov     rax, [rsp + 8]
    mov     [rsp + 40], rax
    mov     ecx, 15
.inc:
    inc     byte [rsp + 32 + rcx]
    jnz     .inc_done
    dec     ecx
    jns     .inc
.inc_done:
    mov     rdi, r12
    lea     rsi, [rsp + 32]
    mov     rdx, rbx
    mov     rcx, r15
    call    aes128_ctr_xor

    mov     eax, 1
    jmp     .out
.fail:
    xor     eax, eax
.out:
    add     rsp, 96
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ---------------------------------------------------------------------------
; Self-test (console). Verifies SHA-256, HMAC-SHA256, HKDF, AES-128 and
; AES-128-GCM against published vectors. Returns eax=0 on success, 1 on the
; first failure.
; ---------------------------------------------------------------------------
section .rodata
sha256_k:
    dd 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5
    dd 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174
    dd 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da
    dd 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967
    dd 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85
    dd 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070
    dd 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3
    dd 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2

crypto_zero32: db 32 dup (0)

selftest_abc:       db "abc", 0
selftest_hmac_msg:  db "The quick brown fox jumps over the lazy dog", 0
selftest_hmac_key:  db "key", 0

; SHA256("abc")
vec_sha_abc:        db 0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23
                    db 0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
; HMAC-SHA256("key", "The quick brown fox jumps over the lazy dog")
vec_hmac:           db 0xf7,0xbc,0x83,0xf4,0x30,0x53,0x84,0x24,0xb1,0x32,0x98,0xe6,0xaa,0x6f,0xb1,0x43
                    db 0xef,0x4d,0x59,0xa1,0x49,0x46,0x17,0x59,0x97,0x47,0x9d,0xbc,0x2d,0x1a,0x3c,0xd8

msg_st_sha:         db "[crypto] SHA-256  ", 0
msg_st_hmac:        db "[crypto] HMAC     ", 0
msg_st_hkdf:        db "[crypto] HKDF     ", 0
msg_st_aes:         db "[crypto] AES-128  ", 0
msg_st_gcm:         db "[crypto] AES-GCM  ", 0
msg_st_ok:          db "PASS", 10, 0
msg_st_fail:        db "FAIL", 10, 0
msg_st_done:        db "[crypto] self-test complete", 10, 0

; AES S-box and round constants
aes_sbox:
    db 0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76
    db 0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0
    db 0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15
    db 0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75
    db 0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84
    db 0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf
    db 0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8
    db 0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2
    db 0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73
    db 0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb
    db 0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79
    db 0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08
    db 0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a
    db 0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e
    db 0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf
    db 0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
aes_rcon:
    db 0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36

; FIPS-197 Appendix C.1: AES-128(key, plaintext) = ciphertext
vec_aes_key:
    db 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
vec_aes_pt:
    db 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
vec_aes_ct:
    db 0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a

; NIST GCM test case 4
vec_gcm_key:
    db 0xfe,0xff,0xe9,0x92,0x86,0x65,0x73,0x1c,0x6d,0x6a,0x8f,0x94,0x67,0x30,0x83,0x08
vec_gcm_iv:
    db 0xca,0xfe,0xba,0xbe,0xfa,0xce,0xdb,0xad,0xde,0xca,0xf8,0x88
vec_gcm_aad:
    db 0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef,0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef
    db 0xab,0xad,0xda,0xd2
vec_gcm_pt:
    db 0xd9,0x31,0x32,0x25,0xf8,0x84,0x06,0xe5,0xa5,0x59,0x09,0xc5,0xaf,0xf5,0x26,0x9a
    db 0x86,0xa7,0xa9,0x53,0x15,0x34,0xf7,0xda,0x2e,0x4c,0x30,0x3d,0x8a,0x31,0x8a,0x72
    db 0x1c,0x3c,0x0c,0x95,0x95,0x68,0x09,0x53,0x2f,0xcf,0x0e,0x24,0x49,0xa6,0xb5,0x25
    db 0xb1,0x6a,0xed,0xf5,0xaa,0x0d,0xe6,0x57,0xba,0x63,0x7b,0x39
vec_gcm_ct:
    db 0x42,0x83,0x1e,0xc2,0x21,0x77,0x74,0x24,0x4b,0x72,0x21,0xb7,0x84,0xd0,0xd4,0x9c
    db 0xe3,0xaa,0x21,0x2f,0x2c,0x02,0xa4,0xe0,0x35,0xc1,0x7e,0x23,0x29,0xac,0xa1,0x2e
    db 0x21,0xd5,0x14,0xb2,0x54,0x66,0x93,0x1c,0x7d,0x8f,0x6a,0x5a,0xac,0x84,0xaa,0x05
    db 0x1b,0xa3,0x0b,0x39,0x6a,0x0a,0xac,0x97,0x3d,0x58,0xe0,0x91
vec_gcm_tag:
    db 0x5b,0xc9,0x4f,0xbc,0x32,0x21,0xa5,0xdb,0x94,0xfa,0xe9,0x5a,0xe7,0x12,0x1a,0x47

section .bss
st_out:             resb 64
st_msg:             resb 192

section .text

; void crypto_put_result(edi=ok)
crypto_put_result:
    test    edi, edi
    jz      .fail
    lea     rdi, [rel msg_st_ok]
    call    console_write_cstr
    ret
.fail:
    lea     rdi, [rel msg_st_fail]
    call    console_write_cstr
    ret

; int crypto_memcmp_eq(rdi=a, rsi=b, edx=len) -> eax 1 equal / 0 different
crypto_memcmp_eq:
    xor     ecx, ecx
.lp:
    cmp     ecx, edx
    jae     .yes
    mov     al, [rdi + rcx]
    cmp     al, [rsi + rcx]
    jne     .no
    inc     ecx
    jmp     .lp
.yes:
    mov     eax, 1
    ret
.no:
    xor     eax, eax
    ret

; int crypto_selftest(void) -> eax 0 ok / 1 fail
crypto_selftest:
    push    rbx
    push    r12
    push    r13
    sub     rsp, 1024

    ; --- SHA-256("abc") ---
    lea     rdi, [rel msg_st_sha]
    call    console_write_cstr
    lea     rdi, [rel selftest_abc]
    mov     esi, 3
    lea     rdx, [rsp]
    call    sha256
    lea     rdi, [rsp]
    lea     rsi, [rel vec_sha_abc]
    mov     edx, 32
    call    crypto_memcmp_eq
    mov     ebx, eax
    mov     edi, eax
    call    crypto_put_result
    test    ebx, ebx
    jz      .fail

    ; --- HMAC-SHA256 ---
    lea     rdi, [rel msg_st_hmac]
    call    console_write_cstr
    lea     rdi, [rel selftest_hmac_key]
    mov     esi, 3
    lea     rdx, [rel selftest_hmac_msg]
    mov     ecx, 43
    lea     r8, [rsp]
    call    hmac_sha256
    lea     rdi, [rsp]
    lea     rsi, [rel vec_hmac]
    mov     edx, 32
    call    crypto_memcmp_eq
    mov     ebx, eax
    mov     edi, eax
    call    crypto_put_result
    test    ebx, ebx
    jz      .fail

    ; --- HKDF-SHA256 RFC 5869 test case 1 ---
    ; IKM = 0b*22, salt = 000102...0c, info = f0f1...f9, L=42
    lea     rdi, [rel msg_st_hkdf]
    call    console_write_cstr
    lea     rdi, [rsp + 64]
    mov     ecx, 22
    mov     al, 0x0b
    rep stosb
    lea     rdi, [rsp + 100]
    xor     ecx, ecx
.mk_salt:
    mov     [rdi + rcx], cl
    inc     ecx
    cmp     ecx, 13
    jb      .mk_salt
    lea     rdi, [rsp + 120]
    mov     eax, 0xf0
    xor     ecx, ecx
.mk_info:
    mov     [rdi + rcx], al
    inc     eax
    inc     ecx
    cmp     ecx, 10
    jb      .mk_info

    lea     rdi, [rsp + 100]        ; salt
    mov     esi, 13
    lea     rdx, [rsp + 64]         ; ikm
    mov     ecx, 22
    lea     r8, [rsp + 160]         ; prk
    call    hkdf_extract
    lea     rdi, [rsp + 160]        ; prk
    lea     rsi, [rsp + 120]        ; info
    mov     edx, 10
    lea     rcx, [rsp]              ; okm
    mov     r8d, 42
    call    hkdf_expand

    lea     rdi, [rsp]
    lea     rsi, [rel vec_hkdf_okm]
    mov     edx, 42
    call    crypto_memcmp_eq
    mov     ebx, eax
    mov     edi, eax
    call    crypto_put_result
    test    ebx, ebx
    jz      .fail

    ; --- AES-128 ECB (FIPS-197 C.1) ---
    lea     rdi, [rel msg_st_aes]
    call    console_write_cstr
    lea     rdi, [rsp + 256]
    lea     rsi, [rel vec_aes_key]
    call    aes128_init
    lea     rdi, [rsp + 256]
    lea     rsi, [rel vec_aes_pt]
    lea     rdx, [rsp + 512]
    call    aes128_encrypt
    lea     rdi, [rsp + 512]
    lea     rsi, [rel vec_aes_ct]
    mov     edx, 16
    call    crypto_memcmp_eq
    mov     ebx, eax
    mov     edi, eax
    call    crypto_put_result
    test    ebx, ebx
    jz      .fail

    ; --- AES-128-GCM (NIST test case 4) ---
    lea     rdi, [rel msg_st_gcm]
    call    console_write_cstr
    lea     rdi, [rsp + 256]
    lea     rsi, [rel vec_gcm_key]
    call    aes128_init

    lea     rax, [rel vec_gcm_iv]
    mov     [rsp + 448], rax
    mov     qword [rsp + 456], 12
    lea     rax, [rel vec_gcm_aad]
    mov     [rsp + 464], rax
    mov     qword [rsp + 472], 20
    lea     rax, [rel vec_gcm_pt]
    mov     [rsp + 480], rax
    mov     qword [rsp + 488], 60
    lea     rax, [rsp + 512]
    mov     [rsp + 496], rax
    lea     rax, [rsp + 640]
    mov     [rsp + 504], rax

    lea     rdi, [rsp + 256]
    lea     rsi, [rsp + 448]
    call    aes128_gcm_seal
    test    eax, eax
    jz      .gcm_fail
    lea     rdi, [rsp + 512]
    lea     rsi, [rel vec_gcm_ct]
    mov     edx, 60
    call    crypto_memcmp_eq
    test    eax, eax
    jz      .gcm_fail
    lea     rdi, [rsp + 640]
    lea     rsi, [rel vec_gcm_tag]
    mov     edx, 16
    call    crypto_memcmp_eq
    test    eax, eax
    jz      .gcm_fail

    ; open the known ciphertext and check the recovered plaintext
    lea     rax, [rel vec_gcm_ct]
    mov     [rsp + 480], rax
    mov     qword [rsp + 488], 60
    lea     rax, [rsp + 512]
    mov     [rsp + 496], rax
    lea     rax, [rel vec_gcm_tag]
    mov     [rsp + 504], rax
    lea     rdi, [rsp + 256]
    lea     rsi, [rsp + 448]
    call    aes128_gcm_open
    test    eax, eax
    jz      .gcm_fail
    lea     rdi, [rsp + 512]
    lea     rsi, [rel vec_gcm_pt]
    mov     edx, 60
    call    crypto_memcmp_eq
    test    eax, eax
    jz      .gcm_fail

    ; a corrupted tag must be rejected
    lea     rax, [rsp + 640]
    mov     [rsp + 504], rax
    xor     byte [rsp + 640], 1
    lea     rdi, [rsp + 256]
    lea     rsi, [rsp + 448]
    call    aes128_gcm_open
    test    eax, eax
    jnz     .gcm_fail

    mov     ebx, 1
    mov     edi, ebx
    call    crypto_put_result
    jmp     .gcm_next
.gcm_fail:
    xor     ebx, ebx
    mov     edi, ebx
    call    crypto_put_result
    jmp     .fail
.gcm_next:

    lea     rdi, [rel msg_st_done]
    call    console_write_cstr
    xor     eax, eax
    jmp     .out
.fail:
    mov     eax, 1
.out:
    add     rsp, 1024
    pop     r13
    pop     r12
    pop     rbx
    ret

section .rodata
; HKDF-SHA256 RFC 5869 A.1 OKM (42 bytes)
vec_hkdf_okm:
    db 0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,0x2f,0x2a
    db 0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,0xec,0xc4,0xc5,0xbf
    db 0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18,0x58,0x65
