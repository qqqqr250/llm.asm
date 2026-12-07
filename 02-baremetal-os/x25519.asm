; ============================================================================
; 02-baremetal-os/x25519.asm - Curve25519 X25519 key agreement (RFC 7748)
;
; Field elements are 4 little-endian 64-bit limbs (256 bits), kept fully
; reduced below p = 2^255 - 19. Reduction uses 2^256 = 38 (mod p).
; The Montgomery ladder is the RFC 7748 one with a24 = 121665.
;
;   void x25519_base(rdi=out32, rsi=scalar32)
;   void x25519(rdi=out32, rsi=scalar32, rdx=u32)
;   int  x25519_selftest(void)   -> 0 pass / 1 fail
; ============================================================================

BITS 64
default rel

extern console_write_cstr

global x25519
global x25519_base
global x25519_selftest

section .text

; ---------------------------------------------------------------------------
; rdi = t base, rcx = limb index, rdx:rax = 128-bit value to add
; Adds into t[index], propagating carry. Clobbers rax, rcx, rdi, flags.
; ---------------------------------------------------------------------------
fe_add128:
    add     [rdi + rcx * 8], rax
    adc     [rdi + rcx * 8 + 8], rdx
    jnc     .ret
    add     rcx, 2
.prop:
    add     qword [rdi + rcx * 8], 1
    jnc     .ret
    inc     rcx
    cmp     rcx, 9
    jb      .prop
.ret:
    ret

; ---------------------------------------------------------------------------
; void fe_add(rdi=a, rsi=b, rdx=out)
; ---------------------------------------------------------------------------
fe_add:
    mov     rax, [rdi]
    add     rax, [rsi]
    mov     [rdx], rax
    mov     rax, [rdi + 8]
    adc     rax, [rsi + 8]
    mov     [rdx + 8], rax
    mov     rax, [rdi + 16]
    adc     rax, [rsi + 16]
    mov     [rdx + 16], rax
    mov     rax, [rdi + 24]
    adc     rax, [rsi + 24]
    mov     [rdx + 24], rax
    jnc     .done
    add     qword [rdx], 38
    adc     qword [rdx + 8], 0
    adc     qword [rdx + 16], 0
    adc     qword [rdx + 24], 0
.done:
    ret

; ---------------------------------------------------------------------------
; void fe_sub(rdi=a, rsi=b, rdx=out)  ; out = a - b mod p
; ---------------------------------------------------------------------------
fe_sub:
    mov     rax, [rdi]
    sub     rax, [rsi]
    mov     [rdx], rax
    mov     rax, [rdi + 8]
    sbb     rax, [rsi + 8]
    mov     [rdx + 8], rax
    mov     rax, [rdi + 16]
    sbb     rax, [rsi + 16]
    mov     [rdx + 16], rax
    mov     rax, [rdi + 24]
    sbb     rax, [rsi + 24]
    mov     [rdx + 24], rax
    jnc     .done
    mov     rax, 0xFFFFFFFFFFFFFFED
    add     [rdx], rax
    mov     rax, 0xFFFFFFFFFFFFFFFF
    adc     [rdx + 8], rax
    adc     [rdx + 16], rax
    mov     rax, 0x7FFFFFFFFFFFFFFF
    adc     [rdx + 24], rax
.done:
    ret

; ---------------------------------------------------------------------------
; void fe_mul(rdi=a, rsi=b, rdx=out)  ; out = a * b mod p
; ---------------------------------------------------------------------------
fe_mul:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 256

    mov     r12, rdi                ; a
    mov     r13, rsi                ; b

    ; t[0..8] @0, v[0..9] @80, hi[0..5] @160
    lea     rdi, [rsp]
    xor     eax, eax
    mov     ecx, 32
    rep stosq
    mov     [rsp + 224], rdx        ; out (after the zero-fill)

    ; 4x4 schoolbook product into t
    xor     r15d, r15d
.i_loop:
    xor     ebx, ebx
.j_loop:
    mov     rax, [r12 + r15 * 8]
    mul     qword [r13 + rbx * 8]
    mov     rcx, r15
    add     rcx, rbx
    lea     rdi, [rsp]
    call    fe_add128
    inc     ebx
    cmp     ebx, 4
    jb      .j_loop
    inc     r15d
    cmp     r15d, 4
    jb      .i_loop

    ; v[0..3] = t[0..3]
    mov     rax, [rsp + 0]
    mov     [rsp + 80], rax
    mov     rax, [rsp + 8]
    mov     [rsp + 88], rax
    mov     rax, [rsp + 16]
    mov     [rsp + 96], rax
    mov     rax, [rsp + 24]
    mov     [rsp + 104], rax

    ; v += 38 * t[4..8]
    mov     r15d, 4
.fold1:
    mov     rax, [rsp + r15 * 8]
    mov     edx, 38
    mul     rdx
    mov     rcx, r15
    sub     rcx, 4
    lea     rdi, [rsp + 80]
    call    fe_add128
    inc     r15d
    cmp     r15d, 9
    jb      .fold1

    ; Fold v[4..8] until zero
.fold_hi:
    mov     rax, [rsp + 112]
    or      rax, [rsp + 120]
    or      rax, [rsp + 128]
    or      rax, [rsp + 136]
    or      rax, [rsp + 144]
    jz      .fold_done

    mov     rax, [rsp + 112]
    mov     [rsp + 160], rax
    mov     rax, [rsp + 120]
    mov     [rsp + 168], rax
    mov     rax, [rsp + 128]
    mov     [rsp + 176], rax
    mov     rax, [rsp + 136]
    mov     [rsp + 184], rax
    mov     rax, [rsp + 144]
    mov     [rsp + 192], rax

    mov     qword [rsp + 112], 0
    mov     qword [rsp + 120], 0
    mov     qword [rsp + 128], 0
    mov     qword [rsp + 136], 0
    mov     qword [rsp + 144], 0

    xor     r15d, r15d
.hi_add:
    mov     rax, [rsp + 160 + r15 * 8]
    mov     edx, 38
    mul     rdx
    mov     rcx, r15
    lea     rdi, [rsp + 80]
    call    fe_add128
    inc     r15d
    cmp     r15d, 5
    jb      .hi_add
    jmp     .fold_hi
.fold_done:

    ; Two conditional subtractions of p
    mov     r8, 0xFFFFFFFFFFFFFFED
    mov     r9, 0xFFFFFFFFFFFFFFFF
    mov     r10, 0xFFFFFFFFFFFFFFFF
    mov     r11, 0x7FFFFFFFFFFFFFFF
    mov     ecx, 2
.sub_loop:
    mov     rax, [rsp + 80]
    mov     rbx, [rsp + 88]
    mov     rsi, [rsp + 96]
    mov     rdi, [rsp + 104]
    mov     r12, rax
    sub     r12, r8
    mov     r13, rbx
    sbb     r13, r9
    mov     r14, rsi
    sbb     r14, r10
    mov     r15, rdi
    sbb     r15, r11
    jc      .sub_next
    mov     [rsp + 80], r12
    mov     [rsp + 88], r13
    mov     [rsp + 96], r14
    mov     [rsp + 104], r15
.sub_next:
    dec     ecx
    jnz     .sub_loop

    mov     rdx, [rsp + 224]
    mov     rax, [rsp + 80]
    mov     [rdx], rax
    mov     rax, [rsp + 88]
    mov     [rdx + 8], rax
    mov     rax, [rsp + 96]
    mov     [rdx + 16], rax
    mov     rax, [rsp + 104]
    mov     [rdx + 24], rax

    add     rsp, 256
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; void fe_sq(rdi=a, rsi=out)
fe_sq:
    mov     rdx, rsi
    mov     rsi, rdi
    jmp     fe_mul

; void fe_invert(rdi=x, rsi=out)  ; out = x^(p-2)
fe_invert:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 128

    mov     [rsp + 96], rsi
    mov     rax, [rdi]
    mov     [rsp + 32], rax
    mov     rax, [rdi + 8]
    mov     [rsp + 40], rax
    mov     rax, [rdi + 16]
    mov     [rsp + 48], rax
    mov     rax, [rdi + 24]
    mov     [rsp + 56], rax

    mov     qword [rsp + 0], 1
    mov     qword [rsp + 8], 0
    mov     qword [rsp + 16], 0
    mov     qword [rsp + 24], 0

    mov     rax, 0xFFFFFFFFFFFFFFEB
    mov     [rsp + 64], rax
    mov     rax, 0xFFFFFFFFFFFFFFFF
    mov     [rsp + 72], rax
    mov     [rsp + 80], rax
    mov     rax, 0x7FFFFFFFFFFFFFFF
    mov     [rsp + 88], rax

    mov     r15d, 254
.loop:
    lea     rdi, [rsp]
    lea     rsi, [rsp]
    call    fe_sq

    mov     eax, r15d
    mov     ecx, eax
    shr     eax, 6
    mov     rdx, [rsp + 64 + rax * 8]
    and     ecx, 63
    shr     rdx, cl
    test    dl, 1
    jz      .skip
    lea     rdi, [rsp]
    lea     rsi, [rsp + 32]
    lea     rdx, [rsp]
    call    fe_mul
.skip:
    dec     r15d
    jns     .loop

    mov     rdx, [rsp + 96]
    mov     rax, [rsp + 0]
    mov     [rdx], rax
    mov     rax, [rsp + 8]
    mov     [rdx + 8], rax
    mov     rax, [rsp + 16]
    mov     [rdx + 16], rax
    mov     rax, [rsp + 24]
    mov     [rdx + 24], rax

    add     rsp, 128
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void fe_cswap(rdi=mask, rsi=a, rdx=b)
fe_cswap:
    xor     ecx, ecx
.lp:
    mov     rax, [rsi + rcx * 8]
    mov     r8, [rdx + rcx * 8]
    mov     r9, rax
    xor     r9, r8
    and     r9, rdi
    xor     rax, r9
    xor     r8, r9
    mov     [rsi + rcx * 8], rax
    mov     [rdx + rcx * 8], r8
    inc     ecx
    cmp     ecx, 4
    jb      .lp
    ret

; ---------------------------------------------------------------------------
; void x25519(rdi=out32, rsi=scalar32, rdx=u32)
; ---------------------------------------------------------------------------
x25519:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 576

    mov     r12, rdi                ; out
    mov     r13, rsi                ; scalar
    mov     r14, rdx                ; u

    ; clamped scalar copy @512
    mov     rax, [r13 + 0]
    mov     [rsp + 512], rax
    mov     rax, [r13 + 8]
    mov     [rsp + 520], rax
    mov     rax, [r13 + 16]
    mov     [rsp + 528], rax
    mov     rax, [r13 + 24]
    mov     [rsp + 536], rax
    and     byte [rsp + 512], 248
    and     byte [rsp + 543], 127
    or      byte [rsp + 543], 64

    ; x1 @0 = u (clear bit 255)
    mov     rax, [r14 + 0]
    mov     [rsp + 0], rax
    mov     rax, [r14 + 8]
    mov     [rsp + 8], rax
    mov     rax, [r14 + 16]
    mov     [rsp + 16], rax
    mov     rax, [r14 + 24]
    btr     rax, 63
    mov     [rsp + 24], rax

    ; x2=1 @32
    mov     qword [rsp + 32], 1
    mov     qword [rsp + 40], 0
    mov     qword [rsp + 48], 0
    mov     qword [rsp + 56], 0
    ; z2=0 @64
    mov     qword [rsp + 64], 0
    mov     qword [rsp + 72], 0
    mov     qword [rsp + 80], 0
    mov     qword [rsp + 88], 0
    ; x3=x1 @96
    mov     rax, [rsp + 0]
    mov     [rsp + 96], rax
    mov     rax, [rsp + 8]
    mov     [rsp + 104], rax
    mov     rax, [rsp + 16]
    mov     [rsp + 112], rax
    mov     rax, [rsp + 24]
    mov     [rsp + 120], rax
    ; z3=1 @128
    mov     qword [rsp + 128], 1
    mov     qword [rsp + 136], 0
    mov     qword [rsp + 144], 0
    mov     qword [rsp + 152], 0

    mov     qword [rsp + 544], 0    ; swap

    mov     r15d, 254
.loop:
    mov     eax, r15d
    mov     ecx, eax
    shr     eax, 6
    mov     rdx, [rsp + 512 + rax * 8]
    and     ecx, 63
    shr     rdx, cl
    and     edx, 1
    mov     rbx, rdx                ; bit

    mov     rax, [rsp + 544]
    xor     rax, rbx                ; swap ^= bit
    mov     [rsp + 544], rax
    mov     rdi, rax
    neg     rdi                     ; mask
    lea     rsi, [rsp + 32]
    lea     rdx, [rsp + 96]
    call    fe_cswap
    mov     rdi, [rsp + 544]
    neg     rdi
    lea     rsi, [rsp + 64]
    lea     rdx, [rsp + 128]
    call    fe_cswap
    mov     [rsp + 544], rbx        ; swap = bit

    ; A = x2 + z2
    lea     rdi, [rsp + 32]
    lea     rsi, [rsp + 64]
    lea     rdx, [rsp + 160]
    call    fe_add
    ; AA = A^2
    lea     rdi, [rsp + 160]
    lea     rsi, [rsp + 192]
    call    fe_sq
    ; B = x2 - z2
    lea     rdi, [rsp + 32]
    lea     rsi, [rsp + 64]
    lea     rdx, [rsp + 224]
    call    fe_sub
    ; BB = B^2
    lea     rdi, [rsp + 224]
    lea     rsi, [rsp + 256]
    call    fe_sq
    ; E = AA - BB
    lea     rdi, [rsp + 192]
    lea     rsi, [rsp + 256]
    lea     rdx, [rsp + 288]
    call    fe_sub
    ; C = x3 + z3
    lea     rdi, [rsp + 96]
    lea     rsi, [rsp + 128]
    lea     rdx, [rsp + 320]
    call    fe_add
    ; D = x3 - z3
    lea     rdi, [rsp + 96]
    lea     rsi, [rsp + 128]
    lea     rdx, [rsp + 352]
    call    fe_sub
    ; DA = D * A
    lea     rdi, [rsp + 352]
    lea     rsi, [rsp + 160]
    lea     rdx, [rsp + 384]
    call    fe_mul
    ; CB = C * B
    lea     rdi, [rsp + 320]
    lea     rsi, [rsp + 224]
    lea     rdx, [rsp + 416]
    call    fe_mul
    ; T0 = DA + CB
    lea     rdi, [rsp + 384]
    lea     rsi, [rsp + 416]
    lea     rdx, [rsp + 448]
    call    fe_add
    ; x3 = T0^2
    lea     rdi, [rsp + 448]
    lea     rsi, [rsp + 96]
    call    fe_sq
    ; T0 = DA - CB
    lea     rdi, [rsp + 384]
    lea     rsi, [rsp + 416]
    lea     rdx, [rsp + 448]
    call    fe_sub
    ; T1 = T0^2
    lea     rdi, [rsp + 448]
    lea     rsi, [rsp + 480]
    call    fe_sq
    ; z3 = x1 * T1
    lea     rdi, [rsp + 480]
    lea     rsi, [rsp + 0]
    lea     rdx, [rsp + 128]
    call    fe_mul
    ; x2 = AA * BB
    lea     rdi, [rsp + 192]
    lea     rsi, [rsp + 256]
    lea     rdx, [rsp + 32]
    call    fe_mul
    ; T0 = E * 121665
    lea     rdi, [rsp + 288]
    lea     rsi, [rel x25519_a24]
    lea     rdx, [rsp + 448]
    call    fe_mul
    ; T0 = AA + T0
    lea     rdi, [rsp + 192]
    lea     rsi, [rsp + 448]
    lea     rdx, [rsp + 448]
    call    fe_add
    ; z2 = E * T0
    lea     rdi, [rsp + 288]
    lea     rsi, [rsp + 448]
    lea     rdx, [rsp + 64]
    call    fe_mul

    dec     r15d
    jns     .loop

    mov     rdi, [rsp + 544]
    neg     rdi
    lea     rsi, [rsp + 32]
    lea     rdx, [rsp + 96]
    call    fe_cswap
    mov     rdi, [rsp + 544]
    neg     rdi
    lea     rsi, [rsp + 64]
    lea     rdx, [rsp + 128]
    call    fe_cswap

    lea     rdi, [rsp + 64]
    lea     rsi, [rsp + 448]
    call    fe_invert
    lea     rdi, [rsp + 32]
    lea     rsi, [rsp + 448]
    lea     rdx, [rsp + 480]
    call    fe_mul

    mov     rax, [rsp + 480]
    mov     [r12 + 0], rax
    mov     rax, [rsp + 488]
    mov     [r12 + 8], rax
    mov     rax, [rsp + 496]
    mov     [r12 + 16], rax
    mov     rax, [rsp + 504]
    mov     [r12 + 24], rax

    add     rsp, 576
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; void x25519_base(rdi=out32, rsi=scalar32)
x25519_base:
    lea     rdx, [rel x25519_base_u]
    jmp     x25519

; ---------------------------------------------------------------------------
; Self-test: RFC 7748 section 5.2 vectors
; ---------------------------------------------------------------------------
section .rodata
align 8
x25519_a24:      dq 121665, 0, 0, 0
x25519_base_u:   dq 9, 0, 0, 0

st_scalar_a: db 0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45
             db 0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a
st_pub_a:    db 0x85,0x20,0xf0,0x09,0x89,0x30,0xa7,0x54,0x74,0x8b,0x7d,0xdc,0xb4,0x3e,0xf7,0x5a
             db 0x0d,0xbf,0x3a,0x0d,0x26,0x38,0x1a,0xf4,0xeb,0xa4,0xa9,0x8e,0xaa,0x9b,0x4e,0x6a
st_scalar_b: db 0x5d,0xab,0x08,0x7e,0x62,0x4a,0x8a,0x4b,0x79,0xe1,0x7f,0x8b,0x83,0x80,0x0e,0xe6
             db 0x6f,0x3b,0xb1,0x29,0x26,0x18,0xb6,0xfd,0x1c,0x2f,0x8b,0x27,0xff,0x88,0xe0,0xeb
st_pub_b:    db 0xde,0x9e,0xdb,0x7d,0x7b,0x7d,0xc1,0xb4,0xd3,0x5b,0x61,0xc2,0xec,0xe4,0x35,0x37
             db 0x3f,0x83,0x43,0xc8,0x5b,0x78,0x67,0x4d,0xad,0xfc,0x7e,0x14,0x6f,0x88,0x2b,0x4f
st_shared:   db 0x4a,0x5d,0x9d,0x5b,0xa4,0xce,0x2d,0xe1,0x72,0x8e,0x3b,0xf4,0x80,0x35,0x0f,0x25
             db 0xe0,0x7e,0x21,0xc9,0x47,0xd1,0x9e,0x33,0x76,0xf0,0x9b,0x3c,0x1e,0x16,0x17,0x42
st_iter_in:  db 0x09,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
st_iter_sc:  db 9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
st_iter_out: db 0x42,0x2c,0x8e,0x7a,0x62,0x27,0xd7,0xbc,0xa1,0x35,0x0b,0x3e,0x2b,0xb7,0x27,0x9f
             db 0x78,0x97,0xb8,0x7b,0xb6,0x85,0x4b,0x78,0x3c,0x60,0xe8,0x03,0x11,0xae,0x30,0x79

st_msg_ok:   db "[x25519] PASS", 10, 0
st_msg_fail: db "[x25519] FAIL", 10, 0

section .bss
st_buf:      resb 32
st_buf2:     resb 32

section .text

; int memeq32(rdi=a, rsi=b) -> eax 1/0
x_memeq32:
    xor     ecx, ecx
.lp:
    mov     al, [rdi + rcx]
    cmp     al, [rsi + rcx]
    jne     .no
    inc     ecx
    cmp     ecx, 32
    jb      .lp
    mov     eax, 1
    ret
.no:
    xor     eax, eax
    ret

; int x25519_selftest(void)
x25519_selftest:
    push    rbx
    push    r12
    push    r13

    ; A = a*G matches st_pub_a
    lea     rdi, [rel st_buf]
    lea     rsi, [rel st_scalar_a]
    call    x25519_base
    lea     rdi, [rel st_buf]
    lea     rsi, [rel st_pub_a]
    call    x_memeq32
    test    eax, eax
    jz      .fail

    ; B = b*G matches st_pub_b
    lea     rdi, [rel st_buf]
    lea     rsi, [rel st_scalar_b]
    call    x25519_base
    lea     rdi, [rel st_buf]
    lea     rsi, [rel st_pub_b]
    call    x_memeq32
    test    eax, eax
    jz      .fail

    ; a*B == shared
    lea     rdi, [rel st_buf]
    lea     rsi, [rel st_scalar_a]
    lea     rdx, [rel st_pub_b]
    call    x25519
    lea     rdi, [rel st_buf]
    lea     rsi, [rel st_shared]
    call    x_memeq32
    test    eax, eax
    jz      .fail

    ; b*A == shared
    lea     rdi, [rel st_buf]
    lea     rsi, [rel st_scalar_b]
    lea     rdx, [rel st_pub_a]
    call    x25519
    lea     rdi, [rel st_buf]
    lea     rsi, [rel st_shared]
    call    x_memeq32
    test    eax, eax
    jz      .fail

    ; scalar 1 base mult -> st_iter_out
    lea     rdi, [rel st_buf]
    lea     rsi, [rel st_iter_sc]
    lea     rdx, [rel st_iter_in]
    call    x25519
    lea     rdi, [rel st_buf]
    lea     rsi, [rel st_iter_out]
    call    x_memeq32
    test    eax, eax
    jz      .fail

    lea     rdi, [rel st_msg_ok]
    call    console_write_cstr
    xor     eax, eax
    jmp     .out
.fail:
    lea     rdi, [rel st_msg_fail]
    call    console_write_cstr
    mov     eax, 1
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
