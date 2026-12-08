; ============================================================================
; os/disk.asm - Polled AHCI (SATA) block driver + disk enumeration
;
; Install/update foundation: raw sector read/write on AHCI controllers
; (QEMU ich9-ahci, Intel PCH, AMD FCH). No interrupts, no caching.
;
; Public API:
;   int  disk_init(void)                    -> eax = number of disks
;   int  disk_count(void)                   -> eax
;   int  disk_capacity(edi=idx)             -> rax = sectors (0 if bad)
;   u8*  disk_model_ptr(edi=idx)            -> rax (0 if bad)
;   int  disk_read(edi=idx, rsi=lba, edx=count, rcx=buf)   -> 0 / -1
;   int  disk_write(edi=idx, rsi=lba, edx=count, rcx=buf)  -> 0 / -1
;   int  disk_flush(edi=idx)                -> 0 / -1
;   void disk_print_info(void)              -> /disks
;
; Buffers live in .bss below 4 GiB and the kernel identity-maps 0..16 GiB, so
; linear addresses are valid physical addresses for DMA. MMIO BARs are made
; uncacheable by patching the 2 MiB identity-map entries.
; ============================================================================
BITS 64

extern console_write_cstr
extern console_putc
extern write_cstr
extern write_u64
extern write_hex64_raw
extern pit_delay_us

global disk_init
global disk_count
global disk_capacity
global disk_model_ptr
global disk_read
global disk_write
global disk_flush
global disk_print_info

; --- PCI config mechanism #1 ---
%define PCI_CFG_ADDR    0xCF8
%define PCI_CFG_DATA    0xCFC
%define PCI_CMD         0x04
%define PCI_BAR5        0x24

; --- AHCI HBA registers ---
%define HBA_CAP         0x00
%define HBA_GHC         0x04
%define HBA_PI          0x0C

; --- AHCI port registers (offset from port base) ---
%define P_CLB           0x00
%define P_CLBU          0x04
%define P_FB            0x08
%define P_FBU           0x0C
%define P_IS            0x10
%define P_IE            0x14
%define P_CMD           0x18
%define P_TFD           0x20
%define P_SIG           0x24
%define P_SSTS          0x28
%define P_SCTL          0x2C
%define P_SERR          0x30
%define P_SACT          0x34
%define P_CI            0x38

%define GHC_AE          0x80000000
%define CMD_ST          0x00000001
%define CMD_FRE         0x00000010
%define CMD_CR          0x00008000
%define CMD_FR          0x00004000

%define SATA_SIG_ATA    0x00000101
%define SATA_SIG_ATAPI  0xEB140101

%define ATA_IDENTIFY      0xEC
%define ATA_READ_DMA_EXT  0x25
%define ATA_WRITE_DMA_EXT 0x35
%define ATA_FLUSH_EXT     0xEA

%define DISK_MAX        8
%define DISK_CHUNK      128          ; sectors per PRDT entry (64 KiB)

%define D_PORT          0            ; u32
%define D_SECS          8            ; u64
%define D_MODEL         16           ; 41 bytes
%define D_SIZE          64

section .bss
alignb 4096
disk_cl:        resb 1024 * DISK_MAX
disk_fb:        resb 256 * DISK_MAX
disk_ct:        resb 256 * DISK_MAX
alignb 4096
disk_idbuf:     resb 512
disk_secbuf:    resb 512
disk_gtbuf:     resb 16384
alignb 8
disk_tab:       resb D_SIZE * DISK_MAX
disk_num:       resd 1
disk_inited:    resd 1
disk_abar:      resq 1
disk_pci_bus:   resd 1
disk_pci_dev:   resd 1
disk_pci_fn:    resd 1
disk_curcmd:    resd 1
disk_wr:        resd 1
disk_model_tmp: resb 48

section .rodata
disk_msg_none:   db "[disk] no AHCI controller found", 10, 0
disk_msg_hdr:    db "[disk] AHCI controller ABAR=0x", 0
disk_msg_ports:  db " ports=", 0
disk_msg_slot:   db "[disk] ", 0
disk_msg_cap:    db ": ", 0
disk_msg_mib:    db " MiB, ", 0
disk_msg_model:  db "model ", 0
disk_msg_sect:   db " sectors", 10, 0
disk_msg_ioerr:  db "[disk] I/O error", 10, 0
disk_msg_parts:  db "  partitions:", 10, 0
disk_msg_part:   db "    #", 0
disk_msg_type:   db " type 0x", 0
disk_msg_lba:    db " start ", 0
disk_msg_cnt:    db " count ", 0
disk_msg_gpt:    db "  GPT: ", 0
disk_msg_entries:db " entry(s)", 10, 0
disk_msg_gpart:  db "    #", 0
disk_msg_gstart: db " first ", 0
disk_msg_glast:  db " last ", 0
disk_msg_esp:    db " [ESP]", 0
disk_msg_fat32:  db "  FAT32: sectors/cluster=", 0
disk_msg_fatres: db " reserved=", 0
disk_msg_ok:     db "[disk] ready", 10, 0

; GPT partition type GUID for EFI System Partition:
; C12A7328-F81F-11D2-BA4B-00A0C93EC93B (mixed-endian on disk)
disk_esp_guid:
    db 0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11
    db 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B

section .text

; ============================================================================
; PCI config space
; ============================================================================

; uint32 disk_pci_read32(edi=bus, esi=dev, edx=func, ecx=off)
disk_pci_read32:
    push    rbx
    mov     eax, edi
    shl     eax, 16
    mov     ebx, esi
    shl     ebx, 11
    or      eax, ebx
    mov     ebx, edx
    shl     ebx, 8
    or      eax, ebx
    and     ecx, 0xFC
    or      eax, ecx
    or      eax, 0x80000000
    mov     dx, PCI_CFG_ADDR
    out     dx, eax
    mov     dx, PCI_CFG_DATA
    in      eax, dx
    pop     rbx
    ret

; void disk_pci_write32(edi=bus, esi=dev, edx=func, ecx=off, r8d=val)
disk_pci_write32:
    push    rbx
    mov     eax, edi
    shl     eax, 16
    mov     ebx, esi
    shl     ebx, 11
    or      eax, ebx
    mov     ebx, edx
    shl     ebx, 8
    or      eax, ebx
    and     ecx, 0xFC
    or      eax, ecx
    or      eax, 0x80000000
    mov     dx, PCI_CFG_ADDR
    out     dx, eax
    mov     dx, PCI_CFG_DATA
    mov     eax, r8d
    out     dx, eax
    pop     rbx
    ret

; int disk_pci_find_ahci(void) -> eax 1/0, fills disk_abar + bus/dev/fn
disk_pci_find_ahci:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    xor     r12d, r12d                  ; bus
.bus:
    xor     r13d, r13d                  ; dev
.dev:
    xor     r14d, r14d                  ; func
.fn:
    mov     edi, r12d
    mov     esi, r13d
    mov     edx, r14d
    xor     ecx, ecx
    call    disk_pci_read32
    cmp     ax, 0xFFFF
    je      .next_fn

    mov     edi, r12d
    mov     esi, r13d
    mov     edx, r14d
    mov     ecx, 0x08
    call    disk_pci_read32
    mov     ebx, eax
    and     ebx, 0xFFFFFF00
    cmp     ebx, 0x01060100             ; class 01 subclass 06 progif 01
    je      .found

.next_fn:
    inc     r14d
    cmp     r14d, 8
    jb      .fn
    inc     r13d
    cmp     r13d, 32
    jb      .dev
    inc     r12d
    cmp     r12d, 256
    jb      .bus
    xor     eax, eax
    jmp     .done

.found:
    mov     [rel disk_pci_bus], r12d
    mov     [rel disk_pci_dev], r13d
    mov     [rel disk_pci_fn], r14d

    mov     edi, r12d
    mov     esi, r13d
    mov     edx, r14d
    mov     ecx, PCI_BAR5
    call    disk_pci_read32
    mov     r15d, eax
    and     r15d, 0xFFFFFFF0
    test    al, 1                       ; I/O BAR?
    jnz     .no
    test    r15d, r15d
    jz      .no

    ; 64-bit BAR?
    mov     edi, r12d
    mov     esi, r13d
    mov     edx, r14d
    mov     ecx, PCI_BAR5
    call    disk_pci_read32
    mov     ebx, eax
    and     ebx, 6
    cmp     ebx, 4
    jne     .bar_done
    mov     edi, r12d
    mov     esi, r13d
    mov     edx, r14d
    mov     ecx, PCI_BAR5 + 4
    call    disk_pci_read32
    shl     rax, 32
    or      r15, rax
.bar_done:
    mov     [rel disk_abar], r15

    ; memory space + bus master
    mov     edi, r12d
    mov     esi, r13d
    mov     edx, r14d
    mov     ecx, PCI_CMD
    call    disk_pci_read32
    mov     r8d, eax
    or      r8d, 0x6
    mov     edi, r12d
    mov     esi, r13d
    mov     edx, r14d
    mov     ecx, PCI_CMD
    call    disk_pci_write32

    mov     eax, 1
    jmp     .done
.no:
    xor     eax, eax
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ============================================================================
; Make a physical MMIO range uncacheable (2 MiB identity-map entries)
; ============================================================================

; void disk_map_uc(rdi=pa, rsi=len)
disk_map_uc:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    mov     r12, rdi
    lea     r13, [rdi + rsi + 0x1FFFFF]
    mov     rax, 0xFFFFFFFFFFE00000
    and     r13, rax

    mov     rax, cr3
    mov     rcx, 0x000FFFFFFFFFF000
    and     rax, rcx
    mov     r14, rax
    mov     r15, 0x000FFFFFFFFFF000
.loop:
    cmp     r12, r13
    jae     .done
    mov     rax, r12
    shr     rax, 39
    and     eax, 0x1FF
    lea     rbx, [r14 + rax * 8]
    mov     rax, [rbx]
    test    al, 1
    jz      .next
    and     rax, r15
    mov     r14, rax

    mov     rax, r12
    shr     rax, 30
    and     eax, 0x1FF
    lea     rbx, [r14 + rax * 8]
    mov     rax, [rbx]
    test    al, 1
    jz      .restore
    and     rax, r15
    mov     r14, rax

    mov     rax, r12
    shr     rax, 21
    and     eax, 0x1FF
    lea     rbx, [r14 + rax * 8]
    mov     rax, [rbx]
    or      rax, 0x18                  ; PCD | PWT
    mov     [rbx], rax
    mov     rax, r12
    invlpg  [rax]
.restore:
    mov     rax, cr3
    mov     rcx, 0x000FFFFFFFFFF000
    and     rax, rcx
    mov     r14, rax
.next:
    add     r12, 0x200000
    jmp     .loop
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ============================================================================
; AHCI port helpers
; ============================================================================

; int disk_wait_link(rdi=portbase) -> eax 1/0
disk_wait_link:
    push    rbx
    push    r12
    mov     r12, rdi

    ; DET=0 (no device) or DET=4 (offline) means there is nothing to wait for;
    ; probe without paying the 2.5 s reset timeout on every empty port.
    mov     eax, [r12 + P_SSTS]
    and     eax, 0xF
    jz      .none
    cmp     eax, 4
    je      .none

    mov     ebx, 500                    ; 500 ms
.direct:
    mov     eax, [r12 + P_SSTS]
    mov     ecx, eax
    and     ecx, 0xF
    cmp     ecx, 3                      ; DET = established
    jne     .ddelay
    shr     eax, 8
    and     eax, 0xF
    cmp     eax, 1                      ; IPM = active
    je      .ok
.ddelay:
    mov     edi, 1000
    call    pit_delay_us
    dec     ebx
    jnz     .direct

    ; COMRESET then wait up to 2 s
    mov     dword [r12 + P_SCTL], 0x301
    mov     edi, 2000
    call    pit_delay_us
    mov     dword [r12 + P_SCTL], 0
    mov     ebx, 2000
.reset:
    mov     eax, [r12 + P_SSTS]
    mov     ecx, eax
    and     ecx, 0xF
    cmp     ecx, 3
    jne     .rdelay
    shr     eax, 8
    and     eax, 0xF
    cmp     eax, 1
    je      .ok
.rdelay:
    mov     edi, 1000
    call    pit_delay_us
    dec     ebx
    jnz     .reset
    xor     eax, eax
    jmp     .out
.none:
    xor     eax, eax
.ok:
    mov     eax, 1
.out:
    pop     r12
    pop     rbx
    ret

; int disk_port_init(edi=port) -> eax 1/0
disk_port_init:
    push    rbx
    push    rbp
    push    r12

    mov     r12d, edi
    mov     rax, [rel disk_abar]
    mov     ebx, r12d
    shl     ebx, 7
    lea     rbp, [rax + rbx + 0x100]

    ; stop command engine
    mov     eax, [rbp + P_CMD]
    and     eax, ~CMD_ST
    mov     [rbp + P_CMD], eax
    mov     ecx, 5000000
.w1:
    test    dword [rbp + P_CMD], CMD_CR
    jz      .s1
    mov     edi, 1000
    call    pit_delay_us
    sub     ecx, 1000
    jg      .w1
    jmp     .fail
.s1:
    ; stop FIS receive
    mov     eax, [rbp + P_CMD]
    and     eax, ~CMD_FRE
    mov     [rbp + P_CMD], eax
    mov     ecx, 5000000
.w2:
    test    dword [rbp + P_CMD], CMD_FR
    jz      .s2
    mov     edi, 1000
    call    pit_delay_us
    sub     ecx, 1000
    jg      .w2
    jmp     .fail
.s2:
    ; command list base
    mov     eax, r12d
    shl     eax, 10
    lea     rdx, [rel disk_cl]
    add     rdx, rax
    mov     [rbp + P_CLB], edx
    shr     rdx, 32
    mov     [rbp + P_CLBU], edx

    ; FIS receive base
    mov     eax, r12d
    shl     eax, 8
    lea     rdx, [rel disk_fb]
    add     rdx, rax
    mov     [rbp + P_FB], edx
    shr     rdx, 32
    mov     [rbp + P_FBU], edx

    mov     dword [rbp + P_IS], 0xFFFFFFFF
    mov     dword [rbp + P_SERR], 0xFFFFFFFF
    mov     dword [rbp + P_IE], 0
    mov     dword [rbp + P_SACT], 0

    ; start FIS receive
    mov     eax, [rbp + P_CMD]
    or      eax, CMD_FRE
    mov     [rbp + P_CMD], eax
    mov     ecx, 5000000
.w3:
    test    dword [rbp + P_CMD], CMD_FR
    jnz     .s3
    mov     edi, 1000
    call    pit_delay_us
    sub     ecx, 1000
    jg      .w3
    jmp     .fail
.s3:
    ; start command engine
    mov     eax, [rbp + P_CMD]
    or      eax, CMD_ST
    mov     [rbp + P_CMD], eax
    mov     ecx, 5000000
.w4:
    test    dword [rbp + P_CMD], CMD_CR
    jnz     .ok
    mov     edi, 1000
    call    pit_delay_us
    sub     ecx, 1000
    jg      .w4
.fail:
    xor     eax, eax
    jmp     .out
.ok:
    mov     eax, 1
.out:
    pop     r12
    pop     rbp
    pop     rbx
    ret

; ----------------------------------------------------------------------------
; int disk_xfer(edi=port, esi=command, rdx=lba, ecx=count, r8=buf, r9d=write)
;                              -> eax 0 / -1
; count is in 512-byte sectors (0 for FLUSH). Uses command slot 0.
; ----------------------------------------------------------------------------
disk_xfer:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15

    mov     r12d, edi
    mov     [rel disk_curcmd], esi
    mov     r13, rdx
    mov     r14d, ecx
    mov     r15, r8
    mov     [rel disk_wr], r9d

    ; port base
    mov     rax, [rel disk_abar]
    mov     ebx, r12d
    shl     ebx, 7
    lea     rbp, [rax + rbx + 0x100]

    ; wait for engine idle
    mov     ecx, 3000000
.wait:
    test    dword [rbp + P_CI], 1
    jnz     .wdelay
    test    dword [rbp + P_TFD], 0x88    ; BSY | DRQ
    jz      .idle
.wdelay:
    mov     edi, 1000
    call    pit_delay_us
    sub     ecx, 1000
    jg      .wait
    jmp     .fail
.idle:
    mov     dword [rbp + P_IS], 0xFFFFFFFF
    mov     dword [rbp + P_SERR], 0xFFFFFFFF

    ; command table for this port
    mov     eax, r12d
    shl     eax, 8
    lea     rbx, [rel disk_ct]
    add     rbx, rax

    ; zero CT (144 bytes is enough for CFIS + ACMD + 1 PRDT)
    push    rdi
    cld
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, 18
    rep stosq
    pop     rdi

    ; CFIS: H2D register FIS
    mov     byte [rbx + 0], 0x27
    mov     byte [rbx + 1], 0x80
    mov     eax, [rel disk_curcmd]
    mov     [rbx + 2], al
    mov     byte [rbx + 3], 0

    mov     rax, r13
    mov     [rbx + 4], al
    shr     rax, 8
    mov     [rbx + 5], al
    shr     rax, 8
    mov     [rbx + 6], al
    mov     byte [rbx + 7], 0x40         ; LBA mode, drive 0
    shr     rax, 8
    mov     [rbx + 8], al
    shr     rax, 8
    mov     [rbx + 9], al
    shr     rax, 8
    mov     [rbx + 10], al
    mov     byte [rbx + 11], 0

    mov     eax, r14d
    mov     [rbx + 12], al
    shr     eax, 8
    mov     [rbx + 13], al
    mov     byte [rbx + 14], 0
    mov     byte [rbx + 15], 0

    ; PRDT (single entry)
    test    r14d, r14d
    jz      .no_prdt
    mov     [rbx + 0x80], r15
    mov     dword [rbx + 0x88], 0
    mov     eax, r14d
    shl     eax, 9
    dec     eax
    mov     [rbx + 0x8C], eax
.no_prdt:

    ; command header slot 0
    mov     eax, r12d
    shl     eax, 10
    lea     rsi, [rel disk_cl]
    add     rsi, rax
    mov     qword [rsi + 0], 0
    mov     qword [rsi + 8], 0
    mov     qword [rsi + 16], 0
    mov     qword [rsi + 24], 0

    mov     eax, 5                       ; CFL = 5 dwords
    test    dword [rel disk_wr], 0
    jz      .nowrite
    or      eax, 0x40                    ; W = write to device
.nowrite:
    test    r14d, r14d
    jz      .noprdtl
    or      eax, 0x00010000              ; PRDTL = 1
.noprdtl:
    mov     [rsi + 0], eax
    mov     [rsi + 8], ebx               ; CTBA low
    mov     rax, rbx
    shr     rax, 32
    mov     [rsi + 12], eax              ; CTBA high

    mfence
    mov     dword [rbp + P_CI], 1

    mov     ecx, 5000000
.poll:
    test    dword [rbp + P_CI], 1
    jz      .complete
    mov     edi, 1000
    call    pit_delay_us
    sub     ecx, 1000
    jg      .poll
    jmp     .fail
.complete:
    mov     eax, [rbp + P_IS]
    mov     dword [rbp + P_IS], 0xFFFFFFFF
    mov     dword [rbp + P_SERR], 0xFFFFFFFF
    test    eax, 0x78000000              ; TFES|HBFS|HBDS|IFS
    jnz     .fail
    test    dword [rbp + P_TFD], 1       ; ERR
    jnz     .fail
    xor     eax, eax
    jmp     .out
.fail:
    mov     eax, -1
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; ============================================================================
; Disk table
; ============================================================================

; int disk_add(edi=port, rsi=sectors, rdx=model_ptr) -> eax 1/0
disk_add:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    mov     r12d, [rel disk_num]
    cmp     r12d, DISK_MAX
    jae     .full
    mov     r13d, edi
    mov     r14, rsi
    mov     r15, rdx

    mov     rax, D_SIZE
    imul    rax, r12
    lea     rbx, [rel disk_tab]
    add     rbx, rax

    mov     [rbx + D_PORT], r13d
    mov     [rbx + D_SECS], r14
    lea     rdi, [rbx + D_MODEL]
    mov     rsi, r15
    mov     ecx, 40
.copy:
    mov     al, [rsi]
    mov     [rdi], al
    test    al, al
    jz      .copied
    inc     rsi
    inc     rdi
    dec     ecx
    jnz     .copy
    mov     byte [rdi], 0
.copied:
    inc     dword [rel disk_num]
    mov     eax, 1
    jmp     .out
.full:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void disk_trim(rdi=str)
disk_trim:
    push    rdi
    mov     rsi, rdi
    xor     ecx, ecx
.len:
    cmp     byte [rsi + rcx], 0
    je      .got
    inc     ecx
    jmp     .len
.got:
    test    ecx, ecx
    jz      .done
    mov     al, [rsi + rcx - 1]
    cmp     al, ' '
    jne     .done
    dec     ecx
    mov     byte [rsi + rcx], 0
    jmp     .got
.done:
    pop     rdi
    ret

; int disk_init(void) -> eax = number of disks
disk_init:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15

    cmp     dword [rel disk_inited], 0
    jne     .already
    mov     dword [rel disk_inited], 1
    mov     dword [rel disk_num], 0

    call    disk_pci_find_ahci
    test    eax, eax
    jz      .none

    mov     rax, [rel disk_abar]
    test    rax, rax
    jz      .none

    mov     rdi, rax
    mov     esi, 0x2000
    call    disk_map_uc

    mov     rbx, [rel disk_abar]
    mov     eax, [rbx + HBA_GHC]
    or      eax, GHC_AE
    mov     [rbx + HBA_GHC], eax

    lea     rdi, [rel disk_msg_hdr]
    call    console_write_cstr
    mov     rdi, rbx
    call    write_hex64_raw
    lea     rdi, [rel disk_msg_ports]
    call    console_write_cstr
    mov     eax, [rbx + HBA_PI]
    mov     rsi, rax
    mov     edi, 1
    call    write_u64
    mov     edi, 10
    call    console_putc

    mov     r12d, [rbx + HBA_PI]
    xor     r13d, r13d                   ; port
.port:
    cmp     r13d, 32
    jae     .ports_done
    bt      r12d, r13d
    jnc     .next

    mov     rax, r13
    shl     rax, 7
    lea     rbp, [rbx + rax + 0x100]

    mov     rdi, rbp
    call    disk_wait_link
    test    eax, eax
    jz      .next
    mov     eax, [rbp + P_SIG]
    cmp     eax, SATA_SIG_ATA
    jne     .next

    mov     edi, r13d
    call    disk_port_init
    test    eax, eax
    jz      .next

    ; IDENTIFY DEVICE
    mov     edi, r13d
    mov     esi, ATA_IDENTIFY
    xor     edx, edx
    mov     ecx, 1
    lea     r8, [rel disk_idbuf]
    xor     r9d, r9d
    call    disk_xfer
    test    eax, eax
    js      .next

    ; model words 27..46, byte-swapped per word
    lea     rsi, [rel disk_idbuf + 54]
    lea     rdi, [rel disk_model_tmp]
    xor     ecx, ecx
.model:
    mov     ax, [rsi + rcx * 2]
    xchg    al, ah
    mov     [rdi], al
    mov     [rdi + 1], ah
    add     rdi, 2
    inc     ecx
    cmp     ecx, 20
    jb      .model
    mov     byte [rdi], 0
    lea     rdi, [rel disk_model_tmp]
    call    disk_trim

    ; capacity: words 100..103 (48-bit), else words 60..61
    mov     r14, [rel disk_idbuf + 200]
    test    r14, r14
    jnz     .cap
    movzx   r14d, word [rel disk_idbuf + 120]
.cap:
    mov     edi, r13d
    mov     rsi, r14
    lea     rdx, [rel disk_model_tmp]
    call    disk_add

    ; report: [disk] N: X MiB, model Y
    lea     rdi, [rel disk_msg_slot]
    call    console_write_cstr
    mov     edi, [rel disk_num]
    dec     edi
    mov     esi, edi
    mov     edi, 0
    ; print index with write_u64 needs fd; use console
    mov     eax, [rel disk_num]
    dec     eax
    mov     rdi, rax
    call    write_hex64_raw
    lea     rdi, [rel disk_msg_cap]
    call    console_write_cstr
    mov     rax, r14
    shr     rax, 11
    mov     rdi, rax
    call    write_hex64_raw
    lea     rdi, [rel disk_msg_mib]
    call    console_write_cstr
    lea     rdi, [rel disk_msg_model]
    call    console_write_cstr
    lea     rdi, [rel disk_model_tmp]
    call    console_write_cstr
    mov     edi, 10
    call    console_putc

.next:
    inc     r13d
    jmp     .port
.ports_done:
    jmp     .count
.none:
    lea     rdi, [rel disk_msg_none]
    call    console_write_cstr
.count:
    mov     eax, [rel disk_num]
    jmp     .out
.already:
    mov     eax, [rel disk_num]
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; int disk_count(void)
disk_count:
    mov     eax, [rel disk_num]
    ret

; int disk_capacity(edi=idx) -> rax
disk_capacity:
    cmp     edi, [rel disk_num]
    jae     .bad
    mov     eax, edi
    imul    rax, D_SIZE
    lea     rcx, [rel disk_tab]
    add     rcx, rax
    mov     rax, [rcx + D_SECS]
    ret
.bad:
    xor     eax, eax
    ret

; void* disk_model_ptr(edi=idx) -> rax
disk_model_ptr:
    cmp     edi, [rel disk_num]
    jae     .bad
    mov     eax, edi
    imul    rax, D_SIZE
    lea     rcx, [rel disk_tab]
    add     rcx, rax
    lea     rax, [rcx + D_MODEL]
    ret
.bad:
    xor     eax, eax
    ret

; ============================================================================
; Public sector I/O
; ============================================================================

; int disk_read(edi=idx, rsi=lba, edx=count, rcx=buf)
disk_read:
    xor     r9d, r9d
    jmp     disk_io

; int disk_write(edi=idx, rsi=lba, edx=count, rcx=buf)
disk_write:
    mov     r9d, 1

; int disk_io(edi=idx, rsi=lba, edx=count, rcx=buf, r9d=write)
disk_io:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15

    cmp     edi, [rel disk_num]
    jae     .bad
    mov     r12d, edi
    mov     r13, rsi
    mov     r14d, edx
    mov     r15, rcx
    mov     ebx, r9d

    mov     eax, r12d
    imul    rax, D_SIZE
    lea     rcx, [rel disk_tab]
    add     rcx, rax
    mov     ebp, [rcx + D_PORT]

.loop:
    test    r14d, r14d
    jz      .ok
    mov     ecx, r14d
    cmp     ecx, DISK_CHUNK
    jbe     .have
    mov     ecx, DISK_CHUNK
.have:
    mov     edi, ebp
    mov     esi, ATA_READ_DMA_EXT
    test    ebx, ebx
    jz      .go
    mov     esi, ATA_WRITE_DMA_EXT
.go:
    mov     rdx, r13
    mov     r8, r15
    mov     r9d, ebx
    call    disk_xfer
    test    eax, eax
    js      .bad

    mov     eax, r14d
    cmp     eax, DISK_CHUNK
    jbe     .adv
    mov     eax, DISK_CHUNK
.adv:
    add     r13, rax
    sub     r14d, eax
    shl     rax, 9
    add     r15, rax
    jmp     .loop
.ok:
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -1
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; int disk_flush(edi=idx)
disk_flush:
    push    rbx
    push    r12
    cmp     edi, [rel disk_num]
    jae     .bad
    mov     r12d, edi
    mov     eax, r12d
    imul    rax, D_SIZE
    lea     rbx, [rel disk_tab]
    add     rbx, rax
    mov     edi, [rbx + D_PORT]
    mov     esi, ATA_FLUSH_EXT
    xor     edx, edx
    xor     ecx, ecx
    xor     r8d, r8d
    xor     r9d, r9d
    call    disk_xfer
    jmp     .out
.bad:
    mov     eax, -1
.out:
    pop     r12
    pop     rbx
    ret

; ============================================================================
; /disks
; ============================================================================

; void disk_print_info(void)
disk_print_info:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    call    disk_init
    mov     r12d, eax
    test    r12d, r12d
    jnz     .have
    lea     rdi, [rel disk_msg_none]
    call    console_write_cstr
    jmp     .out
.have:
    xor     r13d, r13d
.loop:
    cmp     r13d, r12d
    jae     .out
    mov     eax, r13d
    imul    rax, D_SIZE
    lea     rbx, [rel disk_tab]
    add     rbx, rax

    lea     rdi, [rel disk_msg_slot]
    call    console_write_cstr
    mov     rdi, r13
    call    write_hex64_raw
    lea     rdi, [rel disk_msg_cap]
    call    console_write_cstr
    mov     rax, [rbx + D_SECS]
    shr     rax, 11
    mov     rdi, rax
    call    write_hex64_raw
    lea     rdi, [rel disk_msg_mib]
    call    console_write_cstr
    lea     rdi, [rbx + D_MODEL]
    call    console_write_cstr
    lea     rdi, [rel disk_msg_sect]
    call    console_write_cstr

    ; partition table
    mov     edi, r13d
    xor     esi, esi
    mov     edx, 1
    lea     rcx, [rel disk_secbuf]
    call    disk_read
    test    eax, eax
    js      .next
    cmp     word [rel disk_secbuf + 510], 0xAA55
    jne     .next

    ; GPT?
    mov     edi, r13d
    mov     esi, 1
    mov     edx, 1
    lea     rcx, [rel disk_secbuf]
    call    disk_read
    test    eax, eax
    js      .next
    cmp     dword [rel disk_secbuf + 0], 0x20494645   ; "EFI "
    jne     .mbr
    cmp     dword [rel disk_secbuf + 4], 0x54524150   ; "PART"
    jne     .mbr
    jmp     .gpt

.mbr:
    lea     rdi, [rel disk_msg_parts]
    call    console_write_cstr
    xor     r14d, r14d
.part:
    cmp     r14d, 4
    jae     .next
    lea     rbx, [rel disk_secbuf + 446]
    mov     eax, r14d
    shl     eax, 4
    add     rbx, rax
    movzx   eax, byte [rbx + 4]
    test    eax, eax
    jz      .part_next
    lea     rdi, [rel disk_msg_part]
    call    console_write_cstr
    mov     rdi, r14
    call    write_hex64_raw
    lea     rdi, [rel disk_msg_type]
    call    console_write_cstr
    movzx   eax, byte [rbx + 4]
    mov     rdi, rax
    call    write_hex64_raw
    lea     rdi, [rel disk_msg_lba]
    call    console_write_cstr
    mov     eax, [rbx + 8]
    mov     rdi, rax
    call    write_hex64_raw
    lea     rdi, [rel disk_msg_cnt]
    call    console_write_cstr
    mov     eax, [rbx + 12]
    mov     rdi, rax
    call    write_hex64_raw
    mov     edi, 10
    call    console_putc
.part_next:
    inc     r14d
    jmp     .part

.gpt:
    ; header: entries LBA at +72, count at +80, entry size at +84
    mov     r14, [rel disk_secbuf + 72]
    mov     r15d, [rel disk_secbuf + 80]
    mov     eax, [rel disk_secbuf + 84]
    mov     [rel disk_entsz], eax
    lea     rdi, [rel disk_msg_gpt]
    call    console_write_cstr
    mov     rdi, r15
    call    write_hex64_raw
    lea     rdi, [rel disk_msg_entries]
    call    console_write_cstr

    ; read up to 4 KiB of entries into disk_gtbuf
    mov     edi, r13d
    mov     rsi, r14
    mov     edx, 8
    lea     rcx, [rel disk_gtbuf]
    call    disk_read
    test    eax, eax
    js      .next

    xor     r14d, r14d                   ; entry number
.gpt_ent:
    cmp     r14d, r15d
    jae     .next
    cmp     r14d, 16
    jae     .next
    mov     eax, r14d
    imul    eax, [rel disk_entsz]
    lea     rbx, [rel disk_gtbuf]
    add     rbx, rax
    ; empty type GUID?
    mov     rax, [rbx]
    or      rax, [rbx + 8]
    jz      .gpt_next

    lea     rdi, [rel disk_msg_gpart]
    call    console_write_cstr
    mov     rdi, r14
    call    write_hex64_raw
    lea     rdi, [rel disk_msg_gstart]
    call    console_write_cstr
    mov     rax, [rbx + 32]
    mov     rdi, rax
    call    write_hex64_raw
    lea     rdi, [rel disk_msg_glast]
    call    console_write_cstr
    mov     rax, [rbx + 40]
    mov     rdi, rax
    call    write_hex64_raw

    ; ESP type?
    lea     rsi, [rel disk_esp_guid]
    mov     rax, [rbx]
    cmp     rax, [rsi]
    jne     .gpt_nl
    mov     rax, [rbx + 8]
    cmp     rax, [rsi + 8]
    jne     .gpt_nl
    lea     rdi, [rel disk_msg_esp]
    call    console_write_cstr
.gpt_nl:
    mov     edi, 10
    call    console_putc
.gpt_next:
    inc     r14d
    jmp     .gpt_ent

.next:
    inc     r13d
    jmp     .loop
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

section .bss
disk_entsz:     resd 1
