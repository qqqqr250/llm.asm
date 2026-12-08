; ============================================================================
; install.asm - OS installation onto an internal disk.
;
; /install writes a GPT with one EFI System Partition, formats the partition
; as FAT32, and copies the boot payload (BOOTX64.EFI, KERNEL.ELF, CMDLINE.TXT,
; MODEL.xxx, VERSION.TXT) from RAM images provided by the UEFI loader handoff.
;
; The kernel runs after ExitBootServices, so no firmware boot-entry API exists:
; the installed disk boots through the removable-media path
; \EFI\BOOT\BOOTX64.EFI, which every UEFI firmware probes automatically.
; ============================================================================
BITS 64
default rel

extern disk_capacity
extern disk_write
extern disk_flush
extern fat_format
extern fat_mount
extern fat_mkdir
extern fat_create
extern fat_write
extern fat_close
extern fat_exists
extern console_write_cstr
extern console_putc
extern write_u64

extern g_uefi_kimg_base
extern g_uefi_kimg_size
extern g_uefi_limg_base
extern g_uefi_limg_size
extern g_uefi_model_base
extern g_uefi_model_size

global install_run
global install_cmdline_ptr
global install_version_ptr

; GPT / ESP layout
%define INSTALL_PART_LBA        2048
%define INSTALL_TAIL_SECS       34          ; backup entries (32) + header (1) + pad
%define INSTALL_MIN_DISK_SECS   0x200000    ; 1 GiB: FAT32 wants >= 65525 clusters
%define MODEL_CHUNK             0x80000000  ; 2 GiB, same as mkuefi_img.py

; install_run return codes
%define IE_CAPACITY    -1
%define IE_TOO_SMALL   -2
%define IE_GPT         -3
%define IE_FORMAT      -4
%define IE_MOUNT       -5
%define IE_MKDIR       -6
%define IE_FILE        -7
%define IE_NO_PAYLOAD  -8

section .bss
alignb 16
i_sec:      resb 512                    ; generic sector buffer
i_entries:  resb 128 * 128              ; GPT partition entry array
i_path:     resb 32
alignb 8
i_disk:     resq 1
i_part_lba: resq 1
i_part_secs: resq 1
i_disk_secs: resq 1

section .rodata
i_esp_guid:
    db 0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11
    db 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
i_disk_guid:
    db 0x4C, 0x4C, 0x4D, 0x4F, 0x53, 0x49, 0x4E, 0x53
    db 0x54, 0x41, 0x4C, 0x4C, 0x44, 0x49, 0x53, 0x4B
i_part_guid:
    db 0x4C, 0x4C, 0x4D, 0x45, 0x53, 0x50, 0x50, 0x41
    db 0x52, 0x54, 0x4F, 0x53, 0x30, 0x30, 0x30, 0x31

i_efi_dir:      db "\EFI", 0
i_boot_dir:     db "\EFI\BOOT", 0
i_llm_dir:      db "\LLM", 0
i_loader_path:  db "\EFI\BOOT\BOOTX64.EFI", 0
i_kernel_path:  db "\LLM\KERNEL.ELF", 0
i_cmdline_path: db "\LLM\CMDLINE.TXT", 0
i_version_path: db "\LLM\VERSION.TXT", 0
i_model_path:   db "\LLM\MODEL.000", 0

i_m_small:      db "install: disk too small (need >= 1 GiB)", 10, 0
i_m_gpt:        db "install: writing GPT ...", 10, 0
i_m_gpt_bad:    db "install: GPT write FAILED", 10, 0
i_m_fmt:        db "install: formatting FAT32 ESP ...", 10, 0
i_m_fmt_bad:    db "install: FAT32 format FAILED", 10, 0
i_m_mnt_bad:    db "install: mount of the new ESP FAILED", 10, 0
i_m_dirs_bad:   db "install: creating ESP directories FAILED", 10, 0
i_m_nopayload:  db "install: loader/kernel image not available in RAM", 10, 0
i_m_file_bad:   db "install: copying a payload file FAILED", 10, 0
i_m_copying:    db "install: ", 0
i_m_bytes:      db " bytes", 10, 0
i_m_chunk:      db "install: model chunk ", 0
i_m_ok:         db "install: ESP written and verified", 10, 0
i_m_part:       db "install: ESP LBA ", 0
i_m_part_len:   db " sectors=", 0
i_m_done:       db "install: DONE - remove the installer medium and reboot", 10, 0
i_m_ver_bad:    db "install: warning: no VERSION string, writing unknown", 10, 0

section .data
install_cmdline_ptr: dq 0
install_version_ptr: dq 0
i_ver_unknown: db "unknown", 0

section .text

; ----------------------------------------------------------------------------
; uint32 crc32_ieee(rdi = buf, rsi = len) -> eax
; ----------------------------------------------------------------------------
crc32_ieee:
    mov     eax, 0xFFFFFFFF
    test    rsi, rsi
    jz      .done
.lp:
    movzx   ecx, byte [rdi]
    inc     rdi
    xor     al, cl
    mov     ecx, 8
.bit:
    test    al, 1
    jz      .shift
    shr     eax, 1
    xor     eax, 0xEDB88320
    jmp     .next
.shift:
    shr     eax, 1
.next:
    dec     ecx
    jnz     .bit
    dec     rsi
    jnz     .lp
.done:
    not     eax
    ret

; ----------------------------------------------------------------------------
; int install_write_gpt(edi=disk, rsi=part_lba, rdx=part_secs, rcx=disk_secs)
; ----------------------------------------------------------------------------
install_write_gpt:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15

    mov     r12d, edi
    mov     r13, rsi                    ; part lba
    mov     r14, rdx                    ; part secs
    mov     r15, rcx                    ; disk secs

    ; ---- protective MBR at LBA 0 ----
    lea     rdi, [rel i_sec]
    xor     eax, eax
    mov     ecx, 64
    rep     stosq
    lea     rdi, [rel i_sec]
    mov     byte [rdi + 446], 0
    mov     byte [rdi + 447], 0x00
    mov     byte [rdi + 448], 0x02
    mov     byte [rdi + 449], 0x00
    mov     byte [rdi + 450], 0xEE
    mov     byte [rdi + 451], 0xFF
    mov     byte [rdi + 452], 0xFF
    mov     byte [rdi + 453], 0xFF
    mov     dword [rdi + 454], 1
    mov     rax, r15
    dec     rax
    mov     rcx, 0xFFFFFFFF
    cmp     rax, rcx
    jbe     .mbr_sz
    mov     rax, rcx
.mbr_sz:
    mov     [rdi + 458], eax
    mov     word [rdi + 510], 0xAA55
    mov     edi, r12d
    xor     esi, esi
    mov     edx, 1
    lea     rcx, [rel i_sec]
    call    disk_write
    test    eax, eax
    js      .bad

    ; ---- partition entry array ----
    lea     rdi, [rel i_entries]
    xor     eax, eax
    mov     ecx, 128 * 128 / 8
    rep     stosq
    lea     rdi, [rel i_entries]
    lea     rsi, [rel i_esp_guid]
    mov     ecx, 16
.cp_type:
    mov     al, [rsi]
    mov     [rdi], al
    inc     rsi
    inc     rdi
    dec     ecx
    jnz     .cp_type
    lea     rsi, [rel i_part_guid]
    mov     ecx, 16
.cp_guid:
    mov     al, [rsi]
    mov     [rdi], al
    inc     rsi
    inc     rdi
    dec     ecx
    jnz     .cp_guid
    lea     rdi, [rel i_entries]
    mov     [rdi + 32], r13              ; first lba
    mov     rax, r13
    add     rax, r14
    dec     rax
    mov     [rdi + 40], rax              ; last lba
    mov     qword [rdi + 48], 0          ; attributes
    ; name: UTF-16LE "EFI System Partition"
    lea     rsi, [rel i_esp_name]
    lea     rdi, [rdi + 56]
.cp_name:
    mov     al, [rsi]
    test    al, al
    jz      .name_done
    mov     [rdi], al
    mov     byte [rdi + 1], 0
    inc     rsi
    add     rdi, 2
    jmp     .cp_name
.name_done:

    ; ---- write primary entries (LBA 2) ----
    mov     edi, r12d
    mov     esi, 2
    mov     edx, 32
    lea     rcx, [rel i_entries]
    call    disk_write
    test    eax, eax
    js      .bad

    ; ---- primary header ----
    lea     rdi, [rel i_sec]
    xor     eax, eax
    mov     ecx, 64
    rep     stosq
    lea     rdi, [rel i_sec]
    mov     dword [rdi + 0], 0x20494645    ; "EFI "
    mov     dword [rdi + 4], 0x54524150    ; "PART"
    mov     dword [rdi + 8], 0x00010000    ; revision 1.0
    mov     dword [rdi + 12], 92           ; header size
    mov     dword [rdi + 16], 0            ; crc, computed below
    mov     qword [rdi + 24], 1            ; current lba
    mov     rax, r15
    dec     rax
    mov     [rdi + 32], rax                ; backup lba
    mov     qword [rdi + 40], 34           ; first usable
    mov     rax, r15
    sub     rax, 34
    mov     [rdi + 48], rax                ; last usable
    lea     rsi, [rel i_disk_guid]
    lea     rdi, [rdi + 56]
    mov     ecx, 16
.cp_dguid:
    mov     al, [rsi]
    mov     [rdi], al
    inc     rsi
    inc     rdi
    dec     ecx
    jnz     .cp_dguid
    lea     rdi, [rel i_sec]
    mov     qword [rdi + 72], 2            ; entries lba
    mov     dword [rdi + 80], 128          ; entry count
    mov     dword [rdi + 84], 128          ; entry size
    lea     rdi, [rel i_entries]
    mov     esi, 128 * 128
    call    crc32_ieee
    lea     rdi, [rel i_sec]
    mov     [rdi + 88], eax                ; entries crc
    lea     rdi, [rel i_sec]
    mov     esi, 92
    call    crc32_ieee
    lea     rdi, [rel i_sec]
    mov     [rdi + 16], eax
    mov     edi, r12d
    mov     esi, 1
    mov     edx, 1
    lea     rcx, [rel i_sec]
    call    disk_write
    test    eax, eax
    js      .bad

    ; ---- backup entries (disk_secs - 33) ----
    mov     rsi, r15
    sub     rsi, 33
    mov     edi, r12d
    mov     edx, 32
    lea     rcx, [rel i_entries]
    call    disk_write
    test    eax, eax
    js      .bad

    ; ---- backup header (disk_secs - 1) ----
    lea     rdi, [rel i_sec]
    mov     qword [rdi + 24], 0            ; patched below
    mov     rax, r15
    dec     rax
    mov     [rdi + 24], rax                ; current = last lba
    mov     qword [rdi + 32], 1            ; backup = primary
    mov     qword [rdi + 72], 0            ; entries lba patched below
    mov     rax, r15
    sub     rax, 33
    mov     [rdi + 72], rax
    mov     dword [rdi + 16], 0
    lea     rdi, [rel i_sec]
    mov     esi, 92
    call    crc32_ieee
    lea     rdi, [rel i_sec]
    mov     [rdi + 16], eax
    mov     edi, r12d
    mov     rsi, r15
    dec     rsi
    mov     edx, 1
    lea     rcx, [rel i_sec]
    call    disk_write
    test    eax, eax
    js      .bad

    mov     edi, r12d
    call    disk_flush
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

; ----------------------------------------------------------------------------
; int inst_write_file(rdi = path, rsi = buf, rdx = len) -> 0 / -1
; ----------------------------------------------------------------------------
inst_write_file:
    push    rbx
    push    r12
    push    r13
    push    r14
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx

    lea     rdi, [rel i_m_copying]
    call    console_write_cstr
    mov     rdi, rbx
    call    console_write_cstr
    lea     rdi, [rel i_m_sp]
    call    console_write_cstr
    mov     rsi, r13
    mov     edi, 1
    call    write_u64
    lea     rdi, [rel i_m_bytes]
    call    console_write_cstr

    mov     rdi, rbx
    call    fat_create
    test    eax, eax
    js      .bad
    mov     r14, r13
    test    r14, r14
    jz      .empty
    mov     rdi, r12
    mov     rsi, r14
    call    fat_write
    cmp     rax, r14
    jne     .close_bad
    jmp     .close
.empty:
    xor     edi, edi                    ; empty file: persist the 0-size entry
    xor     esi, esi
    call    fat_write
.close:
    call    fat_close
    test    eax, eax
    js      .bad
    xor     eax, eax
    jmp     .out
.close_bad:
    call    fat_close
.bad:
    mov     eax, -1
.out:
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ----------------------------------------------------------------------------
; int inst_copy_model(void) -> 0 / -1
; Splits g_uefi_model_base/size into \LLM\MODEL.000.. (2 GiB chunks).
; ----------------------------------------------------------------------------
inst_copy_model:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    mov     r12, [rel g_uefi_model_base]
    mov     r13, [rel g_uefi_model_size]
    test    r12, r12
    jz      .ok                         ; no model in RAM: nothing to copy
    test    r13, r13
    jz      .ok

    xor     ebx, ebx                    ; chunk index
    xor     r14d, r14d                  ; file offset
.lp:
    cmp     r14, r13
    jae     .ok
    cmp     ebx, 64
    jae     .bad

    ; patch MODEL.000 digits ("\LLM\MODEL." is 11 bytes)
    lea     rdi, [rel i_model_path + 11]
    mov     eax, ebx
    mov     ecx, 100
    xor     edx, edx
    div     ecx
    add     al, '0'
    mov     [rdi], al
    mov     eax, edx
    mov     ecx, 10
    xor     edx, edx
    div     ecx
    add     al, '0'
    mov     [rdi + 1], al
    mov     eax, edx
    add     al, '0'
    mov     [rdi + 2], al

    mov     r15, r13
    sub     r15, r14                    ; bytes remaining
    mov     rax, MODEL_CHUNK
    cmp     r15, rax
    jbe     .len_ok
    mov     r15, rax
.len_ok:
    mov     rsi, r12
    add     rsi, r14
    lea     rdi, [rel i_model_path]
    mov     rdx, r15
    call    inst_write_file
    test    eax, eax
    js      .bad

    add     r14, r15
    inc     ebx
    jmp     .lp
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
    pop     rbx
    ret

; ----------------------------------------------------------------------------
; u64 inst_strlen(rdi = str) -> rax
; ----------------------------------------------------------------------------
inst_strlen:
    xor     eax, eax
.lp:
    cmp     byte [rdi + rax], 0
    je      .out
    inc     rax
    jmp     .lp
.out:
    ret

; ----------------------------------------------------------------------------
; int install_run(edi = disk index) -> 0 ok / negative install error
;
; Caller is responsible for confirmation. Disk contents are destroyed.
; ----------------------------------------------------------------------------
install_run:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15

    mov     r12d, edi
    mov     rdi, r12
    call    disk_capacity
    mov     r13, rax                    ; disk sectors
    mov     [rel i_disk_secs], rax
    test    r13, r13
    jz      .e_capacity
    cmp     r13, INSTALL_MIN_DISK_SECS
    jb      .e_small

    ; payload availability
    cmp     qword [rel g_uefi_limg_size], 0
    je      .e_nopayload
    cmp     qword [rel g_uefi_kimg_size], 0
    je      .e_nopayload

    ; partition: everything after the primary GPT up to the backup GPT
    mov     r14, r13
    sub     r14, INSTALL_TAIL_SECS
    sub     r14, INSTALL_PART_LBA       ; part secs
    and     r14, -8
    mov     [rel i_part_secs], r14
    mov     qword [rel i_part_lba], INSTALL_PART_LBA

    lea     rdi, [rel i_m_part]
    call    console_write_cstr
    mov     rsi, INSTALL_PART_LBA
    mov     edi, 1
    call    write_u64
    lea     rdi, [rel i_m_part_len]
    call    console_write_cstr
    mov     rsi, r14
    mov     edi, 1
    call    write_u64
    mov     edi, 10
    call    console_putc

    lea     rdi, [rel i_m_gpt]
    call    console_write_cstr
    mov     edi, r12d
    mov     rsi, INSTALL_PART_LBA
    mov     rdx, r14
    mov     rcx, r13
    call    install_write_gpt
    test    eax, eax
    js      .e_gpt

    lea     rdi, [rel i_m_fmt]
    call    console_write_cstr
    mov     edi, r12d
    mov     rsi, INSTALL_PART_LBA
    mov     rdx, [rel i_part_secs]
    call    fat_format
    test    eax, eax
    js      .e_format

    mov     edi, r12d
    call    fat_mount
    test    eax, eax
    js      .e_mount

    ; directories
    lea     rdi, [rel i_efi_dir]
    call    fat_mkdir
    test    eax, eax
    js      .e_mkdir
    lea     rdi, [rel i_boot_dir]
    call    fat_mkdir
    test    eax, eax
    js      .e_mkdir
    lea     rdi, [rel i_llm_dir]
    call    fat_mkdir
    test    eax, eax
    js      .e_mkdir

    ; loader
    lea     rdi, [rel i_loader_path]
    mov     rsi, [rel g_uefi_limg_base]
    mov     rdx, [rel g_uefi_limg_size]
    call    inst_write_file
    test    eax, eax
    js      .e_file

    ; kernel
    lea     rdi, [rel i_kernel_path]
    mov     rsi, [rel g_uefi_kimg_base]
    mov     rdx, [rel g_uefi_kimg_size]
    call    inst_write_file
    test    eax, eax
    js      .e_file

    ; cmdline (copied verbatim from the boot handoff)
    lea     rdi, [rel i_cmdline_path]
    mov     rsi, [rel install_cmdline_ptr]
    test    rsi, rsi
    jnz     .cmd_have
    lea     rsi, [rel i_empty]
.cmd_have:
    mov     rdi, rsi
    call    inst_strlen
    mov     rdx, rax
    lea     rdi, [rel i_cmdline_path]
    call    inst_write_file
    test    eax, eax
    js      .e_file

    ; version
    lea     rdi, [rel i_version_path]
    mov     rsi, [rel install_version_ptr]
    test    rsi, rsi
    jnz     .ver_have
    lea     rsi, [rel i_ver_unknown]
.ver_have:
    mov     rdi, rsi
    call    inst_strlen
    mov     rdx, rax
    lea     rdi, [rel i_version_path]
    call    inst_write_file
    test    eax, eax
    js      .e_file

    ; model chunks
    call    inst_copy_model
    test    eax, eax
    js      .e_file

    ; verify the critical files are really on the volume
    lea     rdi, [rel i_loader_path]
    call    fat_exists
    test    eax, eax
    js      .e_file
    lea     rdi, [rel i_kernel_path]
    call    fat_exists
    test    eax, eax
    js      .e_file

    lea     rdi, [rel i_m_ok]
    call    console_write_cstr
    xor     eax, eax
    jmp     .out

.e_capacity:
    mov     eax, IE_CAPACITY
    jmp     .out
.e_small:
    lea     rdi, [rel i_m_small]
    call    console_write_cstr
    mov     eax, IE_TOO_SMALL
    jmp     .out
.e_gpt:
    lea     rdi, [rel i_m_gpt_bad]
    call    console_write_cstr
    mov     eax, IE_GPT
    jmp     .out
.e_format:
    lea     rdi, [rel i_m_fmt_bad]
    call    console_write_cstr
    mov     eax, IE_FORMAT
    jmp     .out
.e_mount:
    lea     rdi, [rel i_m_mnt_bad]
    call    console_write_cstr
    mov     eax, IE_MOUNT
    jmp     .out
.e_mkdir:
    lea     rdi, [rel i_m_dirs_bad]
    call    console_write_cstr
    mov     eax, IE_MKDIR
    jmp     .out
.e_nopayload:
    lea     rdi, [rel i_m_nopayload]
    call    console_write_cstr
    mov     eax, IE_NO_PAYLOAD
    jmp     .out
.e_file:
    lea     rdi, [rel i_m_file_bad]
    call    console_write_cstr
    mov     eax, IE_FILE
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

section .rodata
i_esp_name:     db "EFI System Partition", 0
i_m_sp:         db " ", 0
i_empty:        db 0, 0
