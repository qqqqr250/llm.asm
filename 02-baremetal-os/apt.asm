; ============================================================================
; apt.asm - in-place OS self-update over HTTPS.
;
;   /apt update [base-url]   fetch <base>/index.txt into RAM
;   /apt upgrade             download, SHA-256-verify and install each newer
;                            package from the cached index onto the boot ESP
;
; Index format v1, one package per line ('#' comments and blank lines allowed):
;
;   <esp-path> <size> <64-hex-sha256> <version> <url-path>
;
; e.g.  \LLM\KERNEL.ELF 224048 <sha> 0.5.1 /KERNEL.ELF
;
; The package URL is <base> + <url-path>, so a flat GitHub release mirror
; (<base> = .../releases/latest/download, <url-path> = /KERNEL.ELF) and a
; tree mirror (<base> = https://host/os, <url-path> = /LLM/KERNEL.ELF) both
; work. A package is downloaded completely into RAM, hashed, written to a
; temporary file, read back and hashed again, and only then renamed over the
; final name - so a corrupt transfer never replaces a working kernel.
; ============================================================================
BITS 64
default rel

extern console_write
extern console_write_cstr
extern console_putc
extern write_u64
extern str_len
extern str_eq
extern parse_u64
extern sha256
extern sys_mmap_anon
extern net_download
extern disk_init
extern disk_count
extern fat_mount
extern fat_open
extern fat_read
extern fat_create
extern fat_write
extern fat_close
extern fat_exists
extern fat_unlink
extern fat_rename

global apt_update
global apt_upgrade

%define APT_INDEX_CAP   65536
%define APT_URL_CAP     512
%define APT_MAX_DL      0x4000000       ; 64 MiB per package (RAM budget)

section .bss
alignb 16
apt_index:       resb APT_INDEX_CAP
apt_url:         resb APT_URL_CAP
apt_base:        resb APT_URL_CAP
apt_installed:   resb 64
apt_digest:      resb 32
apt_hex:         resb 65
apt_tmp:         resb 160
alignb 8
apt_cursor:      resq 1
apt_index_len:   resq 1
apt_ver_ptr:     resq 1
apt_pkg_url:     resq 1
apt_has_index:   resd 1

section .data
apt_default_base:  db "https://github.com/qqqqr250/llm.asm/releases/latest/download", 0
apt_ver_unknown:   db "0.0.0", 0
apt_index_name:    db "/index.txt", 0
apt_temp_name:     db "APT.NEW", 0
apt_kernel_path:   db "\LLM\KERNEL.ELF", 0
apt_ver_path:      db "\LLM\VERSION.TXT", 0
apt_hexchars:      db "0123456789abcdef"

section .rodata
msg_apt_fetch:     db "[apt] fetching ", 0
msg_apt_bytes:     db "[apt] index: ", 0
msg_apt_bytes2:    db " bytes", 10, 0
msg_apt_fail:      db "[apt] update failed", 10, 0
msg_apt_none:      db "[apt] no index in memory; run /apt update first", 10, 0
msg_apt_noesp:     db "[apt] no bootable ESP with \\LLM\\KERNEL.ELF found", 10, 0
msg_apt_uptodate:  db "[apt] everything is up to date", 10, 0
msg_apt_installing:db "[apt] installing ", 0
msg_apt_ver_from:  db " (", 0
msg_apt_ver_to:    db " -> ", 0
msg_apt_ver_end:   db ")", 10, 0
msg_apt_big:       db "[apt] skipping (too large for the RAM budget): ", 0
msg_apt_dlbad:     db "[apt] download failed: ", 0
msg_apt_sha:       db "[apt] SHA-256 MISMATCH, keeping the old file: ", 0
msg_apt_wrbad:     db "[apt] write/verify failed: ", 0
msg_apt_ok:        db "[apt] upgrade complete; reboot to run the new kernel", 10, 0
msg_apt_failed:    db "[apt] upgrade failed; the installed system is unchanged", 10, 0
msg_apt_partial:   db "[apt] some packages failed and were skipped", 10, 0

section .text

; ----------------------------------------------------------------------------
; rdi = dst, rsi = src; copies including the NUL, returns rdi at the NUL
; ----------------------------------------------------------------------------
apt_copyz:
.lp:
    mov     al, [rsi]
    mov     [rdi], al
    test    al, al
    jz      .done
    inc     rsi
    inc     rdi
    jmp     .lp
.done:
    ret

; ----------------------------------------------------------------------------
; rdi = base, rsi = out; out = base + "/index.txt"
; ----------------------------------------------------------------------------
apt_build_index_url:
    push    rbx
    mov     rbx, rsi
.lp:
    mov     al, [rdi]
    test    al, al
    jz      .tail
    mov     [rsi], al
    inc     rdi
    inc     rsi
    jmp     .lp
.tail:
    mov     byte [rsi], 0           ; terminate the copied base before appending
    mov     rdi, rbx
.find:
    cmp     byte [rdi], 0
    je      .at_end
    inc     rdi
    jmp     .find
.at_end:
    lea     rsi, [rel apt_index_name]
.cp:
    mov     al, [rsi]
    mov     [rdi], al
    test    al, al
    jz      .done
    inc     rsi
    inc     rdi
    jmp     .cp
.done:
    pop     rbx
    ret

; ----------------------------------------------------------------------------
; rdi = base, rsi = url path, rdx = out; URL = base + url path
; ----------------------------------------------------------------------------
apt_build_pkg_url:
    push    rbx
    push    r12
    mov     rbx, rdx
    mov     r12, rsi
.lp:
    mov     al, [rdi]
    test    al, al
    jz      .path
    mov     [rdx], al
    inc     rdi
    inc     rdx
    jmp     .lp
.path:
    cmp     byte [r12], '/'
    je      .copy
    mov     byte [rdx], '/'
    inc     rdx
.copy:
    mov     al, [r12]
    test    al, al
    jz      .done
    mov     [rdx], al
    inc     r12
    inc     rdx
    jmp     .copy
.done:
    mov     byte [rdx], 0
    pop     r12
    pop     rbx
    ret

; ----------------------------------------------------------------------------
; rax = next token (NUL-terminated in the index) or 0; advances apt_cursor
; ----------------------------------------------------------------------------
apt_tok:
    mov     rsi, [rel apt_cursor]
    mov     al, [rsi]
    test    al, al
    jz      .none
.lskip:
    cmp     al, ' '
    je      .adv
    cmp     al, 9
    je      .adv
    cmp     al, 13
    je      .adv
    cmp     al, 10
    je      .adv
    jmp     .start
.adv:
    inc     rsi
    mov     al, [rsi]
    test    al, al
    jz      .none
    jmp     .lskip
.start:
    mov     rax, rsi
.scan:
    mov     dl, [rsi]
    test    dl, dl
    jz      .end0
    cmp     dl, ' '
    je      .sep
    cmp     dl, 9
    je      .sep
    cmp     dl, 13
    je      .sep
    cmp     dl, 10
    je      .sep
    inc     rsi
    jmp     .scan
.sep:
    mov     byte [rsi], 0
    inc     rsi
    mov     [rel apt_cursor], rsi
    ret
.end0:
    mov     [rel apt_cursor], rsi
    ret
.none:
    xor     eax, eax
    ret

; ----------------------------------------------------------------------------
; advance apt_cursor past horizontal/vertical whitespace
; ----------------------------------------------------------------------------
apt_skip_blank:
    mov     rsi, [rel apt_cursor]
.lp:
    mov     al, [rsi]
    test    al, al
    jz      .done
    cmp     al, ' '
    je      .adv
    cmp     al, 9
    je      .adv
    cmp     al, 13
    je      .adv
    cmp     al, 10
    je      .adv
    jmp     .done
.adv:
    inc     rsi
    jmp     .lp
.done:
    mov     [rel apt_cursor], rsi
    ret

; ----------------------------------------------------------------------------
; advance apt_cursor past the end of the current line
; ----------------------------------------------------------------------------
apt_skip_line:
    mov     rsi, [rel apt_cursor]
.lp:
    mov     al, [rsi]
    test    al, al
    jz      .done
    cmp     al, 10
    je      .nl
    inc     rsi
    jmp     .lp
.nl:
    inc     rsi
.done:
    mov     [rel apt_cursor], rsi
    ret

; ----------------------------------------------------------------------------
; rdi = digest32, rsi = out65: lowercase hex + NUL
; ----------------------------------------------------------------------------
apt_hexfmt:
    lea     r8, [rel apt_hexchars]
    xor     ecx, ecx
.lp:
    movzx   eax, byte [rdi + rcx]
    mov     edx, eax
    shr     eax, 4
    and     edx, 15
    mov     al, [r8 + rax]
    mov     [rsi + rcx * 2], al
    mov     dl, [r8 + rdx]
    mov     [rsi + rcx * 2 + 1], dl
    inc     ecx
    cmp     ecx, 32
    jb      .lp
    mov     byte [rsi + 64], 0
    ret

; ----------------------------------------------------------------------------
; rdi = a (64 hex), rsi = b (64 hex) -> eax 1 equal / 0 differ (case-insens.)
; ----------------------------------------------------------------------------
apt_hexeq:
    xor     ecx, ecx
.lp:
    mov     al, [rdi + rcx]
    mov     dl, [rsi + rcx]
    cmp     al, 'A'
    jb      .a1
    cmp     al, 'F'
    ja      .a1
    add     al, 32
.a1:
    cmp     dl, 'A'
    jb      .a2
    cmp     dl, 'F'
    ja      .a2
    add     dl, 32
.a2:
    cmp     al, dl
    jne     .no
    inc     ecx
    cmp     ecx, 64
    jb      .lp
    mov     eax, 1
    ret
.no:
    xor     eax, eax
    ret

; ----------------------------------------------------------------------------
; rdi = haystack, rsi = needle -> eax 1 once found (case-insensitive)
; ----------------------------------------------------------------------------
apt_contains_ci:
    push    rbx
    push    r12
.outer:
    mov     al, [rdi]
    test    al, al
    jz      .no
    mov     rbx, rdi
    mov     r12, rsi
.inner:
    mov     al, [r12]
    test    al, al
    jz      .yes
    cmp     al, 'A'
    jb      .h1
    cmp     al, 'F'
    ja      .h1
    add     al, 32
.h1:
    mov     dl, [rbx]
    test    dl, dl
    jz      .no
    cmp     dl, 'A'
    jb      .h2
    cmp     dl, 'F'
    ja      .h2
    add     dl, 32
.h2:
    cmp     al, dl
    jne     .next
    inc     rbx
    inc     r12
    jmp     .inner
.next:
    inc     rdi
    jmp     .outer
.yes:
    mov     eax, 1
    jmp     .out
.no:
    xor     eax, eax
.out:
    pop     r12
    pop     rbx
    ret

; ----------------------------------------------------------------------------
; rdi = esp file path, rsi = out temp path; out = dirname(path) + "APT.NEW"
; ----------------------------------------------------------------------------
apt_temp_for:
    push    rbx
    push    r12
    mov     rbx, rdi
    mov     r12, rsi
    xor     ecx, ecx                 ; last backslash index
    mov     rdx, -1
.scan:
    mov     al, [rbx + rcx]
    test    al, al
    jz      .scan_done
    cmp     al, '\'
    jne     .nx
    mov     rdx, rcx
.nx:
    inc     ecx
    jmp     .scan
.scan_done:
    cmp     rdx, -1
    jne     .have_dir
    ; no separator: use the root
    mov     byte [r12], '\'
    mov     rdi, 1
    jmp     .append
.have_dir:
    lea     rdi, [rdx + 1]           ; prefix length incl. backslash
    xor     ecx, ecx
.copy:
    cmp     rcx, rdi
    jae     .append
    mov     al, [rbx + rcx]
    mov     [r12 + rcx], al
    inc     ecx
    jmp     .copy
.append:
    lea     rsi, [rel apt_temp_name]
    lea     rdi, [r12 + rdi]
.cp:
    mov     al, [rsi]
    mov     [rdi], al
    test    al, al
    jz      .done
    inc     rsi
    inc     rdi
    jmp     .cp
.done:
    pop     r12
    pop     rbx
    ret

; ----------------------------------------------------------------------------
; rax = installed version string (never NULL)
; ----------------------------------------------------------------------------
apt_read_ver:
    push    rbx
    lea     rdi, [rel apt_installed]
    mov     byte [rdi], 0
    lea     rdi, [rel apt_ver_path]
    call    fat_open
    test    eax, eax
    js      .none
    mov     ebx, eax
    cmp     ebx, 63
    jbe     .len_ok
    mov     ebx, 63
.len_ok:
    lea     rdi, [rel apt_installed]
    mov     rsi, rbx
    call    fat_read
    test    eax, eax
    js      .close_none
    lea     rdi, [rel apt_installed]
    add     rdi, rbx
    mov     byte [rdi], 0
    ; trim CR/LF and trailing spaces
.trim:
    lea     rax, [rel apt_installed]
    cmp     rdi, rax
    jbe     .trim_done
    dec     rdi
    mov     al, [rdi]
    cmp     al, 10
    je      .cut
    cmp     al, 13
    je      .cut
    cmp     al, ' '
    jne     .trim_done
.cut:
    mov     byte [rdi], 0
    jmp     .trim
.trim_done:
.close_none:
    call    fat_close
    lea     rax, [rel apt_installed]
    pop     rbx
    ret
.none:
    lea     rsi, [rel apt_ver_unknown]
    lea     rdi, [rel apt_installed]
    call    apt_copyz
    lea     rax, [rel apt_installed]
    pop     rbx
    ret

; ----------------------------------------------------------------------------
; eax = disk index of the ESP that holds \LLM\KERNEL.ELF, or -1
; ----------------------------------------------------------------------------
apt_find_esp:
    push    rbx
    push    r12
    push    r13
    call    disk_init
    mov     r12d, eax
    xor     r13d, r13d
.lp:
    cmp     r13d, r12d
    jae     .none
    mov     edi, r13d
    call    fat_mount
    test    eax, eax
    js      .next
    lea     rdi, [rel apt_kernel_path]
    call    fat_exists
    test    eax, eax
    js      .next
    call    fat_close
    mov     eax, r13d
    jmp     .out
.next:
    inc     r13d
    jmp     .lp
.none:
    mov     eax, -1
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; ----------------------------------------------------------------------------
; int apt_write_version(rdi = version)
; ----------------------------------------------------------------------------
apt_write_version:
    push    rbx
    mov     rbx, rdi
    lea     rdi, [rel apt_ver_path]
    call    fat_create
    test    eax, eax
    js      .bad
    mov     rdi, rbx
    call    str_len
    mov     rsi, rax
    mov     rdi, rbx
    call    fat_write
    call    fat_close
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -1
.out:
    pop     rbx
    ret

; ----------------------------------------------------------------------------
; int apt_install_pkg(rdi=path, rsi=size_str, rdx=sha_str, rcx=ver_str,
;                     r8=url_path)
; ----------------------------------------------------------------------------
apt_install_pkg:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp

    mov     rbx, rdi                     ; path
    mov     r14, rdx                     ; expected sha hex
    mov     r15, rcx                     ; version
    mov     [rel apt_pkg_url], r8        ; URL path component

    mov     rdi, rsi
    call    parse_u64
    mov     r13, rax                     ; declared size
    test    r13, r13
    jz      .dl_bad
    mov     rax, APT_MAX_DL
    cmp     r13, rax
    ja      .too_big

    mov     rdi, r13
    call    sys_mmap_anon
    cmp     rax, -1
    je      .dl_bad
    mov     r12, rax                     ; download buffer

    lea     rdi, [rel apt_base]
    mov     rsi, [rel apt_pkg_url]
    lea     rdx, [rel apt_url]
    call    apt_build_pkg_url

    lea     rdi, [rel msg_apt_installing]
    call    console_write_cstr
    mov     rdi, rbx
    call    console_write_cstr
    lea     rdi, [rel msg_apt_ver_from]
    call    console_write_cstr
    mov     rdi, r15
    call    console_write_cstr
    lea     rdi, [rel msg_apt_ver_end]
    call    console_write_cstr

    lea     rdi, [rel apt_url]
    mov     rsi, r12
    mov     rdx, r13
    call    net_download
    test    eax, eax
    jle     .dl_bad
    mov     ebp, eax
    cmp     rbp, r13
    jne     .dl_bad

    ; hash the downloaded bytes
    mov     rdi, r12
    mov     rsi, r13
    lea     rdx, [rel apt_digest]
    call    sha256
    lea     rdi, [rel apt_digest]
    lea     rsi, [rel apt_hex]
    call    apt_hexfmt
    lea     rdi, [rel apt_hex]
    mov     rsi, r14
    call    apt_hexeq
    test    eax, eax
    jz      .sha_bad

    ; write to the temporary name
    mov     rdi, rbx
    lea     rsi, [rel apt_tmp]
    call    apt_temp_for
    lea     rdi, [rel apt_tmp]
    call    fat_create
    test    eax, eax
    js      .wr_bad
    mov     rdi, r12
    mov     rsi, r13
    call    fat_write
    cmp     rax, r13
    jne     .wr_close_bad
    call    fat_close

    ; read back and hash again
    lea     rdi, [rel apt_tmp]
    call    fat_open
    test    eax, eax
    js      .wr_bad
    cmp     rax, r13
    jne     .wr_close_bad
    mov     rdi, r12
    mov     rsi, r13
    call    fat_read
    cmp     rax, r13
    jne     .wr_close_bad
    call    fat_close
    mov     rdi, r12
    mov     rsi, r13
    lea     rdx, [rel apt_digest]
    call    sha256
    lea     rdi, [rel apt_digest]
    lea     rsi, [rel apt_hex]
    call    apt_hexfmt
    lea     rdi, [rel apt_hex]
    mov     rsi, r14
    call    apt_hexeq
    test    eax, eax
    jz      .wr_bad

    ; atomically (same-dir) replace the final file
    mov     rdi, rbx
    call    fat_exists
    test    eax, eax
    js      .no_old
    call    fat_close
    mov     rdi, rbx
    call    fat_unlink
.no_old:
    lea     rdi, [rel apt_tmp]
    mov     rsi, rbx
    call    fat_rename
    test    eax, eax
    js      .wr_bad

    ; keep VERSION.TXT in step when the kernel itself changed
    mov     rdi, rbx
    lea     rsi, [rel apt_kernel_path]
    call    apt_contains_ci
    test    eax, eax
    jz      .ok
    mov     rdi, r15
    call    apt_write_version

.ok:
    xor     eax, eax
    jmp     .out

.too_big:
    lea     rdi, [rel msg_apt_big]
    call    console_write_cstr
    mov     rdi, rbx
    call    console_write_cstr
    mov     edi, 10
    call    console_putc
    mov     eax, 1
    jmp     .out
.dl_bad:
    lea     rdi, [rel msg_apt_dlbad]
    call    console_write_cstr
    mov     rdi, rbx
    call    console_write_cstr
    mov     edi, 10
    call    console_putc
    mov     eax, -1
    jmp     .out
.sha_bad:
    lea     rdi, [rel msg_apt_sha]
    call    console_write_cstr
    mov     rdi, rbx
    call    console_write_cstr
    mov     edi, 10
    call    console_putc
    mov     eax, -1
    jmp     .out
.wr_close_bad:
    call    fat_close
.wr_bad:
    lea     rdi, [rel msg_apt_wrbad]
    call    console_write_cstr
    mov     rdi, rbx
    call    console_write_cstr
    mov     edi, 10
    call    console_putc
    mov     eax, -1
.out:
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ----------------------------------------------------------------------------
; int apt_update(rdi = base URL or NULL)
; ----------------------------------------------------------------------------
apt_update:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    mov     r12, rdi
    test    r12, r12
    jz      .use_default
    cmp     byte [r12], 0
    jne     .have_base
.use_default:
    lea     r12, [rel apt_default_base]
.have_base:
    ; copy and trim trailing whitespace into apt_base
    lea     rdi, [rel apt_base]
    mov     rsi, r12
    call    apt_copyz
    lea     rdi, [rel apt_base]
    call    str_len
    lea     rdi, [rel apt_base]
    add     rdi, rax
.trim:
    lea     rax, [rel apt_base]
    cmp     rdi, rax
    jbe     .trimmed
    dec     rdi
    mov     al, [rdi]
    cmp     al, ' '
    je      .cut
    cmp     al, 9
    je      .cut
    cmp     al, 13
    je      .cut
    cmp     al, 10
    je      .cut
    inc     rdi
    jmp     .trimmed
.cut:
    mov     byte [rdi], 0
    jmp     .trim
.trimmed:
    mov     byte [rdi], 0

    lea     rdi, [rel apt_base]
    lea     rsi, [rel apt_url]
    call    apt_build_index_url

    lea     rdi, [rel msg_apt_fetch]
    call    console_write_cstr
    lea     rdi, [rel apt_url]
    call    console_write_cstr
    mov     edi, 10
    call    console_putc

    lea     rdi, [rel apt_url]
    lea     rsi, [rel apt_index]
    mov     rdx, APT_INDEX_CAP - 1
    call    net_download
    test    eax, eax
    jle     .fail
    mov     r13d, eax
    lea     rdi, [rel apt_index]
    add     rdi, r13
    mov     byte [rdi], 0
    mov     [rel apt_index_len], r13
    mov     dword [rel apt_has_index], 1

    lea     rdi, [rel msg_apt_bytes]
    call    console_write_cstr
    mov     rsi, r13
    mov     edi, 1
    call    write_u64
    lea     rdi, [rel msg_apt_bytes2]
    call    console_write_cstr

    xor     eax, eax
    jmp     .out
.fail:
    mov     dword [rel apt_has_index], 0
    lea     rdi, [rel msg_apt_fail]
    call    console_write_cstr
    mov     eax, -1
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ----------------------------------------------------------------------------
; int apt_upgrade(void)
; ----------------------------------------------------------------------------
apt_upgrade:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 32

    cmp     dword [rel apt_has_index], 0
    jne     .have_index
    xor     edi, edi
    call    apt_update
    cmp     dword [rel apt_has_index], 0
    jne     .have_index
    lea     rdi, [rel msg_apt_none]
    call    console_write_cstr
    mov     eax, -1
    jmp     .out
.have_index:

    call    apt_find_esp
    test    eax, eax
    js      .no_esp

    call    apt_read_ver
    mov     [rel apt_ver_ptr], rax

    lea     r12, [rel apt_index]
    mov     [rel apt_cursor], r12
    mov     r14d, 0                      ; installed count
    mov     r15d, 0                      ; skipped/failed count

.next_line:
    call    apt_skip_blank
    mov     rsi, [rel apt_cursor]
    mov     al, [rsi]
    test    al, al
    jz      .end
    cmp     al, '#'
    je      .comment

    call    apt_tok
    test    rax, rax
    jz      .end
    mov     rbx, rax                     ; path

    call    apt_tok
    test    rax, rax
    jz      .next_line
    mov     r13, rax                     ; size string

    call    apt_tok
    test    rax, rax
    jz      .next_line
    mov     [rsp + 0], rax               ; sha string

    call    apt_tok
    test    rax, rax
    jz      .next_line
    mov     [rsp + 8], rax               ; version

    call    apt_tok
    test    rax, rax
    jz      .next_line
    mov     [rsp + 16], rax              ; URL path

    mov     rdi, [rsp + 8]
    mov     rsi, [rel apt_ver_ptr]
    call    str_eq
    test    eax, eax
    jnz     .next_line                   ; same version: skip

    mov     rdi, rbx
    mov     rsi, r13
    mov     rdx, [rsp + 0]
    mov     rcx, [rsp + 8]
    mov     r8, [rsp + 16]
    call    apt_install_pkg
    test    eax, eax
    js      .count_fail
    inc     r14d
    jmp     .next_line
.count_fail:
    inc     r15d
    jmp     .next_line

.comment:
    call    apt_skip_line
    jmp     .next_line

.end:
    test    r14d, r14d
    jnz     .did
    test    r15d, r15d
    jnz     .all_failed
    lea     rdi, [rel msg_apt_uptodate]
    call    console_write_cstr
    xor     eax, eax
    jmp     .out
.all_failed:
    lea     rdi, [rel msg_apt_failed]
    call    console_write_cstr
    mov     eax, -1
    jmp     .out
.did:
    test    r15d, r15d
    jz      .did_clean
    lea     rdi, [rel msg_apt_partial]
    call    console_write_cstr
.did_clean:
    lea     rdi, [rel msg_apt_ok]
    call    console_write_cstr
    xor     eax, eax
    jmp     .out
.no_esp:
    lea     rdi, [rel msg_apt_noesp]
    call    console_write_cstr
    mov     eax, -1
.out:
    add     rsp, 32
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
