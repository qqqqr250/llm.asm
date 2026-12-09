; ============================================================================
; os/fat.asm - Minimal FAT32 read/write filesystem (8.3 names, no LFN)
;
; Used by the installer/updater to write the EFI System Partition. The ESP
; itself is plain FAT32, so the same code reads the USB install medium and
; writes the target disk.
;
; Public API:
;   int  fat_mount(edi=disk_idx)                 -> 0 ok / -1
;   int  fat_format(edi=disk_idx, rsi=lba, rdx=secs) -> 0 ok / -1
;   int  fat_open(rdi=path)                      -> rax size / -1
;   int  fat_read(rdi=buf, rsi=count)            -> rax bytes
;   int  fat_create(rdi=path)                    -> 0 ok / -1
;   int  fat_write(rdi=buf, rsi=count)           -> rax bytes
;   int  fat_close(void)                         -> 0 ok / -1
;   int  fat_unlink(rdi=path)                    -> 0 ok / -1
;   int  fat_mkdir(rdi=path)                     -> 0 ok / -1
;   int  fat_list(rdi=path)                      -> 0 ok / -1
;   int  fat_exists(rdi=path)                    -> rax size / -1
;   void fat_info(void)                          -> geometry printout
;
; Paths are ASCII, backslash separated ("\LLM\KERNEL.ELF"), 8.3 components.
; All names are stored uppercase; lookups are case-insensitive.
; ============================================================================
BITS 64

extern console_write_cstr
extern console_putc
extern write_cstr
extern write_u64
extern write_hex64_raw
extern disk_read
extern disk_write
extern disk_flush
extern disk_capacity
extern disk_count

global fat_mount
global fat_format
global fat_open
global fat_read
global fat_create
global fat_write
global fat_close
global fat_unlink
global fat_mkdir
global fat_list
global fat_exists
global fat_info
global fat_sync
global fat_free_clusters

%define FAT_EOC     0x0FFFFFF8
%define FAT_BAD     0x0FFFFFF7
%define ATTR_RO     0x01
%define ATTR_DIR    0x10
%define ATTR_VOL    0x08
%define ATTR_LFN    0x0F
%define ATTR_ARCH   0x20

section .bss
alignb 4096
fat_sec:        resb 512
fat_dsec:       resb 512
fat_cache_buf:  resb 512
fat_cbuf:       resb 65536
fat_zerobuf:    resb 65536
fat_gtbuf:      resb 16384
alignb 8
fat_disk:       resd 1
fat_part_lba:   resq 1
fat_part_secs:  resq 1
fat_spc:        resd 1
fat_reserved:   resd 1
fat_numfats:    resd 1
fat_fatsz:      resd 1
fat_rootclus:   resd 1
fat_datastart:  resq 1
fat_fat1:       resq 1
fat_clusters:   resd 1
fat_total:      resq 1
fat_freecnt:    resq 1
fat_hint:       resd 1
fat_cache_sec:  resq 1
fat_cache_dirty:resd 1
fat_mounted:    resd 1

fat_name83:     resb 11
fat_pathbuf:    resb 256
fat_walk_clus:  resd 1

fat_cur_first:  resd 1
fat_cur_clus:   resd 1
fat_cur_size:   resq 1
fat_cur_pos:    resq 1
fat_cur_dirlba: resq 1
fat_cur_diroff: resd 1
fat_cur_valid:  resd 1

fat_ent_lba:    resq 1
fat_ent_off:    resd 1
fat_ent_clus:   resd 1
fat_ent_size:   resd 1
fat_ent_attr:   resd 1
fat_free_lba:   resq 1
fat_free_off:   resd 1

fat_ebuf:       resb 32

section .rodata
fat_msg_geo:    db "[fat] ", 0
fat_msg_spc:    db " sectors/cluster=", 0
fat_msg_fatsz:  db " fat_secs=", 0
fat_msg_clus:   db " clusters=", 0
fat_msg_bytes:  db " bytes=", 0
fat_msg_mount:  db "[fat] no FAT32 filesystem found", 10, 0
fat_msg_io:     db "[fat] I/O error", 10, 0
fat_msg_nomem:  db "[fat] no free cluster", 10, 0
fat_msg_nodir:  db "[fat] path not found", 10, 0
fat_msg_full:   db "[fat] directory full", 10, 0
fat_msg_name:   db "  ", 0
fat_msg_dir:    db " <DIR>", 10, 0
fat_msg_sp:     db " ", 0
fat_msg_nl:     db 10, 0
fat_msg_free:   db "[fat] free ", 0
fat_msg_clus2:  db " clusters", 10, 0

; UTF-16 for nothing yet
section .text

; ============================================================================
; low-level helpers
; ============================================================================

; uint64 fat_cluster_lba(edi=cluster) -> rax
fat_cluster_lba:
    mov     eax, edi
    sub     eax, 2
    mov     ecx, [rel fat_spc]
    imul    rax, rcx
    add     rax, [rel fat_datastart]
    ret

; int fat_rd(rdi=disk, rsi=lba, rdx=count, rcx=buf) -> 0/-1
fat_rd:
    mov     edi, edi
    jmp     disk_read

; ============================================================================
; FAT sector cache
; ============================================================================

; int fat_flush_cache(void) -> 0/-1
fat_flush_cache:
    push    rbx
    push    r12
    push    r13
    cmp     dword [rel fat_cache_dirty], 0
    je      .ok
    mov     r12, [rel fat_cache_sec]
    test    r12, r12
    jz      .ok
    mov     r13d, [rel fat_numfats]
    xor     ebx, ebx
.copy:
    cmp     ebx, r13d
    jae     .done
    ; lba = fat_fat1 + i*fatsz + (cache_sec - fat_fat1)
    mov     rax, r12
    sub     rax, [rel fat_fat1]
    mov     ecx, ebx
    imul    ecx, [rel fat_fatsz]
    add     rax, rcx
    add     rax, [rel fat_fat1]
    mov     edi, [rel fat_disk]
    mov     rsi, rax
    mov     edx, 1
    lea     rcx, [rel fat_cache_buf]
    call    disk_write
    test    eax, eax
    js      .err
    inc     ebx
    jmp     .copy
.done:
    mov     dword [rel fat_cache_dirty], 0
.ok:
    xor     eax, eax
    jmp     .out
.err:
    mov     eax, -1
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; int fat_cache_load(edi=cluster) -> 0/-1 ; loads FAT sector containing cluster
fat_cache_load:
    push    rbx
    push    r12
    mov     r12d, edi
    mov     eax, r12d
    shl     rax, 2
    shr     rax, 9
    add     rax, [rel fat_fat1]
    mov     rbx, rax
    cmp     rbx, [rel fat_cache_sec]
    je      .ok
    call    fat_flush_cache
    test    eax, eax
    js      .err
    mov     edi, [rel fat_disk]
    mov     rsi, rbx
    mov     edx, 1
    lea     rcx, [rel fat_cache_buf]
    call    disk_read
    test    eax, eax
    js      .err
    mov     [rel fat_cache_sec], rbx
    mov     dword [rel fat_cache_dirty], 0
.ok:
    xor     eax, eax
    jmp     .out
.err:
    mov     eax, -1
.out:
    pop     r12
    pop     rbx
    ret

; uint32 fat_get(edi=cluster) -> eax (0xFFFFFFFF on error)
fat_get:
    push    rbx
    push    r12
    mov     r12d, edi
    call    fat_cache_load
    test    eax, eax
    js      .err
    mov     rcx, r12
    and     ecx, 127
    lea     rdx, [rel fat_cache_buf]
    mov     eax, [rdx + rcx * 4]
    and     eax, 0x0FFFFFFF
    jmp     .out
.err:
    mov     eax, 0xFFFFFFFF
.out:
    pop     r12
    pop     rbx
    ret

; int fat_set(edi=cluster, esi=value) -> 0/-1
fat_set:
    push    rbx
    push    r12
    push    r13
    mov     r12d, edi
    mov     r13d, esi
    call    fat_cache_load
    test    eax, eax
    js      .err
    mov     rcx, r12
    and     ecx, 127
    lea     rdx, [rel fat_cache_buf]
    mov     eax, [rdx + rcx * 4]
    and     eax, 0xF0000000
    or      eax, r13d
    mov     [rdx + rcx * 4], eax
    mov     dword [rel fat_cache_dirty], 1
    xor     eax, eax
    jmp     .out
.err:
    mov     eax, -1
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; ============================================================================
; Cluster allocation
; ============================================================================

; uint32 fat_alloc(void) -> eax cluster or 0
fat_alloc:
    push    rbx
    push    r12
    push    r13

    mov     r12d, [rel fat_hint]
    cmp     r12d, 2
    jae     .okhint
    mov     r12d, 2
.okhint:
    mov     r13d, [rel fat_clusters]     ; last cluster number
    add     r13d, 1                      ; exclusive bound (cluster + 1)
    mov     ebx, 0                       ; pass 0: hint..end, 1: 2..hint
.pass:
    mov     eax, r12d
.scan:
    cmp     eax, r13d
    jae     .scan_end
    push    rax
    mov     edi, eax
    call    fat_get
    pop     rdx
    test    eax, eax
    jz      .found
    cmp     eax, 0xFFFFFFFF
    je      .fail
    mov     eax, edx
    inc     eax
    jmp     .scan
.scan_end:
    test    ebx, ebx
    jnz     .fail
    mov     ebx, 1
    mov     r12d, 2
    mov     eax, 2
    jmp     .scan
.found:
    mov     ebx, edx                     ; cluster
    mov     edi, ebx
    mov     esi, 0x0FFFFFFF
    call    fat_set
    test    eax, eax
    js      .fail
    lea     eax, [rbx + 1]
    mov     [rel fat_hint], eax
    ; FSInfo free count is advisory; decrement if known
    mov     rax, [rel fat_freecnt]
    mov     ecx, 0xFFFFFFFF
    cmp     rax, rcx
    je      .noinfo
    dec     rax
    mov     [rel fat_freecnt], rax
.noinfo:
    mov     eax, ebx
    jmp     .out
.fail:
    xor     eax, eax
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; int fat_free_chain(edi=cluster) -> 0/-1
fat_free_chain:
    push    rbx
    push    r12
    push    r13
    mov     r12d, edi
    mov     r13d, [rel fat_clusters]
    inc     r13d
.x:
    cmp     r12d, 2
    jb      .ok
    cmp     r12d, r13d
    jae     .ok
    mov     edi, r12d
    call    fat_get
    mov     ebx, eax
    mov     edi, r12d
    xor     esi, esi
    call    fat_set
    test    eax, eax
    js      .err
    cmp     ebx, FAT_EOC
    jae     .ok
    mov     r12d, ebx
    jmp     .x
.ok:
    xor     eax, eax
    jmp     .out
.err:
    mov     eax, -1
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; ============================================================================
; Names and directory entries
; ============================================================================

; void fat_make83(rdi=src, rsi=out11)
fat_make83:
    push    rbx
    push    r12
    mov     r12, rsi
    mov     rbx, rdi
    mov     ecx, 11
    mov     rdi, r12
    mov     al, ' '
    rep stosb

    xor     edx, edx                     ; out index
.copy_base:
    mov     al, [rbx]
    test    al, al
    jz      .done
    cmp     al, '.'
    je      .dot
    cmp     al, '\'
    je      .done
    cmp     al, '/'
    je      .done
    cmp     edx, 8
    jae     .next_base
    cmp     al, 'a'
    jb      .no_up1
    cmp     al, 'z'
    ja      .no_up1
    sub     al, 32
.no_up1:
    mov     [r12 + rdx], al
    inc     edx
.next_base:
    inc     rbx
    jmp     .copy_base
.dot:
    inc     rbx
    mov     edx, 8
.copy_ext:
    mov     al, [rbx]
    test    al, al
    jz      .done
    cmp     al, '\'
    je      .done
    cmp     edx, 11
    jae     .next_ext
    cmp     al, 'a'
    jb      .no_up2
    cmp     al, 'z'
    ja      .no_up2
    sub     al, 32
.no_up2:
    mov     [r12 + rdx], al
    inc     edx
.next_ext:
    inc     rbx
    jmp     .copy_ext
.done:
    pop     r12
    pop     rbx
    ret

; int fat_name_eq(rdi=entry_name11, rsi=name11) -> eax 1/0
fat_name_eq:
    xor     ecx, ecx
.lp:
    mov     al, [rdi + rcx]
    cmp     al, [rsi + rcx]
    jne     .no
    inc     ecx
    cmp     ecx, 11
    jb      .lp
    mov     eax, 1
    ret
.no:
    xor     eax, eax
    ret

; int fat_read_dir_sector(rdi=disk, rsi=lba) -> 0/-1
; (thin wrapper that keeps naming clear)
; int fat_lookup(edi=dir_cluster, rsi=name83) -> 0 found / -1
; found: fat_ent_lba/off/clus/size/attr
fat_lookup:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15

    mov     r12d, edi                    ; current cluster
    mov     r15, rsi                     ; name
    mov     dword [rel fat_ent_clus], 0
    mov     qword [rel fat_ent_lba], 0

.cluster:
    cmp     r12d, 2
    jb      .notfound
    cmp     r12d, FAT_EOC
    jae     .notfound
    mov     edi, r12d
    call    fat_cluster_lba
    mov     r13, rax                     ; lba of cluster
    xor     r14d, r14d                   ; sector within cluster
.sector:
    cmp     r14d, [rel fat_spc]
    jae     .next_cluster
    mov     edi, [rel fat_disk]
    mov     rsi, r14
    add     rsi, r13
    mov     edx, 1
    lea     rcx, [rel fat_dsec]
    call    disk_read
    test    eax, eax
    js      .err
    xor     ebx, ebx                     ; entry offset
.entry:
    cmp     ebx, 512
    jae     .next_sector
    lea     rbp, [rel fat_dsec]
    add     rbp, rbx
    movzx   eax, byte [rbp + 0]
    test    eax, eax
    jz      .notfound
    cmp     eax, 0xE5
    je      .next_entry
    movzx   eax, byte [rbp + 11]
    cmp     eax, ATTR_LFN
    je      .next_entry
    test    eax, ATTR_VOL
    jnz     .next_entry
    ; compare name
    mov     rdi, rbp
    mov     rsi, r15
    call    fat_name_eq
    test    eax, eax
    jnz     .found
.next_entry:
    add     ebx, 32
    jmp     .entry
.next_sector:
    inc     r14d
    jmp     .sector
.next_cluster:
    mov     edi, r12d
    call    fat_get
    mov     r12d, eax
    jmp     .cluster

.found:
    mov     rax, r14
    add     rax, r13
    mov     [rel fat_ent_lba], rax
    mov     [rel fat_ent_off], ebx
    movzx   eax, byte [rbp + 11]
    mov     [rel fat_ent_attr], eax
    movzx   eax, word [rbp + 20]
    shl     eax, 16
    mov     ax, [rbp + 26]
    mov     [rel fat_ent_clus], eax
    mov     eax, [rbp + 28]
    mov     [rel fat_ent_size], eax
    xor     eax, eax
    jmp     .out
.notfound:
    mov     eax, -1
    jmp     .out
.err:
    mov     eax, -2
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; int fat_dir_slot(edi=dir_cluster) -> 0 ok / -1
; finds a free 32-byte slot, extends the directory if needed.
; output: fat_free_lba / fat_free_off (also copied to fat_ent_*)
fat_dir_slot:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15

    mov     r12d, edi
.cluster:
    cmp     r12d, 2
    jb      .need_extend
    cmp     r12d, FAT_EOC
    jae     .need_extend
    mov     edi, r12d
    call    fat_cluster_lba
    mov     r13, rax
    xor     r14d, r14d
.sector:
    cmp     r14d, [rel fat_spc]
    jae     .advance
    mov     edi, [rel fat_disk]
    mov     rsi, r14
    add     rsi, r13
    mov     edx, 1
    lea     rcx, [rel fat_dsec]
    call    disk_read
    test    eax, eax
    js      .err
    xor     ebx, ebx
.entry:
    cmp     ebx, 512
    jae     .next_sector
    lea     rbp, [rel fat_dsec]
    add     rbp, rbx
    movzx   eax, byte [rbp + 0]
    test    eax, eax
    jz      .slot
    cmp     eax, 0xE5
    je      .slot
    add     ebx, 32
    jmp     .entry
.next_sector:
    inc     r14d
    jmp     .sector
.advance:
    mov     r15d, r12d
    mov     edi, r12d
    call    fat_get
    mov     r12d, eax
    jmp     .cluster

.slot:
    mov     rax, r14
    add     rax, r13
    mov     [rel fat_free_lba], rax
    mov     [rel fat_free_off], ebx
    xor     eax, eax
    jmp     .out

.need_extend:
    ; append a cluster to the directory chain (last cluster in r15)
    call    fat_alloc
    test    eax, eax
    jz      .full
    mov     r12d, eax
    mov     edi, r15d
    mov     esi, r12d
    call    fat_set
    test    eax, eax
    js      .err
    ; zero the new cluster
    mov     edi, r12d
    call    fat_cluster_lba
    mov     r13, rax
    xor     r14d, r14d
.zero:
    cmp     r14d, [rel fat_spc]
    jae     .slot0
    mov     edi, [rel fat_disk]
    mov     rsi, r14
    add     rsi, r13
    mov     edx, 1
    lea     rcx, [rel fat_zerobuf]
    call    disk_write
    test    eax, eax
    js      .err
    inc     r14d
    jmp     .zero
.slot0:
    mov     [rel fat_free_lba], r13
    mov     dword [rel fat_free_off], 0
    xor     eax, eax
    jmp     .out
.full:
    mov     eax, -1
    jmp     .out
.err:
    mov     eax, -2
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; int fat_write_entry(rdi=entry32, rsi=lba, edx=off) -> 0/-1
fat_write_entry:
    push    rbx
    push    r12
    push    r13
    mov     r12, rdi
    mov     r13, rsi
    mov     ebx, edx
    mov     edi, [rel fat_disk]
    mov     rsi, r13
    mov     edx, 1
    lea     rcx, [rel fat_dsec]
    call    disk_read
    test    eax, eax
    js      .err
    lea     rdi, [rel fat_dsec]
    add     rdi, rbx
    mov     rsi, r12
    mov     ecx, 4
.copy:
    mov     rax, [rsi]
    mov     [rdi], rax
    add     rsi, 8
    add     rdi, 8
    dec     ecx
    jnz     .copy
    mov     edi, [rel fat_disk]
    mov     rsi, r13
    mov     edx, 1
    lea     rcx, [rel fat_dsec]
    call    disk_write
    test    eax, eax
    js      .err
    xor     eax, eax
    jmp     .out
.err:
    mov     eax, -1
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; void fat_build_entry(rdi=name83, esi=attr, rdx=cluster, ecx=size, r8=dest32)
fat_build_entry:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi
    mov     r14d, edx
    mov     ebx, ecx
    mov     r15, r8
    mov     rdi, r15
    xor     eax, eax
    mov     ecx, 4
.z:
    mov     [rdi], rax
    add     rdi, 8
    dec     ecx
    jnz     .z
    mov     rdi, r15
    mov     rsi, r12
    mov     ecx, 11
.cp:
    mov     al, [rsi]
    mov     [rdi], al
    inc     rsi
    inc     rdi
    dec     ecx
    jnz     .cp
    mov     [r15 + 11], r13b
    mov     eax, r14d
    mov     [r15 + 26], ax               ; cluster low 16 bits
    shr     eax, 16
    mov     [r15 + 20], ax               ; cluster high 16 bits
    mov     [r15 + 28], ebx
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ============================================================================
; Path resolution
; ============================================================================

; int fat_resolve(rdi=path) -> eax = parent dir cluster / -1
; leaves the final 8.3 component in fat_name83
fat_resolve:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    ; copy path into fat_pathbuf
    lea     r12, [rel fat_pathbuf]
    mov     rsi, rdi
    mov     ecx, 255
.cp:
    mov     al, [rsi]
    mov     [r12], al
    inc     r12
    inc     rsi
    test    al, al
    jz      .copied
    dec     ecx
    jnz     .cp
    mov     byte [r12 - 1], 0
.copied:
    lea     r13, [rel fat_pathbuf]
    cmp     byte [r13], '\'
    jne     .noslash
    inc     r13
.noslash:
    mov     r14d, [rel fat_rootclus]     ; current dir cluster
.comp:
    cmp     byte [r13], 0
    je      .empty
    ; find end of component
    mov     r15, r13
.find:
    mov     al, [r15]
    test    al, al
    jz      .last
    cmp     al, '\'
    je      .sep
    inc     r15
    jmp     .find
.sep:
    mov     byte [r15], 0
    ; make83 + descend
    mov     rdi, r13
    lea     rsi, [rel fat_name83]
    call    fat_make83
    mov     edi, r14d
    lea     rsi, [rel fat_name83]
    call    fat_lookup
    test    eax, eax
    js      .bad
    mov     eax, [rel fat_ent_attr]
    test    eax, ATTR_DIR
    jz      .bad
    mov     r14d, [rel fat_ent_clus]
    lea     r13, [r15 + 1]
    jmp     .comp
.last:
    mov     rdi, r13
    lea     rsi, [rel fat_name83]
    call    fat_make83
    mov     eax, r14d
    jmp     .out
.empty:
    ; path was "\" or "\dir\": treat as not found
    xor     eax, eax
    dec     eax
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

; ============================================================================
; Mount / format
; ============================================================================

; int fat_parse_bpb(rdi=sector buffer, rsi=part_lba) -> 0/-1
fat_parse_bpb:
    push    rbx
    push    r12
    push    r13
    mov     r12, rdi
    mov     r13, rsi

    cmp     word [r12 + 510], 0xAA55
    jne     .bad
    cmp     word [r12 + 11], 512
    jne     .bad
    movzx   eax, byte [r12 + 13]
    test    eax, eax
    jz      .bad
    mov     [rel fat_spc], eax
    movzx   eax, word [r12 + 14]
    mov     [rel fat_reserved], eax
    movzx   eax, byte [r12 + 16]
    test    eax, eax
    jz      .bad
    mov     [rel fat_numfats], eax
    mov     eax, [r12 + 36]              ; FATSz32
    test    eax, eax
    jz      .bad
    mov     [rel fat_fatsz], eax
    mov     eax, [r12 + 44]
    cmp     eax, 2
    jb      .bad
    mov     [rel fat_rootclus], eax

    mov     eax, [r12 + 32]              ; total sectors 32
    test    eax, eax
    jnz     .tot_ok
    movzx   eax, word [r12 + 19]
.tot_ok:
    mov     [rel fat_total], rax
    mov     [rel fat_part_lba], r13
    mov     [rel fat_part_secs], rax

    ; datastart = part + reserved + numfats*fatsz
    mov     ecx, [rel fat_numfats]
    imul    ecx, [rel fat_fatsz]
    add     ecx, [rel fat_reserved]
    mov     eax, ecx
    add     rax, r13
    mov     [rel fat_datastart], rax
    mov     eax, [rel fat_reserved]
    add     rax, r13
    mov     [rel fat_fat1], rax

    ; clusters = (total - reserved - fats) / spc
    mov     rax, [rel fat_total]
    mov     ecx, [rel fat_numfats]
    imul    ecx, [rel fat_fatsz]
    add     ecx, [rel fat_reserved]
    sub     rax, rcx
    mov     ecx, [rel fat_spc]
    xor     edx, edx
    div     rcx
    mov     [rel fat_clusters], eax

    mov     qword [rel fat_cache_sec], 0
    mov     dword [rel fat_cache_dirty], 0
    mov     dword [rel fat_hint], 2
    mov     eax, 0xFFFFFFFF
    mov     [rel fat_freecnt], rax
    mov     dword [rel fat_mounted], 1
    mov     eax, [rel fat_part_lba]
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -1
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; int fat_mount(edi=disk_idx) -> 0/-1
fat_mount:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    mov     r12d, edi
    mov     [rel fat_disk], r12d
    mov     dword [rel fat_mounted], 0

    ; read MBR
    mov     edi, r12d
    xor     esi, esi
    mov     edx, 1
    lea     rcx, [rel fat_sec]
    call    disk_read
    test    eax, eax
    js      .bad
    cmp     word [rel fat_sec + 510], 0xAA55
    jne     .bad

    ; protective MBR / GPT?
    mov     r13, -1                      ; partition start
    xor     ebx, ebx
.part:
    cmp     ebx, 4
    jae     .parts_done
    lea     rsi, [rel fat_sec + 446]
    mov     eax, ebx
    shl     eax, 4
    add     rsi, rax
    movzx   eax, byte [rsi + 4]
    cmp     eax, 0xEE
    je      .gpt
    test    eax, eax
    jz      .part_next
    cmp     r13, -1
    jne     .part_next
    mov     eax, [rsi + 8]
    mov     r13d, eax
.part_next:
    inc     ebx
    jmp     .part
.parts_done:
    cmp     r13, -1
    je      .bad
    jmp     .have_part

.gpt:
    ; read GPT header at LBA 1
    mov     edi, r12d
    mov     esi, 1
    mov     edx, 1
    lea     rcx, [rel fat_sec]
    call    disk_read
    test    eax, eax
    js      .bad
    cmp     dword [rel fat_sec], 0x20494645
    jne     .bad
    cmp     dword [rel fat_sec + 4], 0x54524150
    jne     .bad
    mov     r14, [rel fat_sec + 72]      ; entries lba
    mov     r15d, [rel fat_sec + 80]     ; entry count
    mov     eax, [rel fat_sec + 84]      ; entry size
    mov     [rel fat_entsz], eax

    ; read up to 16 KiB of entries (128 x 128)
    mov     edi, r12d
    mov     rsi, r14
    mov     edx, 32
    lea     rcx, [rel fat_gtbuf]
    call    disk_read
    test    eax, eax
    js      .bad

    xor     ebx, ebx
.gpt_ent:
    cmp     ebx, r15d
    jae     .bad
    cmp     ebx, 128
    jae     .bad
    mov     eax, ebx
    imul    eax, [rel fat_entsz]
    lea     rsi, [rel fat_gtbuf]
    add     rsi, rax
    lea     rdi, [rel fat_esp_guid]
    mov     rax, [rsi]
    cmp     rax, [rdi]
    jne     .gpt_next
    mov     rax, [rsi + 8]
    cmp     rax, [rdi + 8]
    jne     .gpt_next
    mov     r13, [rsi + 32]              ; first lba
    jmp     .have_part
.gpt_next:
    inc     ebx
    jmp     .gpt_ent

.have_part:
    ; read BPB
    mov     edi, r12d
    mov     rsi, r13
    mov     edx, 1
    lea     rcx, [rel fat_sec]
    call    disk_read
    test    eax, eax
    js      .bad
    lea     rdi, [rel fat_sec]
    mov     rsi, r13
    call    fat_parse_bpb
    jmp     .out
.bad:
    mov     dword [rel fat_mounted], 0
    mov     eax, -1
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; int fat_format(edi=disk_idx, rsi=part_lba, rdx=part_secs) -> 0/-1
; Writes an empty FAT32 volume with 2 FATs, 32 reserved sectors.
fat_format:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 32

    mov     r12d, edi
    mov     r13, rsi                    ; part lba
    mov     r14, rdx                    ; part sectors
    mov     [rel fat_disk], r12d

    ; cluster size: 8 sectors (4 KiB) up to 4 GiB, else 64 (32 KiB)
    mov     eax, 8
    mov     rcx, 0x800000                ; 8 Mi sectors = 4 GiB
    cmp     r14, rcx
    jbe     .spc_ok
    mov     eax, 64
.spc_ok:
    mov     [rel fat_spc], eax

    ; FAT sectors estimate
    mov     rax, r14
    mov     ecx, [rel fat_spc]
    xor     edx, edx
    div     rcx                          ; rax = est clusters
    shl     rax, 2                       ; bytes
    add     rax, 511
    shr     rax, 9
    add     rax, 8
    mov     [rsp], rax                   ; fat_secs

    ; clusters = (part - 32 - 2*fatsz)/spc
    mov     rax, r14
    sub     rax, 32
    mov     rcx, [rsp]
    shl     rcx, 1
    sub     rax, rcx
    mov     ecx, [rel fat_spc]
    xor     edx, edx
    div     rcx
    mov     [rsp + 8], rax               ; clusters

    ; store geometry
    mov     dword [rel fat_reserved], 32
    mov     dword [rel fat_numfats], 2
    mov     eax, [rsp]
    mov     [rel fat_fatsz], eax
    mov     dword [rel fat_rootclus], 2
    mov     [rel fat_part_lba], r13
    mov     [rel fat_part_secs], r14
    mov     [rel fat_total], r14
    mov     eax, [rsp + 8]
    mov     [rel fat_clusters], eax

    mov     ecx, [rel fat_numfats]
    imul    ecx, [rel fat_fatsz]
    add     ecx, 32
    mov     eax, ecx
    add     rax, r13
    mov     [rel fat_datastart], rax
    lea     rax, [r13 + 32]
    mov     [rel fat_fat1], rax

    ; ---- boot sector ----
    lea     rdi, [rel fat_sec]
    xor     eax, eax
    mov     ecx, 64
    rep stosq

    lea     rdi, [rel fat_sec]
    mov     byte [rdi + 0], 0xEB
    mov     byte [rdi + 1], 0x3C
    mov     byte [rdi + 2], 0x90
    lea     rsi, [rel fat_oem]
    mov     ecx, 8
.oem:
    mov     al, [rsi]
    mov     [rdi + 3], al
    inc     rsi
    inc     rdi
    dec     ecx
    jnz     .oem

    lea     rdi, [rel fat_sec]
    mov     word [rdi + 11], 512
    mov     eax, [rel fat_spc]
    mov     [rdi + 13], al
    mov     word [rdi + 14], 32
    mov     byte [rdi + 16], 2
    mov     word [rdi + 17], 0
    mov     word [rdi + 19], 0
    mov     byte [rdi + 21], 0xF8
    mov     word [rdi + 22], 0
    mov     word [rdi + 24], 63
    mov     word [rdi + 26], 255
    mov     dword [rdi + 28], 0
    mov     eax, [rel fat_part_secs]
    mov     [rdi + 32], eax
    mov     eax, [rel fat_fatsz]
    mov     [rdi + 36], eax
    mov     word [rdi + 40], 0
    mov     word [rdi + 42], 0
    mov     dword [rdi + 44], 2
    mov     word [rdi + 48], 1           ; FSInfo sector
    mov     word [rdi + 50], 6           ; backup boot sector
    mov     byte [rdi + 64], 0x80
    mov     byte [rdi + 66], 0x29
    mov     dword [rdi + 67], 0x41534D4C
    lea     rsi, [rel fat_label]
    lea     rdi, [rel fat_sec + 71]
    mov     ecx, 11
.lbl:
    mov     al, [rsi]
    mov     [rdi], al
    inc     rsi
    inc     rdi
    dec     ecx
    jnz     .lbl
    lea     rdi, [rel fat_sec + 82]
    lea     rsi, [rel fat_fstype]
    mov     ecx, 8
.ft:
    mov     al, [rsi]
    mov     [rdi], al
    inc     rsi
    inc     rdi
    dec     ecx
    jnz     .ft
    mov     word [rel fat_sec + 510], 0xAA55

    ; write boot sector
    mov     edi, r12d
    mov     rsi, r13
    mov     edx, 1
    lea     rcx, [rel fat_sec]
    call    disk_write
    test    eax, eax
    js      .err

    ; write backup boot at +6
    mov     edi, r12d
    lea     rsi, [r13 + 6]
    mov     edx, 1
    lea     rcx, [rel fat_sec]
    call    disk_write
    test    eax, eax
    js      .err

    ; ---- FSInfo ----
    lea     rdi, [rel fat_sec]
    xor     eax, eax
    mov     ecx, 64
    rep stosq
    mov     dword [rel fat_sec + 0], 0x41615252
    mov     dword [rel fat_sec + 484], 0x61417272
    mov     dword [rel fat_sec + 488], 0xFFFFFFFF
    mov     dword [rel fat_sec + 492], 3
    mov     dword [rel fat_sec + 508], 0xAA550000
    mov     edi, r12d
    lea     rsi, [r13 + 1]
    mov     edx, 1
    lea     rcx, [rel fat_sec]
    call    disk_write
    test    eax, eax
    js      .err
    mov     edi, r12d
    lea     rsi, [r13 + 7]
    mov     edx, 1
    lea     rcx, [rel fat_sec]
    call    disk_write
    test    eax, eax
    js      .err

    ; ---- zero FATs ----
    ; first sector: reserved entries
    lea     rdi, [rel fat_sec]
    xor     eax, eax
    mov     ecx, 64
    rep stosq
    mov     dword [rel fat_sec + 0], 0x0FFFFFF8
    mov     dword [rel fat_sec + 4], 0x0FFFFFFF
    mov     dword [rel fat_sec + 8], 0x0FFFFFFF   ; cluster 2 = root dir, EOC

    xor     ebx, ebx                     ; fat copy index
.fat_copy:
    cmp     ebx, 2
    jae     .fats_done
    mov     eax, ebx
    imul    eax, [rel fat_fatsz]
    add     rax, [rel fat_fat1]
    mov     rbp, rax                     ; lba of this FAT start
    ; write first sector
    mov     edi, r12d
    mov     rsi, rbp
    mov     edx, 1
    lea     rcx, [rel fat_sec]
    call    disk_write
    test    eax, eax
    js      .err
    ; zero the rest in 64 KiB chunks
    lea     rdi, [rel fat_zerobuf]
    xor     eax, eax
    mov     ecx, 8192
    rep stosq
    mov     r15d, [rel fat_fatsz]
    dec     r15d                         ; sectors left
    lea     rbp, [rbp + 1]
.zero_fat:
    cmp     r15d, 0
    jle     .fat_copy_next
    mov     edx, r15d
    cmp     edx, 128
    jbe     .zchunk
    mov     edx, 128
.zchunk:
    mov     edi, r12d
    mov     rsi, rbp
    lea     rcx, [rel fat_zerobuf]
    call    disk_write
    test    eax, eax
    js      .err
    mov     edx, r15d
    cmp     edx, 128
    jbe     .zok
    mov     edx, 128
.zok:
    movzx   eax, dx
    add     rbp, rax
    sub     r15d, eax
    jmp     .zero_fat
.fat_copy_next:
    inc     ebx
    jmp     .fat_copy
.fats_done:

    ; ---- zero root cluster (cluster 2) ----
    mov     edi, 2
    call    fat_cluster_lba
    mov     rbp, rax
    mov     r15d, [rel fat_spc]
.zero_root:
    cmp     r15d, 0
    jle     .root_done
    mov     edx, r15d
    cmp     edx, 128
    jbe     .rchunk
    mov     edx, 128
.rchunk:
    mov     edi, r12d
    mov     rsi, rbp
    lea     rcx, [rel fat_zerobuf]
    call    disk_write
    test    eax, eax
    js      .err
    mov     edx, r15d
    cmp     edx, 128
    jbe     .rok
    mov     edx, 128
.rok:
    movzx   eax, dx
    add     rbp, rax
    sub     r15d, eax
    jmp     .zero_root
.root_done:

    mov     qword [rel fat_cache_sec], 0
    mov     dword [rel fat_cache_dirty], 0
    mov     dword [rel fat_hint], 3
    mov     eax, 0xFFFFFFFF
    mov     [rel fat_freecnt], rax
    mov     dword [rel fat_mounted], 1
    xor     eax, eax
    jmp     .out
.err:
    mov     eax, -1
.out:
    add     rsp, 32
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

section .rodata
fat_oem:    db "MSWIN4.1"
fat_label:  db "ASMLLM OS  "
fat_fstype: db "FAT32   "
fat_esp_guid:
    db 0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11
    db 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
section .bss
fat_entsz:  resd 1

section .text
; ============================================================================
; File handle operations
; ============================================================================

; int fat_open(rdi=path) -> rax = size / -1
fat_open:
    push    rbx
    push    r12
    cmp     dword [rel fat_mounted], 0
    je      .bad
    call    fat_resolve
    cmp     eax, -1
    je      .bad
    mov     edi, eax
    lea     rsi, [rel fat_name83]
    call    fat_lookup
    test    eax, eax
    js      .bad
    mov     eax, [rel fat_ent_attr]
    test    eax, ATTR_DIR
    jnz     .bad
    mov     eax, [rel fat_ent_clus]
    mov     [rel fat_cur_first], eax
    mov     [rel fat_cur_clus], eax
    mov     eax, [rel fat_ent_size]
    mov     [rel fat_cur_size], rax
    mov     qword [rel fat_cur_pos], 0
    mov     rax, [rel fat_ent_lba]
    mov     [rel fat_cur_dirlba], rax
    mov     eax, [rel fat_ent_off]
    mov     [rel fat_cur_diroff], eax
    mov     dword [rel fat_cur_valid], 1
    mov     rax, [rel fat_cur_size]
    jmp     .out
.bad:
    mov     dword [rel fat_cur_valid], 0
    mov     rax, -1
.out:
    pop     r12
    pop     rbx
    ret

; int fat_exists(rdi=path) -> size / -1
fat_exists:
    jmp     fat_open

; int fat_read(rdi=buf, rsi=count) -> rax bytes read
fat_read:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15

    cmp     dword [rel fat_cur_valid], 0
    je      .zero
    mov     r12, rdi                     ; buf
    mov     r13, rsi                     ; count
    mov     rax, [rel fat_cur_size]
    sub     rax, [rel fat_cur_pos]
    cmp     r13, rax
    jbe     .lim
    mov     r13, rax
.lim:
    xor     r14, r14                     ; total

.loop:
    test    r13, r13
    jz      .done
    mov     ebx, [rel fat_cur_clus]
    cmp     ebx, 2
    jb      .done
    cmp     ebx, FAT_EOC
    jae     .done

    mov     edi, ebx
    call    fat_cluster_lba
    mov     r15, rax                     ; cluster lba
    mov     eax, [rel fat_spc]
    shl     eax, 9
    mov     ebp, eax                     ; cluster bytes
    mov     rax, [rel fat_cur_pos]
    xor     edx, edx
    mov     ecx, ebp
    div     rcx                          ; rdx = offset in cluster
    mov     rcx, rbp
    sub     rcx, rdx                     ; bytes left in cluster
    mov     rax, r13
    cmp     rax, rcx
    jbe     .n_ok
    mov     rax, rcx
.n_ok:
    mov     rbx, rax                     ; n

    ; read [rdx, rdx+n) of cluster
    test    rdx, rdx
    jnz     .partial
    cmp     rbx, rbp
    jne     .partial
    ; full cluster, direct
    mov     edi, [rel fat_disk]
    mov     rsi, r15
    mov     edx, [rel fat_spc]
    mov     rcx, r12
    call    disk_read
    test    eax, eax
    js      .err
    jmp     .advance
.partial:
    ; read whole cluster then copy
    mov     edi, [rel fat_disk]
    mov     rsi, r15
    mov     edx, [rel fat_spc]
    lea     rcx, [rel fat_cbuf]
    call    disk_read
    test    eax, eax
    js      .err
    mov     rax, [rel fat_cur_pos]
    xor     edx, edx
    mov     ecx, ebp
    div     rcx
    mov     rsi, rdx                     ; offset
    lea     rax, [rel fat_cbuf]
    add     rax, rsi
    mov     rdi, r12
    mov     rcx, rbx
.copy:
    mov     dl, [rax]
    mov     [rdi], dl
    inc     rax
    inc     rdi
    dec     rcx
    jnz     .copy
.advance:
    add     r12, rbx
    add     r14, rbx
    add     [rel fat_cur_pos], rbx
    sub     r13, rbx
    ; advance cluster if at end
    mov     rax, [rel fat_cur_pos]
    xor     edx, edx
    mov     ecx, ebp
    div     rcx
    test    rdx, rdx
    jnz     .loop
    mov     edi, [rel fat_cur_clus]
    call    fat_get
    mov     [rel fat_cur_clus], eax
    jmp     .loop
.err:
    mov     rax, r14
    jmp     .out
.done:
    mov     rax, r14
    jmp     .out
.zero:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; int fat_create(rdi=path) -> 0/-1
fat_create:
    push    rbx
    push    rbp
    push    r12
    push    r13

    cmp     dword [rel fat_mounted], 0
    je      .bad
    call    fat_resolve
    cmp     eax, -1
    je      .bad
    mov     r12d, eax                    ; parent cluster

    ; existing file?
    mov     edi, r12d
    lea     rsi, [rel fat_name83]
    call    fat_lookup
    test    eax, eax
    js      .new_entry
    ; reuse: free old chain, zero size/cluster
    mov     edi, [rel fat_ent_clus]
    test    edi, edi
    jz      .no_chain
    call    fat_free_chain
.no_chain:
    mov     rax, [rel fat_ent_lba]
    mov     [rel fat_cur_dirlba], rax
    mov     eax, [rel fat_ent_off]
    mov     [rel fat_cur_diroff], eax
    jmp     .write_entry

.new_entry:
    mov     edi, r12d
    call    fat_dir_slot
    test    eax, eax
    js      .bad
    mov     rax, [rel fat_free_lba]
    mov     [rel fat_cur_dirlba], rax
    mov     eax, [rel fat_free_off]
    mov     [rel fat_cur_diroff], eax

.write_entry:
    lea     rdi, [rel fat_name83]
    mov     esi, ATTR_ARCH
    xor     edx, edx
    xor     ecx, ecx
    lea     r8, [rel fat_ebuf]
    call    fat_build_entry
    lea     rdi, [rel fat_ebuf]
    mov     rsi, [rel fat_cur_dirlba]
    mov     edx, [rel fat_cur_diroff]
    call    fat_write_entry
    test    eax, eax
    js      .bad

    mov     dword [rel fat_cur_first], 0
    mov     dword [rel fat_cur_clus], 0
    mov     qword [rel fat_cur_size], 0
    mov     qword [rel fat_cur_pos], 0
    mov     dword [rel fat_cur_valid], 1
    xor     eax, eax
    jmp     .out
.bad:
    mov     dword [rel fat_cur_valid], 0
    mov     eax, -1
.out:
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; int fat_write(rdi=buf, rsi=count) -> rax bytes written
fat_write:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 32

    cmp     dword [rel fat_cur_valid], 0
    je      .zero
    mov     r12, rdi
    mov     r13, rsi
    xor     r14, r14

.loop:
    test    r13, r13
    jz      .finish
    mov     eax, [rel fat_spc]
    shl     eax, 9
    mov     ebp, eax                     ; cluster bytes

    ; offset inside current cluster
    mov     rax, [rel fat_cur_pos]
    xor     edx, edx
    mov     ecx, ebp
    div     rcx
    mov     [rsp], rdx                   ; offset

    ; ensure current cluster
    mov     ebx, [rel fat_cur_clus]
    test    ebx, ebx
    jnz     .have_clus
    call    fat_alloc
    test    eax, eax
    jz      .nomem
    mov     ebx, eax
    mov     [rel fat_cur_clus], ebx
    mov     [rel fat_cur_first], ebx
    ; update dir entry cluster
    lea     rdi, [rel fat_name83]
    mov     esi, ATTR_ARCH
    mov     edx, ebx
    mov     ecx, [rel fat_cur_size]
    lea     r8, [rel fat_ebuf]
    call    fat_build_entry
    lea     rdi, [rel fat_ebuf]
    mov     rsi, [rel fat_cur_dirlba]
    mov     edx, [rel fat_cur_diroff]
    call    fat_write_entry
    test    eax, eax
    js      .err
.have_clus:
    ; bytes left in this cluster
    mov     rax, rbp
    sub     rax, [rsp]
    mov     rcx, r13
    cmp     rcx, rax
    jbe     .n_ok
    mov     rcx, rax
.n_ok:
    mov     rbx, rcx                     ; n

    mov     edi, [rel fat_cur_clus]
    call    fat_cluster_lba
    mov     r15, rax
    mov     rax, [rsp]
    shr     rax, 9
    add     r15, rax                     ; lba is sector based

    ; data write
    mov     rax, [rsp]
    test    rax, rax
    jnz     .partial
    cmp     rbx, rbp
    jne     .partial
    ; full cluster write
    mov     edi, [rel fat_disk]
    mov     rsi, r15
    mov     edx, [rel fat_spc]
    mov     rcx, r12
    call    disk_write
    test    eax, eax
    js      .err
    jmp     .advance
.partial:
    ; read cluster, patch, write
    mov     edi, [rel fat_disk]
    mov     rsi, r15
    mov     edx, [rel fat_spc]
    lea     rcx, [rel fat_cbuf]
    call    disk_read
    test    eax, eax
    js      .err
    lea     rdi, [rel fat_cbuf]
    add     rdi, [rsp]
    mov     rsi, r12
    mov     rcx, rbx
.patch:
    mov     al, [rsi]
    mov     [rdi], al
    inc     rsi
    inc     rdi
    dec     rcx
    jnz     .patch
    mov     edi, [rel fat_disk]
    mov     rsi, r15
    mov     edx, [rel fat_spc]
    lea     rcx, [rel fat_cbuf]
    call    disk_write
    test    eax, eax
    js      .err

.advance:
    add     r12, rbx
    add     r14, rbx
    add     [rel fat_cur_pos], rbx
    add     [rel fat_cur_size], rbx
    sub     r13, rbx
    ; at cluster boundary?
    mov     rax, [rel fat_cur_pos]
    xor     edx, edx
    mov     ecx, ebp
    div     rcx
    test    rdx, rdx
    jnz     .loop
    ; link next cluster
    mov     edi, [rel fat_cur_clus]
    call    fat_get
    cmp     eax, FAT_EOC
    jb      .got_next
    ; allocate and link
    push    rax
    call    fat_alloc
    pop     rdx
    test    eax, eax
    jz      .nomem
    mov     ebx, eax
    mov     edi, [rel fat_cur_clus]
    mov     esi, ebx
    call    fat_set
    test    eax, eax
    js      .err
    mov     eax, ebx
    jmp     .set_next
.got_next:
    mov     [rel fat_cur_clus], eax
    jmp     .loop
.set_next:
    mov     [rel fat_cur_clus], eax
    jmp     .loop

.finish:
    ; persist size
    lea     rdi, [rel fat_name83]
    mov     esi, ATTR_ARCH
    mov     edx, [rel fat_cur_first]
    mov     ecx, [rel fat_cur_size]
    lea     r8, [rel fat_ebuf]
    call    fat_build_entry
    lea     rdi, [rel fat_ebuf]
    mov     rsi, [rel fat_cur_dirlba]
    mov     edx, [rel fat_cur_diroff]
    call    fat_write_entry
    test    eax, eax
    js      .err
    mov     rax, r14
    jmp     .out
.nomem:
    lea     rdi, [rel fat_msg_nomem]
    call    console_write_cstr
    jmp     .err
.err:
    mov     rax, r14
    jmp     .out
.zero:
    xor     eax, eax
.out:
    add     rsp, 32
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; int fat_close(void)
fat_close:
    push    rbx
    call    fat_flush_cache
    mov     ebx, eax
    mov     edi, [rel fat_disk]
    call    disk_flush
    mov     dword [rel fat_cur_valid], 0
    mov     eax, ebx
    pop     rbx
    ret

; int fat_sync(void)
fat_sync:
    jmp     fat_close

; int fat_unlink(rdi=path) -> 0/-1
fat_unlink:
    push    rbx
    push    r12
    call    fat_resolve
    cmp     eax, -1
    je      .bad
    mov     edi, eax
    lea     rsi, [rel fat_name83]
    call    fat_lookup
    test    eax, eax
    js      .bad
    mov     edi, [rel fat_ent_clus]
    test    edi, edi
    jz      .kill
    call    fat_free_chain
    test    eax, eax
    js      .bad
.kill:
    ; mark entry deleted
    mov     rax, [rel fat_ent_lba]
    mov     r12, rax
    mov     edi, [rel fat_disk]
    mov     rsi, r12
    mov     edx, 1
    lea     rcx, [rel fat_dsec]
    call    disk_read
    test    eax, eax
    js      .bad
    mov     eax, [rel fat_ent_off]
    lea     rdi, [rel fat_dsec]
    add     rdi, rax
    mov     byte [rdi], 0xE5
    mov     edi, [rel fat_disk]
    mov     rsi, r12
    mov     edx, 1
    lea     rcx, [rel fat_dsec]
    call    disk_write
    test    eax, eax
    js      .bad
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -1
.out:
    pop     r12
    pop     rbx
    ret

; int fat_rename(rdi=oldpath, rsi=newpath) -> 0 ok / -1 generic / -2 exists / -3 cross-dir
; Same-directory rename: rewrites the 8.3 name in place, so an already
; verified temp file can replace its final name without a data copy.
global fat_rename
fat_rename:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 32

    mov     r12, rdi                     ; old path
    mov     r13, rsi                     ; new path

    mov     rdi, r12
    call    fat_resolve
    cmp     eax, -1
    je      .bad
    mov     r14d, eax                    ; old parent cluster
    mov     edi, r14d
    lea     rsi, [rel fat_name83]
    call    fat_lookup
    test    eax, eax
    js      .bad
    mov     rbx, [rel fat_ent_lba]       ; entry sector/lba
    mov     r15d, [rel fat_ent_off]      ; entry offset in sector

    mov     rdi, r13
    call    fat_resolve
    cmp     eax, -1
    je      .bad
    cmp     eax, r14d
    jne     .crossdir
    mov     edi, eax
    lea     rsi, [rel fat_name83]        ; new basename
    call    fat_lookup
    cmp     eax, 0
    je      .exists

    ; rewrite the name field of the old directory entry
    mov     edi, [rel fat_disk]
    mov     rsi, rbx
    mov     edx, 1
    lea     rcx, [rel fat_dsec]
    call    disk_read
    test    eax, eax
    js      .bad
    lea     rdi, [rel fat_dsec]
    add     rdi, r15
    lea     rsi, [rel fat_name83]
    mov     ecx, 11
    rep movsb
    mov     edi, [rel fat_disk]
    mov     rsi, rbx
    mov     edx, 1
    lea     rcx, [rel fat_dsec]
    call    disk_write
    test    eax, eax
    js      .bad
    mov     edi, [rel fat_disk]
    call    disk_flush
    xor     eax, eax
    jmp     .out

.exists:
    mov     eax, -2
    jmp     .out
.crossdir:
    mov     eax, -3
    jmp     .out
.bad:
    mov     eax, -1
.out:
    add     rsp, 32
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; int fat_mkdir(rdi=path) -> 0/-1
fat_mkdir:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14

    call    fat_resolve
    cmp     eax, -1
    je      .bad
    mov     r12d, eax                    ; parent
    mov     edi, r12d
    lea     rsi, [rel fat_name83]
    call    fat_lookup
    test    eax, eax
    jns     .ok                          ; already exists
    mov     edi, r12d
    call    fat_dir_slot
    test    eax, eax
    js      .bad
    mov     r13, [rel fat_free_lba]
    mov     r14d, [rel fat_free_off]

    call    fat_alloc
    test    eax, eax
    jz      .bad
    mov     ebp, eax                     ; new dir cluster

    ; zero it
    mov     edi, ebp
    call    fat_cluster_lba
    mov     r13, rax
    xor     ebx, ebx
.z:
    cmp     ebx, [rel fat_spc]
    jae     .dot
    mov     edi, [rel fat_disk]
    mov     rsi, rbx
    add     rsi, r13
    mov     edx, 1
    lea     rcx, [rel fat_zerobuf]
    call    disk_write
    test    eax, eax
    js      .bad
    inc     ebx
    jmp     .z
.dot:
    ; build "." and ".." into one zeroed 512-byte sector
    lea     rdi, [rel fat_dsec]
    xor     eax, eax
    mov     ecx, 64
    rep stosq
    lea     rdi, [rel fat_name_dot]
    mov     esi, ATTR_DIR
    mov     edx, ebp
    xor     ecx, ecx
    lea     r8, [rel fat_dsec]
    call    fat_build_entry
    lea     rdi, [rel fat_name_dotdot]
    mov     esi, ATTR_DIR
    mov     edx, r12d
    xor     ecx, ecx
    lea     r8, [rel fat_dsec + 32]
    call    fat_build_entry
    mov     edi, [rel fat_disk]
    mov     rsi, r13
    mov     edx, 1
    lea     rcx, [rel fat_dsec]
    call    disk_write
    test    eax, eax
    js      .bad

    ; write parent entry
    lea     rdi, [rel fat_name83]
    mov     esi, ATTR_DIR
    mov     edx, ebp
    xor     ecx, ecx
    lea     r8, [rel fat_ebuf]
    call    fat_build_entry
    lea     rdi, [rel fat_ebuf]
    mov     rsi, [rel fat_free_lba]
    mov     edx, [rel fat_free_off]
    call    fat_write_entry
    test    eax, eax
    js      .bad
.ok:
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -1
.out:
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

section .rodata
fat_name_dot:    db ".          "
fat_name_dotdot: db "..         "
section .text

; ---------------------------------------------------------------- /ls helper
; int fat_list(rdi=path) -> 0/-1
fat_list:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15

    call    fat_resolve
    cmp     eax, -1
    je      .bad
    mov     r12d, eax
    ; resolve leaves the final name; if the path names a directory we want
    ; that directory, so look it up first
    mov     edi, r12d
    lea     rsi, [rel fat_name83]
    call    fat_lookup
    test    eax, eax
    js      .do_dir
    mov     eax, [rel fat_ent_attr]
    test    eax, ATTR_DIR
    jz      .do_dir
    mov     r12d, [rel fat_ent_clus]
.do_dir:
.cluster:
    cmp     r12d, 2
    jb      .ok
    cmp     r12d, FAT_EOC
    jae     .ok
    mov     edi, r12d
    call    fat_cluster_lba
    mov     r13, rax
    xor     r14d, r14d
.sector:
    cmp     r14d, [rel fat_spc]
    jae     .next_cluster
    mov     edi, [rel fat_disk]
    mov     rsi, r14
    add     rsi, r13
    mov     edx, 1
    lea     rcx, [rel fat_dsec]
    call    disk_read
    test    eax, eax
    js      .bad
    xor     ebx, ebx
.entry:
    cmp     ebx, 512
    jae     .next_sector
    lea     rbp, [rel fat_dsec]
    add     rbp, rbx
    movzx   eax, byte [rbp]
    test    eax, eax
    jz      .ok
    cmp     eax, 0xE5
    je      .next_entry
    movzx   eax, byte [rbp + 11]
    cmp     eax, ATTR_LFN
    je      .next_entry
    test    eax, ATTR_VOL
    jnz     .next_entry
    mov     [rel fat_ent_attr], eax

    ; print name base
    lea     rdi, [rel fat_msg_name]
    call    console_write_cstr
    xor     r15d, r15d
.base:
    cmp     r15d, 8
    jae     .base_done
    mov     al, [rbp + r15]
    cmp     al, ' '
    je      .base_done
    mov     [rel fat_one], al
    lea     rdi, [rel fat_one]
    call    console_write_cstr
    inc     r15d
    jmp     .base
.base_done:
    mov     al, [rbp + 8]
    cmp     al, ' '
    je      .ext_done
    mov     byte [rel fat_one], '.'
    lea     rdi, [rel fat_one]
    call    console_write_cstr
    mov     r15d, 8
.ext:
    cmp     r15d, 11
    jae     .ext_done
    mov     al, [rbp + r15]
    mov     [rel fat_one], al
    lea     rdi, [rel fat_one]
    call    console_write_cstr
    inc     r15d
    jmp     .ext
.ext_done:
    mov     eax, [rel fat_ent_attr]
    test    eax, ATTR_DIR
    jz      .print_size
    lea     rdi, [rel fat_msg_dir]
    call    console_write_cstr
    jmp     .next_entry
.print_size:
    lea     rdi, [rel fat_msg_sp]
    call    console_write_cstr
    mov     eax, [rbp + 28]
    mov     rdi, rax
    call    write_hex64_raw
    mov     edi, 10
    call    console_putc
.next_entry:
    add     ebx, 32
    jmp     .entry
.next_sector:
    inc     r14d
    jmp     .sector
.next_cluster:
    mov     edi, r12d
    call    fat_get
    mov     r12d, eax
    jmp     .cluster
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

section .bss
fat_one: resb 2
section .text

; uint64 fat_free_clusters(void) -> rax (0 if unknown)
fat_free_clusters:
    push    rbx
    push    r12
    push    r13
    mov     r12d, 2
    xor     r13, r13
    mov     ebx, [rel fat_clusters]
    add     ebx, 2
.scan:
    cmp     r12d, ebx
    jae     .done
    mov     edi, r12d
    call    fat_get
    test    eax, eax
    jnz     .next
    inc     r13
.next:
    inc     r12d
    jmp     .scan
.done:
    mov     rax, r13
    pop     r13
    pop     r12
    pop     rbx
    ret

; void fat_info(void)
fat_info:
    lea     rdi, [rel fat_msg_geo]
    call    console_write_cstr
    lea     rdi, [rel fat_msg_spc]
    call    console_write_cstr
    mov     eax, [rel fat_spc]
    mov     rdi, rax
    call    write_hex64_raw
    lea     rdi, [rel fat_msg_fatsz]
    call    console_write_cstr
    mov     eax, [rel fat_fatsz]
    mov     rdi, rax
    call    write_hex64_raw
    lea     rdi, [rel fat_msg_clus]
    call    console_write_cstr
    mov     eax, [rel fat_clusters]
    mov     rdi, rax
    call    write_hex64_raw
    mov     edi, 10
    call    console_putc
    ret
