; ============================================================================
; 02-baremetal-os/net.asm - Polled e1000 + ARP/IPv4/UDP/DHCP/DNS/TCP client
;
; Adds outbound plain-HTTP Internet access to the released Multiboot kernel.
; No interrupts: every wait is a bounded timer_ns/pit_delay_us poll loop.
; The kernel identity-maps 0..16 GiB, so DMA buffers are used as physical
; addresses directly. The e1000 BAR is remapped uncacheable on demand.
;
; Public entry points:
;   int  net_init_e1000(void)           -> eax = 1 ready / 0 absent
;     (file-local: a NET=1 build also links shared/net/netstack.asm, which owns
;      the symbol `net_init` for the virtio path)
;   int  net_fetch(const char *url)     -> eax = 0 ok / -1 error
; ============================================================================

%include "os_constants.inc"

bits 64
default rel

extern timer_ns
extern pit_delay_us
extern console_write
extern console_write_cstr
extern console_putc
extern write_u64
extern sys_mmap_anon

extern tls_connect
extern tls_write
extern tls_close
extern tls_rx_feed
extern tls_active

global net_fetch
global net_download
global net_download_alloc
global net_print_info
global net_tcp_send_data
global net_http_rx
global net_poll_once
global net_now_ms
global tcp_done

; --- Intel e1000 registers (BAR0) ---
%define E1000_CTRL      0x0000
%define E1000_STATUS    0x0008
%define E1000_ICR       0x00C0
%define E1000_IMS       0x00D0
%define E1000_IMC       0x00D8
%define E1000_RCTL      0x0100
%define E1000_TCTL      0x0400
%define E1000_TIPG      0x0410
%define E1000_RDBAL     0x2800
%define E1000_RDBAH     0x2804
%define E1000_RDLEN     0x2808
%define E1000_RDH       0x2810
%define E1000_RDT       0x2818
%define E1000_TDBAL     0x3800
%define E1000_TDBAH     0x3804
%define E1000_TDLEN     0x3808
%define E1000_TDH       0x3810
%define E1000_TDT       0x3818
%define E1000_MTA       0x5200
%define E1000_RAL0      0x5400
%define E1000_RAH0      0x5404
%define E1000_EERD      0x0014          ; NVM/EEPROM read (e1000 and e1000e)
%define E1000_CTRL_EXT  0x0018

%define E1000_CTRL_RST  0x04000000
%define E1000_CTRL_SLU  0x00000040
%define E1000_CTRL_ASDE 0x00000020
%define E1000_CTRL_FRCSPD 0x00000800
%define E1000_CTRL_FRCDPX 0x00001000
%define E1000_STATUS_LU 0x00000002
%define E1000_STATUS_FD 0x00000001
%define E1000_STATUS_SPEED_MASK 0x000000C0
%define E1000_STATUS_SPEED_SHIFT 6

%define E1000_EERD_START 0x00000001
%define E1000_EERD_DONE  0x00000010
%define E1000_EERD_ADDR_SHIFT 8
%define E1000_EERD_DATA_SHIFT 16
%define E1000_DESC_DD   0x01
%define E1000_RXD_EOP   0x02
%define E1000_TXD_CMD   0x0B            ; EOP | IFCS | RS
%define E1000_RCTL_VAL  0x0400801A      ; EN|UPE|MPE|BAM|SECRC|BSIZE_2048
%define E1000_TCTL_VAL  0x0004010A
%define E1000_TIPG_VAL  0x0060200A

%define RX_DESC_CNT     32
%define RX_DESC_MASK    31
%define TX_DESC_CNT     8
%define TX_DESC_MASK    7
%define PKT_BUF_STRIDE  2048

; --- Protocol constants ---
%define ETH_IP          0x0800
%define ETH_ARP         0x0806
%define IP_ICMP         1
%define IP_UDP          17
%define IP_TCP          6
%define DNS_LOCAL_PORT  49153
%define TCP_LOCAL_PORT  49154
%define DHCP_CLIENT     68
%define DHCP_SERVER     67

; --- TCP flags ---
%define TF_FIN  0x01
%define TF_SYN  0x02
%define TF_RST  0x04
%define TF_PSH  0x08
%define TF_ACK  0x10

; GitHub front-end responses carry ~6 KiB of headers; CDN redirect targets
; (release-assets.githubusercontent.com/...) are ~900 bytes long.
%define HTTP_HDR_CAP    16384
%define HTTP_PATH_CAP   1024
%define HTTP_LOC_CAP    1024

; --- Net globals ---
section .bss

alignb 16
net_ready:          resb 1
net_link_up:        resb 1
net_pci_id:         resd 1
net_link_speed:     resd 1
net_link_fd:        resd 1
net_pci_bus:        resd 1
net_pci_dev:        resd 1
net_pci_func:       resd 1
net_rx_cur:         resd 1
net_tx_cur:         resd 1
net_ip_id:          resw 1
net_mac:            resb 8
net_mac_presave:    resb 8
net_ip:             resd 1
net_mask:           resd 1
net_gw:             resd 1
net_dns:            resd 1
net_bar0:           resq 1

alignb 16
net_rx_ring:        resb RX_DESC_CNT * 16
net_tx_ring:        resb TX_DESC_CNT * 16
net_rx_bufs:        resb RX_DESC_CNT * PKT_BUF_STRIDE
net_tx_bufs:        resb TX_DESC_CNT * PKT_BUF_STRIDE

net_tx_frame:       resb 2048
net_rx_frame:       resb 2048
net_arp_tx:         resb 64
net_arp_table:      resb 16 * 12
net_udp_buf:        resb 1600
net_icmp_buf:       resb 1600
net_dhcp_buf:       resb 600
net_dns_query:      resb 512
net_dns_buf:        resb 600
net_pseudo:         resb 16
net_tcp_buf:        resb 1600
net_http_req:       resb 2048
net_http_hdr:       resb HTTP_HDR_CAP
net_url_host:       resb 128
net_url_path:       resb HTTP_PATH_CAP
http_location:      resb HTTP_LOC_CAP

; --- ARP/DHCP/DNS/TCP/HTTP state ---
net_dest_ip:        resd 1
net_url_port:       resw 1
net_https:          resb 1

dhcp_xid:           resd 1
dhcp_state:         resb 1
dhcp_msgtype:       resb 1
dhcp_offered_ip:    resd 1
dhcp_offered_mask:  resd 1
dhcp_offered_gw:    resd 1
dhcp_offered_dns:   resd 1
dhcp_server:        resd 1

dns_id:             resw 1
dns_ready:          resb 1
dns_result:         resd 1
net_dns_qlen:       resd 1
net_dns_end:        resq 1

tcp_state:          resb 1          ; 0 closed, 1 syn_sent, 2 established
tcp_done:           resb 1
tcp_sport:          resw 1
tcp_dport:          resw 1
tcp_rip:            resd 1
tcp_snd_nxt:        resd 1
tcp_snd_una:        resd 1
tcp_rcv_nxt:        resd 1

http_hdr_len:       resd 1
http_status:        resd 1
http_body_len:      resd 1
http_content_len:   resd 1
http_last_ms:       resq 1
http_hdr_done:      resb 1
http_error:         resb 1
http_done:          resb 1
http_redir_n:       resd 1

; Download capture: when set, the body is copied here instead of printed.
http_capture_ptr:   resq 1
http_capture_cap:   resq 1
http_capture_len:   resq 1
; Allocating download: the body buffer is sized from Content-Length on the
; first body byte instead of coming from the caller.
http_capture_alloc: resd 1
http_capture_err:   resd 1

net_sum:            resq 1

section .data
align 8
net_bcast_mac:      db 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
net_bcast_ip:       dd 0xFFFFFFFF
net_zero_ip:        dd 0

section .rodata

msg_net_online:     db 10, "[net] Intel e1000 ready", 10, 0
msg_net_nonic:      db "[net] no supported Intel e1000 NIC found", 10, 0
msg_net_dhcp_ok:    db "[net] DHCP configured", 10, 0
msg_net_static:     db "[net] DHCP timeout: static 10.0.2.15/24 gw 10.0.2.2 dns 10.0.2.3", 10, 0
msg_net_conn:       db "[net] TCP connected", 10, 0
msg_net_http:       db 10, "[net] HTTP ", 0
msg_net_bytes:      db " bytes", 10, 0
msg_net_redir:      db "[net] redirect to ", 0
msg_net_err_url:    db "[net] usage: /fetch http[s]://host[:port]/path", 10, 0
msg_net_err_tls:    db "[net] TLS handshake failed", 10, 0
msg_net_err_nic:    db "[net] NIC init failed", 10, 0
msg_net_err_dns:    db "[net] DNS resolution failed", 10, 0
msg_net_err_conn:   db "[net] TCP connect failed", 10, 0
msg_net_err_send:   db "[net] TCP send failed", 10, 0
msg_net_err_timeout: db "[net] response timed out", 10, 0
msg_net_err_http:   db "[net] request failed", 10, 0
msg_net_nolink:     db "[net] link down (no carrier)", 10, 0

; /net diagnostics
msg_net_info:       db 10, "[net] Intel NIC dev ", 0
msg_net_link:       db " link ", 0
msg_net_mb:         db "Mb/s", 0
msg_net_fd:         db " full-duplex", 10, 0
msg_net_hd:         db " half-duplex", 10, 0
msg_net_mac:        db "[net] MAC ", 0
msg_net_ipv4:       db "[net] IPv4 ", 0
msg_net_slash:      db "/", 0
msg_net_gw:         db " gw ", 0
msg_net_dns:        db " dns ", 0
str_colon:          db ":", 0

str_get:            db "GET ", 0
str_http10:         db " HTTP/1.0", 13, 10, 0
str_host:           db "Host: ", 0
str_useragent:      db "User-Agent: asm-llm-os/1.0", 13, 10, 0
str_accept:         db "Accept: */*", 13, 10, 0
str_connection:     db "Connection: close", 13, 10, 0
str_crlf:           db 13, 10, 0
str_clen:           db "content-length:", 0
str_location:       db "location:", 0
str_https:          db "https://", 0
str_http:           db "http://", 0
str_comma:          db ", ", 0

net_pci_ids:        dd 0x100E, 0x10D3, 0x100F, 0x1004, 0x153A, 0x15A3
                    dd 0x1533, 0x15B8, 0x15D8, 0x0D4E, 0

section .text

; ============================================================================
; Small helpers
; ============================================================================

; uint64 net_now_ms(void) -> rax
net_now_ms:
    call    timer_ns
    xor     edx, edx
    mov     rcx, 1000000
    div     rcx
    ret

; void net_put16be(rdi=ptr, eax=value)
net_put16be:
    xchg    al, ah
    mov     [rdi], ax
    ret

; void net_put32be(rdi=ptr, eax=value)
net_put32be:
    bswap   eax
    mov     [rdi], eax
    ret

; uint32 net_get16be(rdi=ptr)
net_get16be:
    movzx   eax, word [rdi]
    xchg    al, ah
    ret

; uint32 net_get32be(rdi=ptr)
net_get32be:
    mov     eax, [rdi]
    bswap   eax
    ret

; uint64 net_copyz(rdi=dst, rsi=src) -> rax = dst after NUL
net_copyz:
    mov     rax, rdi
.lp:
    mov     dl, [rsi]
    test    dl, dl
    jz      .done
    mov     [rdi], dl
    inc     rdi
    inc     rsi
    jmp     .lp
.done:
    mov     byte [rdi], 0
    mov     rax, rdi
    ret

; int net_parse_ip(rdi=str, rsi=out4) -> eax 1/0
net_parse_ip:
    push    rbx
    push    r12
    push    r13
    mov     r12, rdi
    mov     r13, rsi
    xor     ebx, ebx
.octet:
    xor     eax, eax
    xor     ecx, ecx
.digit:
    movzx   edx, byte [r12]
    cmp     dl, '0'
    jb      .end_digit
    cmp     dl, '9'
    ja      .end_digit
    cmp     ecx, 3
    jae     .fail
    imul    eax, eax, 10
    sub     edx, '0'
    add     eax, edx
    inc     r12
    inc     ecx
    jmp     .digit
.end_digit:
    test    ecx, ecx
    jz      .fail
    cmp     eax, 255
    ja      .fail
    mov     [r13 + rbx], al
    inc     ebx
    cmp     ebx, 4
    je      .check_end
    cmp     byte [r12], '.'
    jne     .fail
    inc     r12
    jmp     .octet
.check_end:
    cmp     byte [r12], 0
    jne     .fail
    mov     eax, 1
    jmp     .done
.fail:
    xor     eax, eax
.done:
    pop     r13
    pop     r12
    pop     rbx
    ret

; ============================================================================
; Internet checksum accumulator (big-endian 16-bit words)
; ============================================================================

net_sum_reset:
    mov     qword [rel net_sum], 0
    ret

; void net_sum_add(rdi=ptr, rsi=len)
net_sum_add:
    push    rbx
    mov     rbx, [rel net_sum]
    mov     r8, rdi
    mov     r9, rsi
.loop:
    cmp     r9, 2
    jb      .tail
    movzx   eax, byte [r8]
    shl     eax, 8
    movzx   ecx, byte [r8 + 1]
    or      eax, ecx
    add     rbx, rax
    add     r8, 2
    sub     r9, 2
    jmp     .loop
.tail:
    test    r9, r9
    jz      .done
    movzx   eax, byte [r8]
    shl     eax, 8
    add     rbx, rax
.done:
    mov     [rel net_sum], rbx
    pop     rbx
    ret

; uint16 net_sum_final(void) -> eax = one's complement checksum
net_sum_final:
    mov     rax, [rel net_sum]
    mov     rcx, rax
    shr     rcx, 16
    and     eax, 0xFFFF
    add     eax, ecx
    adc     eax, 0
    mov     ecx, eax
    shr     ecx, 16
    and     eax, 0xFFFF
    add     eax, ecx
    adc     eax, 0
    not     eax
    and     eax, 0xFFFF
    ret

; uint16 net_cksum(rdi=ptr, rsi=len)
net_cksum:
    push    rbx
    mov     rbx, rdi
    call    net_sum_reset
    mov     rdi, rbx
    call    net_sum_add
    call    net_sum_final
    pop     rbx
    ret

; ============================================================================
; PCI config mechanism #1 (0xCF8 / 0xCFC)
; ============================================================================

; uint32 net_pci_read32(edi=bus, esi=dev, edx=func, ecx=off)
net_pci_read32:
    mov     eax, edi
    shl     eax, 16
    mov     r8d, esi
    shl     r8d, 11
    or      eax, r8d
    mov     r8d, edx
    shl     r8d, 8
    or      eax, r8d
    or      eax, ecx
    and     eax, 0xFFFFFFFC
    or      eax, 0x80000000
    mov     dx, 0xCF8
    out     dx, eax
    mov     dx, 0xCFC
    in      eax, dx
    ret

; void net_pci_write32(edi=bus, esi=dev, edx=func, ecx=off, r8d=value)
net_pci_write32:
    mov     eax, edi
    shl     eax, 16
    mov     r9d, esi
    shl     r9d, 11
    or      eax, r9d
    mov     r9d, edx
    shl     r9d, 8
    or      eax, r9d
    or      eax, ecx
    and     eax, 0xFFFFFFFC
    or      eax, 0x80000000
    mov     dx, 0xCF8
    out     dx, eax
    mov     dx, 0xCFC
    mov     eax, r8d
    out     dx, eax
    ret

; int net_pci_match_id(eax=device_id) -> eax 1/0
net_pci_match_id:
    push    rbx
    lea     rbx, [rel net_pci_ids]
.lp:
    mov     ecx, [rbx]
    test    ecx, ecx
    jz      .no
    cmp     eax, ecx
    je      .yes
    add     rbx, 4
    jmp     .lp
.yes:
    mov     eax, 1
    pop     rbx
    ret
.no:
    xor     eax, eax
    pop     rbx
    ret

; int net_pci_find_e1000(void) -> eax 1/0 ; fills net_bar0 + bus/dev/func
net_pci_find_e1000:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    xor     r12d, r12d
.bus_loop:
    xor     r13d, r13d
.dev_loop:
    xor     r14d, r14d
.func_loop:
    mov     edi, r12d
    mov     esi, r13d
    mov     edx, r14d
    xor     ecx, ecx
    call    net_pci_read32
    cmp     eax, 0xFFFFFFFF
    je      .next_func
    mov     ebx, eax
    and     eax, 0xFFFF
    cmp     eax, 0x8086
    jne     .next_func
    mov     eax, ebx
    shr     eax, 16
    call    net_pci_match_id
    test    eax, eax
    jz      .next_func

    mov     [rel net_pci_bus], r12d
    mov     [rel net_pci_dev], r13d
    mov     [rel net_pci_func], r14d
    mov     eax, ebx
    shr     eax, 16
    mov     [rel net_pci_id], eax

    mov     edi, r12d
    mov     esi, r13d
    mov     edx, r14d
    mov     ecx, 0x10
    call    net_pci_read32
    mov     ebx, eax
    test    al, 1
    jnz     .next_func
    and     eax, 0xFFFFFFF0
    mov     [rel net_bar0], rax

    mov     eax, ebx
    and     eax, 6
    cmp     eax, 4
    jne     .bar_done
    mov     edi, r12d
    mov     esi, r13d
    mov     edx, r14d
    mov     ecx, 0x14
    call    net_pci_read32
    shl     rax, 32
    or      qword [rel net_bar0], rax
.bar_done:
    mov     edi, r12d
    mov     esi, r13d
    mov     edx, r14d
    mov     ecx, 0x04
    call    net_pci_read32
    or      eax, 6
    mov     r8d, eax
    mov     edi, r12d
    mov     esi, r13d
    mov     edx, r14d
    mov     ecx, 0x04
    call    net_pci_write32
    mov     eax, 1
    jmp     .done

.next_func:
    inc     r14d
    cmp     r14d, 8
    jb      .func_loop
    inc     r13d
    cmp     r13d, 32
    jb      .dev_loop
    inc     r12d
    cmp     r12d, 256
    jb      .bus_loop
    xor     eax, eax
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ============================================================================
; Make a physical MMIO range uncacheable by patching the 2 MiB identity map
; ============================================================================

; void net_map_uc(rdi=pa, rsi=len)
net_map_uc:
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
.map_loop:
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
    or      rax, 0x18               ; PWT | PCD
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
    jmp     .map_loop
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ============================================================================
; e1000 driver
; ============================================================================

; int net_mac_valid(rdi=6-byte MAC) -> eax 1/0
; Rejects the all-zero and broadcast addresses and group (multicast) bits that
; uninitialised or half-reset parts tend to expose in RAL/RAH.
net_mac_valid:
    mov     rax, [rdi]
    mov     rdx, 0x0000FFFFFFFFFFFF
    and     rax, rdx
    test    rax, rax
    jz      .no
    mov     rcx, 0x0000FFFFFFFFFFFF
    cmp     rax, rcx
    je      .no
    test    byte [rdi], 1
    jnz     .no
    mov     eax, 1
    ret
.no:
    xor     eax, eax
    ret

; int net_eeprom_read(edi=word index) -> eax 0..0xFFFF, or -1 on timeout
; EERD is present on the 8254x (e1000) and on e1000e/igb parts, so this also
; recovers the factory MAC on real hardware whose RAL/RAH are not loaded yet.
net_eeprom_read:
    push    rbx
    push    r12
    push    r13
    mov     r12, [rel net_bar0]
    test    r12, r12
    jz      .bad
    mov     r13d, edi
    shl     r13d, E1000_EERD_ADDR_SHIFT
    or      r13d, E1000_EERD_START
    mov     [r12 + E1000_EERD], r13d
    mov     ebx, 200000
.wait:
    mov     eax, [r12 + E1000_EERD]
    test    eax, E1000_EERD_DONE
    jnz     .done
    pause
    dec     ebx
    jnz     .wait
.bad:
    mov     eax, -1
    jmp     .out
.done:
    shr     eax, E1000_EERD_DATA_SHIFT
    and     eax, 0xFFFF
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; int net_mac_from_eeprom(void) -> eax 1/0 ; writes net_mac only on success
net_mac_from_eeprom:
    push    rbx
    push    r12
    xor     edi, edi
    call    net_eeprom_read
    test    eax, eax
    js      .no
    cmp     eax, 0xFFFF
    je      .no
    mov     ebx, eax
    mov     edi, 1
    call    net_eeprom_read
    test    eax, eax
    js      .no
    cmp     eax, 0xFFFF
    je      .no
    shl     eax, 16
    or      ebx, eax
    mov     edi, 2
    call    net_eeprom_read
    test    eax, eax
    js      .no
    cmp     eax, 0xFFFF
    je      .no
    mov     r12d, eax
    mov     [rel net_mac], ebx
    mov     [rel net_mac + 4], r12w
    lea     rdi, [rel net_mac]
    call    net_mac_valid
    test    eax, eax
    jz      .no
    mov     eax, 1
    jmp     .out
.no:
    xor     eax, eax
.out:
    pop     r12
    pop     rbx
    ret

; int net_nic_init(void) -> eax 1/0
net_nic_init:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    mov     r14, [rel net_bar0]
    test    r14, r14
    jz      .fail

    ; Save pre-reset MAC (some firmware leaves it in RAL/RAH)
    mov     eax, [r14 + E1000_RAL0]
    mov     [rel net_mac_presave], eax
    mov     eax, [r14 + E1000_RAH0]
    mov     [rel net_mac_presave + 4], ax

    ; Mask interrupts, clear pending
    mov     dword [r14 + E1000_IMC], 0xFFFFFFFF
    mov     dword [r14 + E1000_IMS], 0
    mov     eax, [r14 + E1000_ICR]

    ; Software reset
    mov     eax, [r14 + E1000_CTRL]
    or      eax, E1000_CTRL_RST
    mov     [r14 + E1000_CTRL], eax
    mov     edi, 10000
    call    pit_delay_us

    mov     ecx, 1000000
.wait_rst:
    test    dword [r14 + E1000_CTRL], E1000_CTRL_RST
    jz      .rst_ok
    pause
    dec     ecx
    jnz     .wait_rst
.rst_ok:
    mov     dword [r14 + E1000_IMC], 0xFFFFFFFF
    mov     dword [r14 + E1000_IMS], 0
    mov     eax, [r14 + E1000_ICR]

    ; Link up, clear resets
    mov     eax, [r14 + E1000_CTRL]
    and     eax, 0x7FFFFF7F
    or      eax, (E1000_CTRL_SLU | E1000_CTRL_ASDE)
    mov     [r14 + E1000_CTRL], eax
    mov     edi, 2000
    call    pit_delay_us

    ; Resolve MAC: post-reset RAL/RAH, pre-reset save, NVM/EEPROM, then a fallback.
    mov     eax, [r14 + E1000_RAL0]
    mov     [rel net_mac], eax
    mov     eax, [r14 + E1000_RAH0]
    mov     [rel net_mac + 4], ax
    lea     rdi, [rel net_mac]
    call    net_mac_valid
    test    eax, eax
    jnz     .mac_done

    lea     rdi, [rel net_mac_presave]
    call    net_mac_valid
    test    eax, eax
    jz      .mac_eeprom
    mov     eax, [rel net_mac_presave]
    mov     [rel net_mac], eax
    mov     eax, [rel net_mac_presave + 4]
    mov     [rel net_mac + 4], ax
    jmp     .mac_done

.mac_eeprom:
    call    net_mac_from_eeprom
    test    eax, eax
    jnz     .mac_done
    mov     dword [rel net_mac], 0x12005452
    mov     word [rel net_mac + 4], 0x5634
.mac_done:
    mov     eax, [rel net_mac]
    mov     [r14 + E1000_RAL0], eax
    mov     eax, [rel net_mac + 4]
    and     eax, 0xFFFF
    or      eax, 0x80000000
    mov     [r14 + E1000_RAH0], eax

    ; Clear multicast table
    xor     ecx, ecx
.clr_mta:
    mov     dword [r14 + E1000_MTA + rcx * 4], 0
    inc     ecx
    cmp     ecx, 128
    jb      .clr_mta

    ; RX ring
    lea     r12, [rel net_rx_ring]
    lea     r13, [rel net_rx_bufs]
    xor     ecx, ecx
.init_rx:
    mov     [r12], r13
    mov     qword [r12 + 8], 0
    add     r12, 16
    add     r13, PKT_BUF_STRIDE
    inc     ecx
    cmp     ecx, RX_DESC_CNT
    jb      .init_rx
    sfence
    lea     rax, [rel net_rx_ring]
    mov     [r14 + E1000_RDBAL], eax
    mov     rdx, rax
    shr     rdx, 32
    mov     [r14 + E1000_RDBAH], edx
    mov     dword [r14 + E1000_RDLEN], RX_DESC_CNT * 16
    mov     dword [r14 + E1000_RDH], 0
    mov     dword [r14 + E1000_RDT], RX_DESC_CNT - 1
    mov     dword [rel net_rx_cur], 0

    ; TX ring
    lea     r12, [rel net_tx_ring]
    lea     r13, [rel net_tx_bufs]
    xor     ecx, ecx
.init_tx:
    mov     [r12], r13
    mov     qword [r12 + 8], 0
    mov     byte [r12 + 12], E1000_DESC_DD
    add     r12, 16
    add     r13, PKT_BUF_STRIDE
    inc     ecx
    cmp     ecx, TX_DESC_CNT
    jb      .init_tx
    sfence
    lea     rax, [rel net_tx_ring]
    mov     [r14 + E1000_TDBAL], eax
    mov     rdx, rax
    shr     rdx, 32
    mov     [r14 + E1000_TDBAH], edx
    mov     dword [r14 + E1000_TDLEN], TX_DESC_CNT * 16
    mov     dword [r14 + E1000_TDH], 0
    mov     dword [r14 + E1000_TDT], 0
    mov     dword [rel net_tx_cur], 0
    mov     dword [r14 + E1000_TIPG], E1000_TIPG_VAL
    mov     dword [r14 + E1000_TCTL], E1000_TCTL_VAL

    ; Enable RX last
    mov     dword [r14 + E1000_RCTL], E1000_RCTL_VAL

    ; Wait for link (e1000e PHYs can take a second or two to come up)
    call    net_now_ms
    lea     r15, [rax + 3000]
.wait_link:
    mov     eax, [r14 + E1000_STATUS]
    test    eax, E1000_STATUS_LU
    jnz     .link_up
    call    net_now_ms
    cmp     rax, r15
    jae     .link_down
    mov     edi, 2000
    call    pit_delay_us
    jmp     .wait_link
.link_up:
    mov     byte [rel net_link_up], 1
    mov     ecx, eax
    and     ecx, E1000_STATUS_SPEED_MASK
    shr     ecx, E1000_STATUS_SPEED_SHIFT
    mov     edx, 10
    test    ecx, ecx
    jz      .sp_done
    mov     edx, 100
    cmp     ecx, 1
    je      .sp_done
    mov     edx, 1000
.sp_done:
    mov     [rel net_link_speed], edx
    xor     edx, edx
    test    eax, E1000_STATUS_FD
    setnz   dl
    mov     [rel net_link_fd], edx
    jmp     .link_done
.link_down:
    mov     byte [rel net_link_up], 0
    mov     dword [rel net_link_speed], 0
    mov     dword [rel net_link_fd], 0
    lea     rdi, [rel msg_net_nolink]
    call    console_write_cstr
.link_done:
    mov     eax, 1
    jmp     .done
.fail:
    xor     eax, eax
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; int net_nic_tx(rdi=frame, esi=len) -> eax 1/0
net_nic_tx:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    cmp     byte [rel net_ready], 0
    je      .fail
    cmp     esi, 14
    jb      .fail
    cmp     esi, 1518
    ja      .fail
    mov     r12, rdi
    mov     r13d, esi

    mov     ebx, [rel net_tx_cur]
    mov     eax, ebx
    shl     eax, 4
    lea     r14, [rel net_tx_ring]
    add     r14, rax

    mov     ecx, 200000
.wait_dd:
    test    byte [r14 + 12], E1000_DESC_DD
    jnz     .slot_ok
    pause
    dec     ecx
    jnz     .wait_dd
    jmp     .fail
.slot_ok:
    mov     eax, ebx
    shl     rax, 11
    lea     r15, [rel net_tx_bufs]
    add     r15, rax

    mov     rdi, r15
    mov     rsi, r12
    mov     ecx, r13d
    rep movsb
    cmp     r13d, 60
    jae     .no_pad
    mov     ecx, 60
    sub     ecx, r13d
    xor     al, al
    rep stosb
    mov     r13d, 60
.no_pad:
    mov     [r14], r15
    mov     [r14 + 8], r13w
    mov     byte [r14 + 10], 0
    mov     byte [r14 + 11], E1000_TXD_CMD
    mov     byte [r14 + 12], 0
    mov     byte [r14 + 13], 0
    mov     word [r14 + 14], 0
    sfence

    lea     eax, [ebx + 1]
    and     eax, TX_DESC_MASK
    mov     [rel net_tx_cur], eax
    mov     rdx, [rel net_bar0]
    mov     [rdx + E1000_TDT], eax

    mov     ecx, 200000
.wait_tx_dd:
    test    byte [r14 + 12], E1000_DESC_DD
    jnz     .ok
    pause
    dec     ecx
    jnz     .wait_tx_dd
.ok:
    mov     eax, 1
    jmp     .done
.fail:
    xor     eax, eax
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; int net_nic_rx(rdi=dst, esi=maxlen) -> eax len/0
net_nic_rx:
    cmp     byte [rel net_ready], 0
    je      .empty
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi
.again:
    mov     ebx, [rel net_rx_cur]
    mov     eax, ebx
    shl     eax, 4
    lea     r14, [rel net_rx_ring]
    add     r14, rax
    lfence
    movzx   eax, byte [r14 + 12]
    test    al, E1000_DESC_DD
    jz      .none
    movzx   r15d, word [r14 + 8]
    movzx   ecx, byte [r14 + 13]
    mov     r8d, eax
    xor     r9d, r9d
    test    r8b, E1000_RXD_EOP
    jz      .recycle
    test    ecx, ecx
    jnz     .recycle
    cmp     r15d, 14
    jb      .recycle
    cmp     r15d, 1522
    ja      .recycle
    cmp     r15d, r13d
    jbe     .copy_ok
    mov     r15d, r13d
.copy_ok:
    mov     rax, rbx
    shl     rax, 11
    lea     rsi, [rel net_rx_bufs]
    add     rsi, rax
    mov     rdi, r12
    mov     ecx, r15d
    rep movsb
    mov     r9d, r15d
.recycle:
    mov     qword [r14 + 8], 0
    sfence
    mov     r11, [rel net_bar0]
    mov     [r11 + E1000_RDT], ebx
    lea     eax, [ebx + 1]
    and     eax, RX_DESC_MASK
    mov     [rel net_rx_cur], eax
    test    r9d, r9d
    jz      .again
    mov     eax, r9d
    jmp     .done
.none:
    xor     eax, eax
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.empty:
    xor     eax, eax
    ret

; ============================================================================
; ARP
; ============================================================================

; uint8 *net_arp_lookup(rdi=ip) -> rax = mac or 0
net_arp_lookup:
    push    rbx
    push    r12
    mov     eax, [rdi]
    lea     rbx, [rel net_arp_table]
    mov     r12d, 16
.lp:
    cmp     byte [rbx + 10], 1
    jne     .next
    cmp     dword [rbx], eax
    jne     .next
    lea     rax, [rbx + 4]
    pop     r12
    pop     rbx
    ret
.next:
    add     rbx, 12
    dec     r12d
    jnz     .lp
    xor     eax, eax
    pop     r12
    pop     rbx
    ret

; void net_arp_update(rdi=ip, rsi=mac)
net_arp_update:
    push    rbx
    push    r12
    push    r13
    mov     r12, rdi
    mov     r13, rsi
    mov     edx, [r12]
    lea     rbx, [rel net_arp_table]
    mov     ecx, 16
.lp:
    cmp     byte [rbx + 10], 1
    jne     .set
    cmp     dword [rbx], edx
    je      .set
    add     rbx, 12
    dec     ecx
    jnz     .lp
    lea     rbx, [rel net_arp_table]
.set:
    mov     [rbx], edx
    mov     eax, [r13]
    mov     [rbx + 4], eax
    mov     ax, [r13 + 4]
    mov     [rbx + 8], ax
    mov     byte [rbx + 10], 1
    pop     r13
    pop     r12
    pop     rbx
    ret

; void net_arp_request(rdi=target_ip)
net_arp_request:
    push    rbx
    push    r12
    mov     r12, rdi
    lea     rbx, [rel net_arp_tx]

    mov     dword [rbx], 0xFFFFFFFF
    mov     word [rbx + 4], 0xFFFF
    mov     eax, [rel net_mac]
    mov     [rbx + 6], eax
    mov     ax, [rel net_mac + 4]
    mov     [rbx + 10], ax
    mov     word [rbx + 12], 0x0608        ; 0x0806 BE

    mov     word [rbx + 14], 0x0100        ; htype 1
    mov     word [rbx + 16], 0x0008        ; ptype 0x0800
    mov     byte [rbx + 18], 6
    mov     byte [rbx + 19], 4
    mov     word [rbx + 20], 0x0100        ; opcode 1
    mov     eax, [rel net_mac]
    mov     [rbx + 22], eax
    mov     ax, [rel net_mac + 4]
    mov     [rbx + 26], ax
    mov     eax, [rel net_ip]
    mov     [rbx + 28], eax
    mov     dword [rbx + 32], 0
    mov     word [rbx + 36], 0
    mov     eax, [r12]
    mov     [rbx + 38], eax

    mov     rdi, rbx
    mov     esi, 42
    call    net_nic_tx
    pop     r12
    pop     rbx
    ret

; void net_arp_input(rdi=frame, esi=len)
net_arp_input:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi
    cmp     r13d, 42
    jb      .done
    lea     rbx, [r12 + 14]
    cmp     word [rbx], 0x0100             ; htype 1
    jne     .done
    cmp     word [rbx + 2], 0x0008         ; ptype 0x0800
    jne     .done
    cmp     byte [rbx + 4], 6
    jne     .done
    cmp     byte [rbx + 5], 4
    jne     .done

    ; Learn sender
    lea     rdi, [rbx + 14]
    lea     rsi, [rbx + 8]
    call    net_arp_update

    movzx   eax, word [rbx + 6]
    xchg    al, ah
    cmp     eax, 1                          ; request?
    jne     .done
    mov     eax, [rbx + 24]
    cmp     eax, [rel net_ip]
    jne     .done
    cmp     eax, 0
    je      .done

    ; Build reply in net_arp_tx
    lea     r14, [rel net_arp_tx]
    mov     eax, [rbx + 8]                  ; requester MAC
    mov     [r14], eax
    mov     ax, [rbx + 12]
    mov     [r14 + 4], ax
    mov     eax, [rel net_mac]
    mov     [r14 + 6], eax
    mov     ax, [rel net_mac + 4]
    mov     [r14 + 10], ax
    mov     word [r14 + 12], 0x0608
    mov     word [r14 + 14], 0x0100
    mov     word [r14 + 16], 0x0008
    mov     byte [r14 + 18], 6
    mov     byte [r14 + 19], 4
    mov     word [r14 + 20], 0x0200         ; opcode 2
    mov     eax, [rel net_mac]
    mov     [r14 + 22], eax
    mov     ax, [rel net_mac + 4]
    mov     [r14 + 26], ax
    mov     eax, [rel net_ip]
    mov     [r14 + 28], eax
    mov     eax, [rbx + 8]
    mov     [r14 + 32], eax
    mov     ax, [rbx + 12]
    mov     [r14 + 36], ax
    mov     eax, [rbx + 14]
    mov     [r14 + 38], eax
    mov     rdi, r14
    mov     esi, 42
    call    net_nic_tx
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; uint8 *net_arp_resolve(rdi=ip, rsi=timeout_ms) -> rax = mac or 0
net_arp_resolve:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13, rsi
    call    net_arp_lookup
    test    rax, rax
    jnz     .done
    call    net_now_ms
    lea     r14, [rax + r13]
    xor     r15, r15
.loop:
    call    net_poll_once
    mov     rdi, r12
    call    net_arp_lookup
    test    rax, rax
    jnz     .done
    call    net_now_ms
    cmp     rax, r14
    jae     .timeout
    cmp     rax, r15
    jb      .short
    mov     r15, rax
    add     r15, 500
    mov     rdi, r12
    call    net_arp_request
.short:
    mov     edi, 1000
    call    pit_delay_us
    jmp     .loop
.timeout:
    xor     eax, eax
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ============================================================================
; Ethernet / IPv4 / ICMP
; ============================================================================

; void net_eth_send(rdi=dst_mac, esi=ethertype, rdx=payload, ecx=payload_len)
net_eth_send:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi
    mov     r14, rdx
    mov     r15d, ecx

    lea     rbx, [rel net_tx_frame]
    mov     eax, [r12]
    mov     [rbx], eax
    mov     ax, [r12 + 4]
    mov     [rbx + 4], ax
    mov     eax, [rel net_mac]
    mov     [rbx + 6], eax
    mov     ax, [rel net_mac + 4]
    mov     [rbx + 10], ax
    mov     eax, r13d
    xchg    al, ah
    mov     [rbx + 12], ax

    lea     rdi, [rbx + 14]
    mov     rsi, r14
    mov     ecx, r15d
    rep movsb

    mov     esi, r15d
    add     esi, 14
    mov     rdi, rbx
    call    net_nic_tx
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void net_ip_send(rdi=dst_ip, esi=proto, rdx=payload, ecx=payload_len)
net_ip_send:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi
    mov     r14, rdx
    mov     r15d, ecx

    mov     eax, [r12]
    cmp     eax, 0xFFFFFFFF
    je      .bcast
    mov     edx, [rel net_mask]
    and     eax, edx
    mov     ecx, [rel net_ip]
    and     ecx, edx
    cmp     eax, ecx
    je      .onlink
    lea     rbx, [rel net_gw]
    jmp     .resolve
.onlink:
    mov     rbx, r12
    jmp     .resolve
.bcast:
    lea     rbx, [rel net_bcast_mac]
    jmp     .have_mac
.resolve:
    mov     rdi, rbx
    mov     esi, 2000
    call    net_arp_resolve
    test    rax, rax
    jz      .fail
    mov     rbx, rax
.have_mac:
    lea     rdi, [rel net_tx_frame]
    mov     eax, [rbx]
    mov     [rdi], eax
    mov     ax, [rbx + 4]
    mov     [rdi + 4], ax
    mov     eax, [rel net_mac]
    mov     [rdi + 6], eax
    mov     ax, [rel net_mac + 4]
    mov     [rdi + 10], ax
    mov     word [rdi + 12], 0x0008

    lea     rbx, [rdi + 14]
    mov     byte [rbx + 0], 0x45
    mov     byte [rbx + 1], 0
    mov     eax, r15d
    add     eax, 20
    mov     r8d, eax
    xchg    al, ah
    mov     [rbx + 2], ax
    mov     ax, [rel net_ip_id]
    inc     ax
    mov     [rel net_ip_id], ax
    xchg    al, ah
    mov     [rbx + 4], ax
    mov     word [rbx + 6], 0x0040
    mov     byte [rbx + 8], 64
    mov     byte [rbx + 9], r13b
    mov     word [rbx + 10], 0
    mov     eax, [rel net_ip]
    mov     [rbx + 12], eax
    mov     eax, [r12]
    mov     [rbx + 16], eax

    mov     rdi, rbx
    mov     esi, 20
    call    net_cksum
    xchg    al, ah
    mov     [rbx + 10], ax

    lea     rdi, [rbx + 20]
    mov     rsi, r14
    mov     ecx, r15d
    rep movsb

    lea     rdi, [rel net_tx_frame]
    mov     esi, r15d
    add     esi, 34
    call    net_nic_tx
    jmp     .done
.fail:
    xor     eax, eax
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void net_ip_input(rdi=frame, esi=len)
net_ip_input:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi
    cmp     r13d, 34
    jb      .done
    lea     rbx, [r12 + 14]
    movzx   eax, byte [rbx]
    cmp     al, 0x45
    jb      .done
    movzx   ecx, al
    and     ecx, 0x0F
    shl     ecx, 2
    cmp     ecx, 20
    jb      .done
    movzx   eax, word [rbx + 2]
    xchg    al, ah
    mov     r14d, eax
    cmp     r14d, 20
    jb      .done
    cmp     r14d, ecx
    jb      .done
    lea     eax, [r14d + 14]
    cmp     eax, r13d
    ja      .done

    mov     r15d, ecx
    mov     rdi, rbx
    mov     esi, ecx
    call    net_cksum
    test    eax, eax
    jnz     .done

    mov     eax, [rbx + 16]
    cmp     eax, [rel net_ip]
    je      .ours
    cmp     eax, 0xFFFFFFFF
    je      .ours
    test    eax, eax
    jz      .ours
    jmp     .done
.ours:
    lea     rdi, [rbx + 12]
    lea     rsi, [r12 + 6]
    call    net_arp_update

    movzx   eax, byte [rbx + 9]
    cmp     al, IP_UDP
    je      .udp
    cmp     al, IP_TCP
    je      .tcp
    cmp     al, IP_ICMP
    je      .icmp
    jmp     .done
.udp:
    lea     rdi, [rbx + r15]
    mov     esi, r14d
    sub     esi, r15d
    lea     rdx, [rbx + 12]
    call    net_udp_input
    jmp     .done
.tcp:
    lea     rdi, [rbx + r15]
    mov     esi, r14d
    sub     esi, r15d
    lea     rdx, [rbx + 12]
    call    net_tcp_input
    jmp     .done
.icmp:
    lea     rdi, [rbx + r15]
    mov     esi, r14d
    sub     esi, r15d
    lea     rdx, [rbx + 12]
    call    net_icmp_input
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void net_icmp_input(rdi=icmp, esi=len, rdx=src_ip)
net_icmp_input:
    push    rbx
    push    r12
    push    r13
    push    r14
    mov     r12, rdi
    mov     r13d, esi
    mov     r14, rdx
    cmp     r13d, 8
    jb      .done
    cmp     byte [r12], 8
    jne     .done
    cmp     byte [r12 + 1], 0
    jne     .done

    lea     rbx, [rel net_icmp_buf]
    mov     rdi, rbx
    mov     rsi, r12
    mov     ecx, r13d
    rep movsb
    mov     byte [rbx], 0
    mov     byte [rbx + 1], 0
    mov     word [rbx + 2], 0

    mov     rdi, rbx
    mov     esi, r13d
    call    net_cksum
    xchg    al, ah
    mov     [rbx + 2], ax

    mov     rdi, r14
    mov     esi, IP_ICMP
    mov     rdx, rbx
    mov     ecx, r13d
    call    net_ip_send
.done:
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ============================================================================
; UDP / DHCP
; ============================================================================

; void net_udp_send(rdi=dst_ip, esi=sport, edx=dport, rcx=payload, r8d=plen)
net_udp_send:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi
    mov     r14d, edx
    mov     r15, rcx
    mov     ebx, r8d

    lea     rdi, [rel net_udp_buf]
    mov     eax, r13d
    xchg    al, ah
    mov     [rdi], ax
    mov     eax, r14d
    xchg    al, ah
    mov     [rdi + 2], ax
    mov     eax, ebx
    add     eax, 8
    xchg    al, ah
    mov     [rdi + 4], ax
    mov     word [rdi + 6], 0

    lea     rdi, [rel net_udp_buf + 8]
    mov     rsi, r15
    mov     ecx, ebx
    rep movsb

    lea     rdi, [rel net_pseudo]
    mov     eax, [rel net_ip]
    mov     [rdi], eax
    mov     eax, [r12]
    mov     [rdi + 4], eax
    mov     byte [rdi + 8], 0
    mov     byte [rdi + 9], IP_UDP
    mov     eax, ebx
    add     eax, 8
    xchg    al, ah
    mov     [rdi + 10], ax

    call    net_sum_reset
    lea     rdi, [rel net_pseudo]
    mov     esi, 12
    call    net_sum_add
    lea     rdi, [rel net_udp_buf]
    mov     esi, ebx
    add     esi, 8
    call    net_sum_add
    call    net_sum_final
    test    eax, eax
    jnz     .ck
    mov     eax, 0xFFFF
.ck:
    xchg    al, ah
    mov     [rel net_udp_buf + 6], ax

    mov     rdi, r12
    mov     esi, IP_UDP
    lea     rdx, [rel net_udp_buf]
    mov     ecx, ebx
    add     ecx, 8
    call    net_ip_send
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void net_udp_input(rdi=udp, esi=len, rdx=src_ip)
net_udp_input:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi
    mov     r14, rdx
    cmp     r13d, 8
    jb      .done

    movzx   eax, word [r12 + 2]
    xchg    al, ah
    mov     r15d, eax
    movzx   eax, word [r12 + 4]
    xchg    al, ah
    mov     ecx, eax
    cmp     ecx, 8
    jb      .done
    cmp     ecx, r13d
    ja      .done

    cmp     r15d, DHCP_CLIENT
    je      .dhcp
    cmp     r15d, DNS_LOCAL_PORT
    je      .dns
    jmp     .done
.dhcp:
    lea     rdi, [r12 + 8]
    mov     esi, ecx
    sub     esi, 8
    call    net_dhcp_input
    jmp     .done
.dns:
    mov     eax, [r14]
    cmp     eax, [rel net_dns]
    jne     .done
    lea     rdi, [r12 + 8]
    mov     esi, ecx
    sub     esi, 8
    call    net_dns_input
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void net_dhcp_send(edi=msg_type)
net_dhcp_send:
    push    rbx
    push    r12
    push    r13
    mov     r12d, edi
    lea     rbx, [rel net_dhcp_buf]

    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, 300
    rep stosb

    mov     byte [rbx + 0], 1
    mov     byte [rbx + 1], 1
    mov     byte [rbx + 2], 6
    mov     byte [rbx + 3], 0
    mov     eax, [rel dhcp_xid]
    mov     [rbx + 4], eax
    mov     word [rbx + 8], 0             ; secs
    mov     word [rbx + 10], 0x0080       ; broadcast flag (BE 0x8000)
    mov     eax, [rel net_mac]
    mov     [rbx + 28], eax
    mov     ax, [rel net_mac + 4]
    mov     [rbx + 32], ax
    mov     dword [rbx + 236], 0x63538263   ; magic cookie

    lea     rdi, [rbx + 240]
    mov     byte [rdi + 0], 53
    mov     byte [rdi + 1], 1
    mov     al, r12b
    mov     [rdi + 2], al
    add     rdi, 3
    mov     byte [rdi + 0], 55
    mov     byte [rdi + 1], 3
    mov     byte [rdi + 2], 1
    mov     byte [rdi + 3], 3
    mov     byte [rdi + 4], 6
    add     rdi, 5
    cmp     r12d, 3
    jne     .no_req
    mov     byte [rdi + 0], 50
    mov     byte [rdi + 1], 4
    mov     eax, [rel dhcp_offered_ip]
    mov     [rdi + 2], eax
    add     rdi, 6
    mov     byte [rdi + 0], 54
    mov     byte [rdi + 1], 4
    mov     eax, [rel dhcp_server]
    mov     [rdi + 2], eax
    add     rdi, 6
.no_req:
    mov     byte [rdi], 255

    lea     rdi, [rel net_bcast_ip]
    mov     esi, DHCP_CLIENT
    mov     edx, DHCP_SERVER
    lea     rcx, [rel net_dhcp_buf]
    mov     r8d, 300
    call    net_udp_send
    pop     r13
    pop     r12
    pop     rbx
    ret

; void net_dhcp_input(rdi=data, esi=len)
net_dhcp_input:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi
    cmp     r13d, 240
    jb      .done
    cmp     byte [r12], 2
    jne     .done
    mov     eax, [r12 + 4]
    cmp     eax, [rel dhcp_xid]
    jne     .done
    cmp     dword [r12 + 236], 0x63538263
    jne     .done

    mov     byte [rel dhcp_msgtype], 0
    lea     rbx, [r12 + 240]
    mov     r13d, esi
    sub     r13d, 240
.opt_loop:
    cmp     r13d, 1
    jb      .opt_done
    movzx   r15d, byte [rbx]
    cmp     r15d, 255
    je      .opt_done
    cmp     r15d, 0
    je      .opt_pad
    inc     rbx
    dec     r13d
    cmp     r13d, 1
    jb      .opt_done
    movzx   r14d, byte [rbx]
    inc     rbx
    dec     r13d
    cmp     r14d, r13d
    ja      .opt_done

    cmp     r15d, 53
    je      .o53
    cmp     r15d, 1
    je      .o1
    cmp     r15d, 3
    je      .o3
    cmp     r15d, 6
    je      .o6
    cmp     r15d, 54
    je      .o54
    jmp     .opt_advance
.o53:
    cmp     r14d, 1
    jb      .opt_advance
    mov     al, [rbx]
    mov     [rel dhcp_msgtype], al
    jmp     .opt_advance
.o1:
    cmp     r14d, 4
    jb      .opt_advance
    mov     eax, [rbx]
    mov     [rel dhcp_offered_mask], eax
    jmp     .opt_advance
.o3:
    cmp     r14d, 4
    jb      .opt_advance
    mov     eax, [rbx]
    mov     [rel dhcp_offered_gw], eax
    jmp     .opt_advance
.o6:
    cmp     r14d, 4
    jb      .opt_advance
    mov     eax, [rbx]
    mov     [rel dhcp_offered_dns], eax
    jmp     .opt_advance
.o54:
    cmp     r14d, 4
    jb      .opt_advance
    mov     eax, [rbx]
    mov     [rel dhcp_server], eax
.opt_advance:
    add     rbx, r14
    sub     r13d, r14d
    jmp     .opt_loop
.opt_pad:
    inc     rbx
    dec     r13d
    jmp     .opt_loop
.opt_done:
    movzx   eax, byte [rel dhcp_msgtype]
    cmp     eax, 2
    je      .offer
    cmp     eax, 5
    je      .ack
    cmp     eax, 6
    je      .nak
    jmp     .done
.offer:
    cmp     byte [rel dhcp_state], 1
    jne     .done
    mov     eax, [r12 + 16]
    mov     [rel dhcp_offered_ip], eax
    mov     byte [rel dhcp_state], 2
    mov     edi, 3
    call    net_dhcp_send
    jmp     .done
.ack:
    cmp     byte [rel dhcp_state], 2
    jne     .done
    mov     eax, [r12 + 16]
    mov     [rel net_ip], eax
    mov     eax, [rel dhcp_offered_mask]
    test    eax, eax
    jnz     .m_ok
    mov     eax, 0x00FFFFFF
.m_ok:
    mov     [rel net_mask], eax
    mov     eax, [rel dhcp_offered_gw]
    test    eax, eax
    jnz     .g_ok
    mov     eax, 0x0202000A
.g_ok:
    mov     [rel net_gw], eax
    mov     eax, [rel dhcp_offered_dns]
    test    eax, eax
    jnz     .d_ok
    mov     eax, 0x0302000A
.d_ok:
    mov     [rel net_dns], eax
    mov     byte [rel dhcp_state], 3
    jmp     .done
.nak:
    mov     byte [rel dhcp_state], 1
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void net_dhcp_acquire(void) -> eax 1
net_dhcp_acquire:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    rdtsc
    mov     [rel dhcp_xid], eax
    mov     byte [rel dhcp_state], 1
    mov     dword [rel dhcp_offered_ip], 0
    mov     dword [rel dhcp_offered_mask], 0
    mov     dword [rel dhcp_offered_gw], 0
    mov     dword [rel dhcp_offered_dns], 0
    mov     dword [rel dhcp_server], 0
    xor     r12d, r12d
.attempt:
    cmp     r12d, 3
    jae     .fallback
    mov     edi, 1
    call    net_dhcp_send
    call    net_now_ms
    lea     r13, [rax + 1200]
.wait:
    call    net_poll_once
    cmp     byte [rel dhcp_state], 3
    je      .bound
    call    net_now_ms
    cmp     rax, r13
    jae     .next
    mov     edi, 1000
    call    pit_delay_us
    jmp     .wait
.next:
    inc     r12d
    jmp     .attempt
.fallback:
    mov     dword [rel net_ip], 0x0F02000A
    mov     dword [rel net_mask], 0x00FFFFFF
    mov     dword [rel net_gw], 0x0202000A
    mov     dword [rel net_dns], 0x0302000A
    lea     rdi, [rel msg_net_static]
    call    console_write_cstr
    mov     eax, 1
    jmp     .done
.bound:
    lea     rdi, [rel msg_net_dhcp_ok]
    call    console_write_cstr
    mov     eax, 1
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ============================================================================
; DNS
; ============================================================================

; void net_dns_skip_name(rdi=name) -> rax = next field
net_dns_skip_name:
    mov     rax, rdi
    mov     rcx, [rel net_dns_end]
.loop:
    cmp     rax, rcx
    jae     .done
    movzx   edx, byte [rax]
    test    dl, dl
    jz      .zero
    and     edx, 0xC0
    cmp     edx, 0xC0
    je      .ptr
    movzx   edx, byte [rax]
    inc     rax
    add     rax, rdx
    jmp     .loop
.ptr:
    add     rax, 2
    ret
.zero:
    inc     rax
.done:
    ret

; void net_dns_input(rdi=data, esi=len)
net_dns_input:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi
    cmp     r13d, 12
    jb      .done
    movzx   eax, word [r12]
    cmp     ax, [rel dns_id]
    jne     .done
    movzx   eax, word [r12 + 2]
    xchg    al, ah
    test    eax, 0x000F
    jnz     .done

    lea     rdi, [r12 + 4]
    call    net_get16be
    mov     r14d, eax
    lea     rdi, [r12 + 6]
    call    net_get16be
    mov     r15d, eax
    test    r15d, r15d
    jz      .done

    lea     rax, [r12 + r13]
    mov     [rel net_dns_end], rax
    lea     rbx, [r12 + 12]

.qloop:
    test    r14d, r14d
    jz      .answers
    mov     rdi, rbx
    call    net_dns_skip_name
    mov     rbx, rax
    add     rbx, 4
    dec     r14d
    jmp     .qloop

.answers:
    test    r15d, r15d
    jz      .done
    mov     rax, [rel net_dns_end]
    cmp     rbx, rax
    jae     .done
    mov     rdi, rbx
    call    net_dns_skip_name
    mov     rbx, rax
    movzx   eax, word [rbx]
    xchg    al, ah
    mov     r8d, eax
    add     rbx, 2
    movzx   eax, word [rbx]
    xchg    al, ah
    mov     r9d, eax
    add     rbx, 2
    add     rbx, 4
    movzx   eax, word [rbx]
    xchg    al, ah
    mov     edx, eax
    add     rbx, 2
    cmp     r8d, 1
    jne     .next
    cmp     r9d, 1
    jne     .next
    cmp     edx, 4
    jne     .next
    mov     eax, [rbx]
    mov     [rel dns_result], eax
    mov     byte [rel dns_ready], 1
    jmp     .done
.next:
    add     rbx, rdx
    dec     r15d
    jmp     .answers
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; int net_dns_resolve(rdi=host, rsi=out_ip4) -> eax 0/-1
net_dns_resolve:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13, rsi

    mov     rdi, r12
    mov     rsi, r13
    call    net_parse_ip
    test    eax, eax
    jnz     .ok

    lea     rdi, [rel net_dns_query]
    xor     eax, eax
    mov     ecx, 3
    rep stosd

    rdtsc
    mov     [rel dns_id], ax
    mov     [rel net_dns_query], ax
    mov     word [rel net_dns_query + 2], 0x0001
    mov     word [rel net_dns_query + 4], 0x0100

    lea     rdi, [rel net_dns_query + 12]
    mov     rsi, r12
.qname:
    mov     al, [rsi]
    test    al, al
    jz      .qname_end
    xor     ecx, ecx
    mov     rbx, rsi
.label_len:
    mov     al, [rbx]
    test    al, al
    jz      .label_done
    cmp     al, '.'
    je      .label_done
    inc     rbx
    inc     ecx
    cmp     ecx, 63
    ja      .fail
    jmp     .label_len
.label_done:
    test    ecx, ecx
    jz      .fail
    mov     [rdi], cl
    inc     rdi
    rep movsb
    cmp     byte [rsi], '.'
    jne     .qname_end
    inc     rsi
    jmp     .qname
.qname_end:
    mov     byte [rdi], 0
    inc     rdi
    mov     word [rdi], 0x0100
    mov     word [rdi + 2], 0x0100
    add     rdi, 4

    lea     rax, [rel net_dns_query]
    mov     rcx, rdi
    sub     rcx, rax
    mov     [rel net_dns_qlen], ecx

    mov     byte [rel dns_ready], 0
    mov     dword [rel dns_result], 0
    mov     eax, 1
    call    .send_query
    call    net_now_ms
    lea     r14, [rax + 4000]
    mov     r15, rax
.wait:
    call    net_poll_once
    cmp     byte [rel dns_ready], 0
    jne     .got
    call    net_now_ms
    cmp     rax, r14
    jae     .fail
    mov     rcx, rax
    sub     rcx, r15
    cmp     rcx, 1000
    jb      .short
    mov     r15, rax
    call    .send_query
.short:
    mov     edi, 1000
    call    pit_delay_us
    jmp     .wait
.got:
    mov     eax, [rel dns_result]
    mov     [r13], eax
.ok:
    xor     eax, eax
    jmp     .done
.fail:
    mov     eax, -1
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.send_query:
    lea     rdi, [rel net_dns]
    mov     esi, DNS_LOCAL_PORT
    mov     edx, 53
    lea     rcx, [rel net_dns_query]
    mov     r8d, [rel net_dns_qlen]
    call    net_udp_send
    ret

; ============================================================================
; TCP client
; ============================================================================

; void net_tcp_send_seg(edi=flags, esi=seq, edx=ack, rcx=payload, r8d=plen)
net_tcp_send_seg:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12d, edi
    mov     r13d, esi
    mov     r14d, edx
    mov     r15, rcx
    mov     ebx, r8d

    lea     rdi, [rel net_tcp_buf]
    movzx   eax, word [rel tcp_sport]
    xchg    al, ah
    mov     [rdi], ax
    movzx   eax, word [rel tcp_dport]
    xchg    al, ah
    mov     [rdi + 2], ax
    mov     eax, r13d
    bswap   eax
    mov     [rdi + 4], eax
    mov     eax, r14d
    bswap   eax
    mov     [rdi + 8], eax
    mov     byte [rdi + 12], 0x50
    mov     byte [rdi + 13], r12b
    mov     word [rdi + 14], 0xFFFF
    mov     word [rdi + 16], 0
    mov     word [rdi + 18], 0

    lea     rdi, [rel net_tcp_buf + 20]
    mov     rsi, r15
    mov     ecx, ebx
    rep movsb

    lea     rdi, [rel net_pseudo]
    mov     eax, [rel net_ip]
    mov     [rdi], eax
    mov     eax, [rel tcp_rip]
    mov     [rdi + 4], eax
    mov     byte [rdi + 8], 0
    mov     byte [rdi + 9], IP_TCP
    mov     eax, ebx
    add     eax, 20
    xchg    al, ah
    mov     [rdi + 10], ax

    call    net_sum_reset
    lea     rdi, [rel net_pseudo]
    mov     esi, 12
    call    net_sum_add
    lea     rdi, [rel net_tcp_buf]
    mov     esi, ebx
    add     esi, 20
    call    net_sum_add
    call    net_sum_final
    xchg    al, ah
    mov     [rel net_tcp_buf + 16], ax

    lea     rdi, [rel tcp_rip]
    mov     esi, IP_TCP
    lea     rdx, [rel net_tcp_buf]
    mov     ecx, ebx
    add     ecx, 20
    call    net_ip_send
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void net_tcp_input(rdi=tcp, esi=len, rdx=src_ip)
net_tcp_input:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi
    mov     r14, rdx
    cmp     r13d, 20
    jb      .done

    mov     eax, [r14]
    cmp     eax, [rel tcp_rip]
    jne     .done
    movzx   eax, word [r12]
    xchg    al, ah
    movzx   ecx, word [rel tcp_dport]
    cmp     eax, ecx
    jne     .done
    movzx   eax, word [r12 + 2]
    xchg    al, ah
    movzx   ecx, word [rel tcp_sport]
    cmp     eax, ecx
    jne     .done

    movzx   eax, byte [r12 + 12]
    shr     eax, 4
    shl     eax, 2
    cmp     eax, 20
    jb      .done
    cmp     eax, r13d
    ja      .done
    mov     r15d, eax

    movzx   ebx, byte [r12 + 13]
    mov     eax, [r12 + 4]
    bswap   eax
    mov     r8d, eax
    mov     eax, [r12 + 8]
    bswap   eax
    mov     r9d, eax

    test    bl, TF_RST
    jz      .no_rst
    mov     byte [rel tcp_state], 0
    mov     byte [rel tcp_done], 1
    jmp     .done
.no_rst:
    test    bl, TF_SYN
    jz      .no_syn
    cmp     byte [rel tcp_state], 1
    jne     .no_syn
    test    bl, TF_ACK
    jz      .done
    lea     eax, [r8d + 1]
    mov     [rel tcp_rcv_nxt], eax
    mov     [rel tcp_snd_una], r9d
    mov     byte [rel tcp_state], 2
    mov     edi, TF_ACK
    mov     esi, [rel tcp_snd_nxt]
    mov     edx, [rel tcp_rcv_nxt]
    xor     ecx, ecx
    xor     r8d, r8d
    call    net_tcp_send_seg
    jmp     .done
.no_syn:
    cmp     byte [rel tcp_state], 2
    jne     .done

    test    bl, TF_ACK
    jz      .no_ack
    cmp     r9d, [rel tcp_snd_una]
    jbe     .no_ack
    mov     [rel tcp_snd_una], r9d
.no_ack:
    mov     eax, r13d
    sub     eax, r15d
    mov     r13d, eax
    lea     r10, [r12 + r15]

    mov     eax, [rel tcp_rcv_nxt]
    cmp     r8d, eax
    je      .inorder
    ja      .outoforder
    mov     ecx, eax
    sub     ecx, r8d
    cmp     ecx, r13d
    jae     .drop
    add     r10, rcx
    sub     r13d, ecx
    jmp     .inorder_data
.inorder:
.inorder_data:
    test    r13d, r13d
    jz      .check_fin
    mov     rdi, r10
    mov     esi, r13d
    cmp     byte [rel tls_active], 0
    je      .plain_rx
    call    tls_rx_feed
    jmp     .rx_done
.plain_rx:
    call    net_http_rx
.rx_done:
    add     dword [rel tcp_rcv_nxt], r13d
    mov     edi, TF_ACK
    mov     esi, [rel tcp_snd_nxt]
    mov     edx, [rel tcp_rcv_nxt]
    xor     ecx, ecx
    xor     r8d, r8d
    call    net_tcp_send_seg
    jmp     .check_fin
.outoforder:
    mov     edi, TF_ACK
    mov     esi, [rel tcp_snd_nxt]
    mov     edx, [rel tcp_rcv_nxt]
    xor     ecx, ecx
    xor     r8d, r8d
    call    net_tcp_send_seg
    jmp     .done
.drop:
    jmp     .done
.check_fin:
    test    bl, TF_FIN
    jz      .done
    inc     dword [rel tcp_rcv_nxt]
    mov     edi, TF_ACK
    mov     esi, [rel tcp_snd_nxt]
    mov     edx, [rel tcp_rcv_nxt]
    xor     ecx, ecx
    xor     r8d, r8d
    call    net_tcp_send_seg
    mov     byte [rel tcp_state], 0
    mov     byte [rel tcp_done], 1
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; int net_tcp_connect(rdi=dst_ip, esi=dport) -> eax 0/-1
net_tcp_connect:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi

    mov     eax, [r12]
    mov     [rel tcp_rip], eax
    mov     word [rel tcp_dport], r13w
    rdtsc
    and     eax, 0x3FFF
    add     eax, 0xC000
    mov     [rel tcp_sport], ax

    rdtsc
    mov     [rel tcp_snd_nxt], eax
    mov     [rel tcp_snd_una], eax
    mov     dword [rel tcp_rcv_nxt], 0
    mov     byte [rel tcp_state], 1
    mov     byte [rel tcp_done], 0

    mov     edi, TF_SYN
    mov     esi, [rel tcp_snd_nxt]
    xor     edx, edx
    xor     ecx, ecx
    xor     r8d, r8d
    call    net_tcp_send_seg
    inc     dword [rel tcp_snd_nxt]

    call    net_now_ms
    lea     r14, [rax + 3000]
    mov     r15, rax
.wait:
    call    net_poll_once
    cmp     byte [rel tcp_state], 2
    je      .ok
    cmp     byte [rel tcp_state], 0
    je      .fail
    call    net_now_ms
    cmp     rax, r14
    jae     .fail
    mov     rcx, rax
    sub     rcx, r15
    cmp     rcx, 1000
    jb      .short
    mov     r15, rax
    mov     edi, TF_SYN
    mov     esi, [rel tcp_snd_nxt]
    dec     esi
    xor     edx, edx
    xor     ecx, ecx
    xor     r8d, r8d
    call    net_tcp_send_seg
.short:
    mov     edi, 1000
    call    pit_delay_us
    jmp     .wait
.ok:
    xor     eax, eax
    jmp     .done
.fail:
    mov     eax, -1
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; int net_tcp_send_data(rdi=data, esi=len) -> eax 0/-1
net_tcp_send_data:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi

    mov     edi, (TF_PSH | TF_ACK)
    mov     esi, [rel tcp_snd_nxt]
    mov     edx, [rel tcp_rcv_nxt]
    mov     rcx, r12
    mov     r8d, r13d
    call    net_tcp_send_seg
    mov     r14d, [rel tcp_snd_nxt]
    add     r14d, r13d
    mov     [rel tcp_snd_nxt], r14d

    call    net_now_ms
    lea     r15, [rax + 3000]
.wait:
    call    net_poll_once
    mov     eax, [rel tcp_snd_una]
    cmp     eax, r14d
    jae     .ok
    call    net_now_ms
    cmp     rax, r15
    jae     .fail
    mov     edi, 1000
    call    pit_delay_us
    jmp     .wait
.ok:
    xor     eax, eax
    jmp     .done
.fail:
    mov     eax, -1
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void net_tcp_close(void)
net_tcp_close:
    cmp     byte [rel tcp_state], 2
    jne     .done
    cmp     byte [rel tls_active], 0
    je      .no_tls
    call    tls_close
.no_tls:
    mov     edi, (TF_FIN | TF_ACK)
    mov     esi, [rel tcp_snd_nxt]
    mov     edx, [rel tcp_rcv_nxt]
    xor     ecx, ecx
    xor     r8d, r8d
    call    net_tcp_send_seg
    inc     dword [rel tcp_snd_nxt]
    mov     byte [rel tcp_state], 0
.done:
    ret

; ============================================================================
; HTTP client
; ============================================================================

; uint32 net_http_find_end(void) -> offset after CRLFCRLF or 0
net_http_find_end:
    push    rbx
    mov     ecx, [rel http_hdr_len]
    cmp     ecx, 4
    jb      .none
    lea     rbx, [rel net_http_hdr]
    xor     edx, edx
    mov     esi, ecx
    sub     esi, 4
.lp:
    cmp     edx, esi
    ja      .none
    cmp     byte [rbx + rdx], 13
    jne     .next
    cmp     byte [rbx + rdx + 1], 10
    jne     .next
    cmp     byte [rbx + rdx + 2], 13
    jne     .next
    cmp     byte [rbx + rdx + 3], 10
    jne     .next
    lea     eax, [edx + 4]
    pop     rbx
    ret
.next:
    inc     edx
    jmp     .lp
.none:
    xor     eax, eax
    pop     rbx
    ret

; void net_http_parse_status(void)
net_http_parse_status:
    push    rbx
    lea     rbx, [rel net_http_hdr]
    xor     ecx, ecx
.find_sp:
    cmp     byte [rbx + rcx], ' '
    je      .got
    inc     ecx
    cmp     ecx, 16
    jb      .find_sp
    pop     rbx
    ret
.got:
    inc     ecx
    movzx   eax, byte [rbx + rcx]
    sub     eax, '0'
    imul    eax, eax, 100
    movzx   edx, byte [rbx + rcx + 1]
    sub     edx, '0'
    imul    edx, edx, 10
    add     eax, edx
    movzx   edx, byte [rbx + rcx + 2]
    sub     edx, '0'
    add     eax, edx
    mov     [rel http_status], eax
    pop     rbx
    ret

; void net_http_body(rdi=ptr, esi=len)
net_http_body:
    push    rbx
    push    r12
    push    r13
    push    r14
    mov     r12, rdi
    mov     ebx, esi
    mov     eax, [rel http_status]
    cmp     eax, 200
    jb      .notok
    cmp     eax, 300
    jb      .ok
.notok:
    mov     byte [rel http_error], 1
.ok:
    ; A 3xx response is a redirect: keep the body out of the console and of
    ; any download buffer, but still count it so Content-Length completes.
    cmp     eax, 300
    jb      .store
    cmp     eax, 400
    jae     .store
    add     dword [rel http_body_len], ebx
    jmp     .after
.store:
    mov     r13, [rel http_capture_ptr]
    test    r13, r13
    jnz     .capture
    cmp     dword [rel http_capture_alloc], 0
    jne     .capture_alloc
    ; ---- print mode: never write more than 256 KiB ----
    mov     eax, 262144
    sub     eax, [rel http_body_len]
    jbe     .done
    cmp     ebx, eax
    jbe     .have_len
    mov     ebx, eax
.have_len:
    mov     rdi, r12
    mov     esi, ebx
    call    console_write
    add     dword [rel http_body_len], ebx
    jmp     .after

.capture_alloc:
    ; First body byte of an allocating download. Do not allocate for an error
    ; status (its body is never used): just count it so the response completes.
    cmp     byte [rel http_error], 0
    je      .alloc_ok_status
    add     dword [rel http_body_len], ebx
    jmp     .after
.alloc_ok_status:
    ; The headers are parsed by now, so Content-Length gives the exact size;
    ; without it there is no way to size the buffer and the download fails
    ; instead of guessing.
    mov     eax, [rel http_content_len]
    test    eax, eax
    jle     .alloc_nolen
    mov     edi, eax
    call    sys_mmap_anon
    cmp     rax, -1
    je      .alloc_oom
    mov     [rel http_capture_ptr], rax
    mov     r13, rax
    mov     eax, [rel http_content_len]
    mov     [rel http_capture_cap], rax
    jmp     .capture
.alloc_nolen:
    mov     dword [rel http_capture_err], -2
    add     dword [rel http_body_len], ebx
    jmp     .done
.alloc_oom:
    mov     dword [rel http_capture_err], -4
    add     dword [rel http_body_len], ebx
    jmp     .done

.capture:
    ; ---- capture mode: copy into the caller's buffer, honouring its capacity ----
    mov     rax, [rel http_capture_cap]
    sub     rax, [rel http_capture_len]
    jbe     .done                   ; buffer full: drop the remainder
    cmp     ebx, eax
    jbe     .cap_ok
    mov     ebx, eax
.cap_ok:
    mov     rdi, r13
    add     rdi, [rel http_capture_len]
    mov     rsi, r12
    mov     ecx, ebx
    rep movsb
    mov     eax, ebx
    add     [rel http_capture_len], rax
    add     dword [rel http_body_len], ebx

.after:
    call    net_now_ms
    mov     [rel http_last_ms], rax
    mov     eax, [rel http_content_len]
    test    eax, eax
    js      .done                   ; no Content-Length: wait for connection close
    cmp     [rel http_body_len], eax
    jb      .done
    mov     byte [rel http_done], 1
.done:
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; int net_http_clen(void) -> eax Content-Length value, or -1 if absent
net_http_clen:
    push    rbx
    push    r12
    push    r13
    push    r14
    lea     r12, [rel net_http_hdr]
    mov     r13d, [rel http_hdr_len]
    xor     r14d, r14d
.scan:
    mov     eax, r13d
    sub     eax, 17                 ; need "\ncontent-length:" + a digit
    cmp     eax, r14d
    jb      .none
    cmp     byte [r12 + r14], 10
    jne     .next
    lea     rbx, [r12 + r14 + 1]
    lea     rdi, [rel str_clen]
    mov     rsi, rbx
    mov     ecx, 15
.cmp:
    mov     al, [rsi]
    or      al, 0x20
    cmp     al, [rdi]
    jne     .next
    inc     rsi
    inc     rdi
    dec     ecx
    jnz     .cmp
    add     rbx, 15                 ; skip "content-length:"
.skip_ws:
    cmp     byte [rbx], ' '
    je      .adv
    cmp     byte [rbx], 9
    jne     .digits
.adv:
    inc     rbx
    jmp     .skip_ws
.digits:
    ; Parse up to 10 digits into rax. Values above 0x7fffffff (2 GiB - 1)
    ; are reported as absent (-1): dword callers would see them as negative.
    xor     eax, eax
    xor     ecx, ecx
.dlp:
    movzx   edx, byte [rbx]
    sub     edx, '0'
    cmp     edx, 9
    ja      .ddone
    imul    rax, rax, 10
    add     rax, rdx
    inc     rbx
    inc     ecx
    cmp     ecx, 10
    jb      .dlp
    movzx   edx, byte [rbx]         ; 11th digit: too large
    sub     edx, '0'
    cmp     edx, 9
    jbe     .none
.ddone:
    test    ecx, ecx
    jz      .none
    cmp     rax, 0x7fffffff
    ja      .none
    jmp     .out
.next:
    inc     r14d
    jmp     .scan
.none:
    mov     eax, -1
.out:
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; void net_http_rx(rdi=ptr, esi=len)
net_http_rx:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi
    cmp     byte [rel http_hdr_done], 0
    jne     .body

    mov     eax, [rel http_hdr_len]
    mov     ecx, HTTP_HDR_CAP
    sub     ecx, eax
    cmp     ecx, r13d
    jbe     .space_ok
    mov     ecx, r13d
.space_ok:
    lea     rdi, [rel net_http_hdr]
    add     rdi, rax
    mov     rsi, r12
    mov     r14d, ecx
    rep movsb
    add     [rel http_hdr_len], r14d

    call    net_http_find_end
    test    eax, eax
    jz      .hdr_more
    mov     r15d, eax                   ; body offset = bytes through CRLFCRLF
    call    net_http_parse_status       ; sets http_status; eax is NOT an offset
    call    net_http_clen
    mov     [rel http_content_len], eax
    mov     byte [rel http_hdr_done], 1
    test    eax, eax
    jnz     .clen_nonzero
    mov     byte [rel http_done], 1      ; Content-Length: 0 - no body follows
.clen_nonzero:
    call    net_now_ms                  ; headers count as progress for the idle timeout
    mov     [rel http_last_ms], rax
    mov     ecx, [rel http_hdr_len]
    sub     ecx, r15d
    jbe     .done                       ; no body (or bogus offset)
    lea     rdi, [rel net_http_hdr]
    add     rdi, r15
    mov     esi, ecx
    call    net_http_body
    jmp     .done
.hdr_more:
    cmp     dword [rel http_hdr_len], HTTP_HDR_CAP
    jb      .done
    mov     byte [rel http_error], 1
    mov     byte [rel http_done], 1
    jmp     .done
.body:
    mov     rdi, r12
    mov     esi, r13d
    call    net_http_body
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ============================================================================
; Ethernet RX dispatch + generic poll
; ============================================================================

; void net_eth_input(rdi=frame, esi=len)
net_eth_input:
    push    rbx
    push    r12
    push    r13
    mov     r12, rdi
    mov     r13d, esi
    cmp     r13d, 14
    jb      .done
    movzx   eax, word [r12 + 12]
    xchg    al, ah
    cmp     ax, ETH_ARP
    je      .arp
    cmp     ax, ETH_IP
    je      .ip
    jmp     .done
.arp:
    mov     rdi, r12
    mov     esi, r13d
    call    net_arp_input
    jmp     .done
.ip:
    mov     rdi, r12
    mov     esi, r13d
    call    net_ip_input
.done:
    pop     r13
    pop     r12
    pop     rbx
    ret

; int net_poll_once(void) -> eax 1 frame processed / 0
net_poll_once:
    push    rbx
    lea     rdi, [rel net_rx_frame]
    mov     esi, 2048
    call    net_nic_rx
    test    eax, eax
    jz      .none
    mov     ebx, eax
    lea     rdi, [rel net_rx_frame]
    mov     esi, ebx
    call    net_eth_input
    mov     eax, 1
    pop     rbx
    ret
.none:
    xor     eax, eax
    pop     rbx
    ret

; ============================================================================
; Public: init + fetch
; ============================================================================

; int net_init_e1000(void) -> eax 1 ready / 0 absent
net_init_e1000:
    cmp     byte [rel net_ready], 1
    je      .ok
    call    net_pci_find_e1000
    test    eax, eax
    jz      .fail
    mov     rdi, [rel net_bar0]
    mov     esi, 0x20000
    call    net_map_uc
    call    net_nic_init
    test    eax, eax
    jz      .fail
    mov     byte [rel net_ready], 1
    lea     rdi, [rel msg_net_online]
    call    console_write_cstr
.ok:
    mov     eax, 1
    ret
.fail:
    xor     eax, eax
    ret

; ----------------------------------------------------------------------------
; int net_http_location(void) -> eax 1 when a usable Location header exists
; Copies the target into http_location. Absolute URLs are used verbatim;
; a site-relative path is expanded with the current scheme and host.
; ----------------------------------------------------------------------------
net_http_location:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    mov     r13d, [rel http_hdr_len]
    lea     r12, [rel net_http_hdr]
    xor     r14d, r14d
.scan:
    mov     eax, r13d
    sub     eax, 10                 ; need "\nlocation:" plus a value byte
    cmp     eax, r14d
    jb      .none
    cmp     byte [r12 + r14], 10
    jne     .next
    lea     rbx, [r12 + r14 + 1]
    lea     rdi, [rel str_location]
    mov     rsi, rbx
    mov     ecx, 9
.cmp:
    mov     al, [rsi]
    or      al, 0x20
    cmp     al, [rdi]
    jne     .next
    inc     rsi
    inc     rdi
    dec     ecx
    jnz     .cmp
    add     rbx, 9
.skip_ws:
    cmp     byte [rbx], ' '
    je      .ws
    cmp     byte [rbx], 9
    jne     .value
.ws:
    inc     rbx
    jmp     .skip_ws
.value:
    lea     rdi, [rel http_location]
    cmp     byte [rbx], '/'
    je      .relative
    mov     eax, [rbx]
    cmp     eax, 0x70747468         ; "http"
    jne     .none
    mov     al, [rbx + 4]
    cmp     al, ':'
    je      .copy
    cmp     al, 's'
    jne     .none
    cmp     byte [rbx + 5], ':'
    jne     .none
    jmp     .copy
.relative:
    lea     rsi, [rel str_http]
    cmp     byte [rel net_https], 0
    je      .rel_scheme
    lea     rsi, [rel str_https]
.rel_scheme:
    call    net_copyz
    mov     rdi, rax
    lea     rsi, [rel net_url_host]
    call    net_copyz
    mov     rdi, rax
    movzx   eax, word [rel net_url_port]
    cmp     eax, 80
    je      .copy
    cmp     eax, 443
    jne     .none                   ; relative target on a custom port: give up
.copy:
    ; Bound the whole destination: the site-relative branch has already
    ; written "scheme://host" at http_location, so start counting from there.
    mov     rcx, rdi
    lea     rax, [rel http_location]
    sub     rcx, rax
.copy_loop:
    mov     al, [rbx]
    test    al, al
    jz      .copy_done
    cmp     al, 13
    je      .copy_done
    cmp     al, 10
    je      .copy_done
    cmp     ecx, HTTP_LOC_CAP - 1
    jae     .none
    mov     [rdi], al
    inc     rdi
    inc     rbx
    inc     ecx
    jmp     .copy_loop
.copy_done:
    mov     byte [rdi], 0
    test    ecx, ecx
    jz      .none
    mov     eax, 1
    jmp     .out
.next:
    inc     r14d
    jmp     .scan
.none:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; int net_fetch(const char *url) -> eax 0 ok / -1 error
net_fetch:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    mov     r12, rdi
    mov     dword [rel http_redir_n], 0
.parse_url:
    mov     byte [rel net_https], 0
    mov     byte [rel tls_active], 0

    cmp     dword [r12], 0x70747468        ; "http"
    jne     .err_url
    cmp     byte [r12 + 4], 's'
    jne     .scheme_http
    mov     byte [rel net_https], 1
    cmp     byte [r12 + 5], ':'
    jne     .err_url
    cmp     word [r12 + 6], 0x2F2F        ; "//"
    jne     .err_url
    add     r12, 8
    jmp     .scheme_done
.scheme_http:
    cmp     word [r12 + 5], 0x2F2F        ; "//"
    jne     .err_url
    add     r12, 7
.scheme_done:

    mov     r13, r12
    xor     ecx, ecx
.host_scan:
    mov     al, [r12 + rcx]
    test    al, al
    jz      .host_end
    cmp     al, ':'
    je      .host_end
    cmp     al, '/'
    je      .host_end
    inc     ecx
    cmp     ecx, 127
    jbe     .host_scan
    jmp     .err_url
.host_end:
    mov     r14d, ecx
    lea     rdi, [rel net_url_host]
    mov     rsi, r13
    rep movsb
    mov     byte [rdi], 0
    add     r13, r14

    mov     word [rel net_url_port], 80
    cmp     byte [rel net_https], 0
    je      .port_default_done
    mov     word [rel net_url_port], 443
.port_default_done:
    mov     al, [r13]
    cmp     al, ':'
    je      .port
    cmp     al, '/'
    je      .path
    mov     byte [rel net_url_path], '/'
    mov     byte [rel net_url_path + 1], 0
    jmp     .parsed
.port:
    inc     r13
    xor     eax, eax
    xor     ecx, ecx
.port_digit:
    movzx   edx, byte [r13]
    cmp     dl, '0'
    jb      .port_done
    cmp     dl, '9'
    ja      .port_done
    imul    eax, eax, 10
    sub     edx, '0'
    add     eax, edx
    inc     r13
    inc     ecx
    cmp     ecx, 5
    jb      .port_digit
.port_done:
    test    ecx, ecx
    jz      .err_url
    mov     [rel net_url_port], ax
    cmp     byte [r13], '/'
    je      .path
    mov     byte [rel net_url_path], '/'
    mov     byte [rel net_url_path + 1], 0
    jmp     .parsed
.path:
    lea     rdi, [rel net_url_path]
    xor     ecx, ecx
.path_loop:
    mov     al, [r13]
    test    al, al
    jz      .path_done
    mov     [rdi + rcx], al
    inc     ecx
    inc     r13
    cmp     ecx, HTTP_PATH_CAP - 1
    jb      .path_loop
    cmp     byte [r13], 0
    jne     .err_url
.path_done:
    mov     byte [rdi + rcx], 0

.parsed:
    call    net_init_e1000
    test    eax, eax
    jz      .err_nic

    cmp     dword [rel net_ip], 0
    jne     .have_ip
    call    net_dhcp_acquire
.have_ip:
    lea     rdi, [rel net_url_host]
    lea     rsi, [rel net_dest_ip]
    call    net_dns_resolve
    test    eax, eax
    js      .err_dns

    lea     rdi, [rel net_dest_ip]
    mov     esi, [rel net_url_port]
    call    net_tcp_connect
    test    eax, eax
    js      .err_conn
    lea     rdi, [rel msg_net_conn]
    call    console_write_cstr

    mov     byte [rel http_hdr_done], 0
    mov     dword [rel http_hdr_len], 0
    mov     dword [rel http_status], 0
    mov     dword [rel http_body_len], 0
    mov     dword [rel http_content_len], -1
    mov     byte [rel http_error], 0
    mov     byte [rel http_done], 0

    cmp     byte [rel net_https], 0
    je      .no_tls_hs
    lea     rdi, [rel net_url_host]
    call    tls_connect
    test    eax, eax
    js      .err_tls
.no_tls_hs:

    lea     rdi, [rel net_http_req]
    lea     rsi, [rel str_get]
    call    net_copyz
    lea     rsi, [rel net_url_path]
    call    net_copyz
    lea     rsi, [rel str_http10]
    call    net_copyz
    lea     rsi, [rel str_host]
    call    net_copyz
    lea     rsi, [rel net_url_host]
    call    net_copyz
    lea     rsi, [rel str_crlf]
    call    net_copyz
    lea     rsi, [rel str_useragent]
    call    net_copyz
    lea     rsi, [rel str_accept]
    call    net_copyz
    lea     rsi, [rel str_connection]
    call    net_copyz
    lea     rsi, [rel str_crlf]
    call    net_copyz

    lea     rax, [rel net_http_req]
    mov     rcx, rdi
    sub     rcx, rax
    mov     r15d, ecx

    lea     rdi, [rel net_http_req]
    mov     esi, r15d
    cmp     byte [rel net_https], 0
    je      .send_plain_req
    call    tls_write
    jmp     .sent_req
.send_plain_req:
    call    net_tcp_send_data
.sent_req:
    test    eax, eax
    js      .err_send

    call    net_now_ms
    mov     [rel http_last_ms], rax
    ; Drain every queued RX frame before sleeping: one 1 ms sleep per packet
    ; would cap a large download at ~1.4 MB/s.
.wait_resp:
    call    net_poll_once
    test    eax, eax
    jz      .resp_idle
    cmp     byte [rel tcp_done], 0
    jne     .resp_done
    cmp     byte [rel http_done], 0
    jne     .resp_done
    jmp     .wait_resp
.resp_idle:
    cmp     byte [rel tcp_done], 0
    jne     .resp_done
    cmp     byte [rel http_done], 0
    jne     .resp_done
    call    net_now_ms
    mov     rcx, [rel http_last_ms]
    ; Idle limits: 2 s once an unknown-length body is flowing, 20 s while
    ; waiting for headers or for progress on a Content-Length response (a
    ; large download can legitimately take minutes).
    cmp     dword [rel http_content_len], 0
    jge     .idle_20
    cmp     dword [rel http_body_len], 0
    je      .idle_20
    add     rcx, 2000
    cmp     rax, rcx
    jae     .resp_done
    jmp     .idle_sleep
.idle_20:
    add     rcx, 20000
    cmp     rax, rcx
    jae     .timeout
.idle_sleep:
    mov     edi, 1000
    call    pit_delay_us
    jmp     .wait_resp
.resp_done:
    mov     ecx, 8
.drain:
    call    net_poll_once
    dec     ecx
    jnz     .drain
    call    net_tcp_close
    mov     edi, 10
    call    console_putc

    lea     rdi, [rel msg_net_http]
    call    console_write_cstr
    mov     edi, 1
    mov     esi, [rel http_status]
    call    write_u64
    lea     rdi, [rel str_comma]
    call    console_write_cstr
    mov     edi, 1
    mov     esi, [rel http_body_len]
    call    write_u64
    lea     rdi, [rel msg_net_bytes]
    call    console_write_cstr

    ; Follow 301/302/303/307/308 redirects (GitHub release URLs point at a
    ; signed CDN object). Bounded to avoid redirect loops.
    mov     eax, [rel http_status]
    cmp     eax, 300
    jb      .no_redir
    cmp     eax, 400
    jae     .no_redir
    cmp     dword [rel http_redir_n], 4
    jae     .err_http
    call    net_http_location
    test    eax, eax
    jz      .err_http
    inc     dword [rel http_redir_n]
    lea     r12, [rel http_location]
    lea     rdi, [rel msg_net_redir]
    call    console_write_cstr
    mov     rdi, r12
    call    console_write_cstr
    mov     edi, 10
    call    console_putc
    jmp     .parse_url
.no_redir:

    cmp     byte [rel http_error], 0
    jne     .err_http
    cmp     dword [rel http_body_len], 0
    je      .err_http
    xor     eax, eax
    jmp     .done

.timeout:
    lea     rdi, [rel msg_net_err_timeout]
    call    console_write_cstr
    mov     eax, -1
    jmp     .done
.err_url:
    lea     rdi, [rel msg_net_err_url]
    call    console_write_cstr
    mov     eax, -1
    jmp     .done
.err_tls:
    lea     rdi, [rel msg_net_err_tls]
    call    console_write_cstr
    mov     eax, -1
    jmp     .done
.err_nic:
    lea     rdi, [rel msg_net_err_nic]
    call    console_write_cstr
    mov     eax, -1
    jmp     .done
.err_dns:
    lea     rdi, [rel msg_net_err_dns]
    call    console_write_cstr
    mov     eax, -1
    jmp     .done
.err_conn:
    lea     rdi, [rel msg_net_err_conn]
    call    console_write_cstr
    mov     eax, -1
    jmp     .done
.err_send:
    lea     rdi, [rel msg_net_err_send]
    call    console_write_cstr
    mov     eax, -1
    jmp     .done
.err_http:
    lea     rdi, [rel msg_net_err_http]
    call    console_write_cstr
    mov     eax, -1
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ----------------------------------------------------------------------------
; int net_download(rdi=url, rsi=buf, rdx=cap) -> bytes written, or negative
; Like net_fetch, but streams the response body into buf (no console echo).
; The returned count is exact for responses that fit in cap; a full buffer is
; reported as cap (the bytes past it are dropped).
; ----------------------------------------------------------------------------
net_download:
    push    rbx
    push    r12
    push    r13
    push    r14
    mov     r12, rsi
    mov     r13, rdx
    mov     qword [rel http_capture_len], 0
    mov     [rel http_capture_cap], rdx
    mov     [rel http_capture_ptr], rsi
    call    net_fetch
    mov     r14d, eax
    mov     qword [rel http_capture_ptr], 0
    mov     qword [rel http_capture_cap], 0
    test    r14d, r14d
    js      .err
    mov     eax, [rel http_capture_len]
    jmp     .out
.err:
    mov     eax, r14d
.out:
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; ----------------------------------------------------------------------------
; void *net_download_alloc(rdi=url, rsi=&len) -> buffer, or negative
; Like net_download, but sizes the buffer from the response Content-Length and
; allocates it from the bare-metal bump arena. The returned buffer stays
; allocated for the lifetime of the kernel (sys_munmap is a no-op).
;   -2  no Content-Length (size unknown)
;   -3  short or over-long body (received != Content-Length)
;   -4  allocation failed
;   other negatives are net_fetch transport errors.
; On success *len is the exact body length.
; ----------------------------------------------------------------------------
net_download_alloc:
    push    rbx
    push    r12
    push    r13
    mov     r12, rsi
    mov     qword [r12], 0
    mov     dword [rel http_capture_err], 0
    mov     dword [rel http_capture_alloc], 1
    mov     qword [rel http_capture_ptr], 0
    mov     qword [rel http_capture_cap], 0
    mov     qword [rel http_capture_len], 0
    call    net_fetch
    mov     r13d, eax
    mov     dword [rel http_capture_alloc], 0
    mov     rbx, [rel http_capture_ptr]
    mov     qword [rel http_capture_ptr], 0
    mov     qword [rel http_capture_cap], 0
    test    r13d, r13d
    js      .fail_fetch
    mov     eax, [rel http_capture_err]
    test    eax, eax
    jnz     .fail_err
    test    rbx, rbx
    jz      .fail_short
    mov     rax, [rel http_capture_len]
    mov     ecx, [rel http_content_len]
    cmp     rax, rcx
    jne     .fail_short
    cmp     eax, [rel http_body_len]
    jne     .fail_short
    mov     [r12], rax
    mov     rax, rbx
    jmp     .out
.fail_err:
    movsxd  rax, eax                    ; sign-extend for the 64-bit caller
    jmp     .out
.fail_fetch:
    movsxd  rax, r13d
    jmp     .out
.fail_short:
    mov     rax, -3
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; ============================================================================
; /net diagnostics
; ============================================================================

; void net_put_hex8(edi=value)
net_put_hex8:
    push    rbx
    push    r12
    mov     ebx, edi
    mov     r12d, 4
.lp:
    mov     ecx, r12d
    mov     eax, ebx
    shr     eax, cl
    and     eax, 0x0F
    cmp     eax, 10
    jb      .dig
    add     eax, 'a' - 10
    jmp     .emit
.dig:
    add     eax, '0'
.emit:
    mov     edi, eax
    call    console_putc
    sub     r12d, 4
    jns     .lp
    pop     r12
    pop     rbx
    ret

; void net_put_hex16(edi=value)
net_put_hex16:
    push    rbx
    push    r12
    mov     ebx, edi
    mov     r12d, 12
.lp:
    mov     ecx, r12d
    mov     eax, ebx
    shr     eax, cl
    and     eax, 0x0F
    cmp     eax, 10
    jb      .dig
    add     eax, 'a' - 10
    jmp     .emit
.dig:
    add     eax, '0'
.emit:
    mov     edi, eax
    call    console_putc
    sub     r12d, 4
    jns     .lp
    pop     r12
    pop     rbx
    ret

; void net_put_ip(rdi=4-byte address)
net_put_ip:
    push    rbx
    push    r12
    mov     r12, rdi
    xor     ebx, ebx
.lp:
    movzx   esi, byte [r12 + rbx]
    mov     edi, 1
    call    write_u64
    inc     ebx
    cmp     ebx, 4
    jae     .done
    mov     edi, '.'
    call    console_putc
    jmp     .lp
.done:
    pop     r12
    pop     rbx
    ret

; void net_print_info(void)
net_print_info:
    push    rbx
    push    r12
    push    r13
    call    net_init_e1000
    test    eax, eax
    jz      .done

    ; Bring up IPv4 on demand so /net shows a usable configuration.
    cmp     byte [rel net_link_up], 0
    je      .no_dhcp
    cmp     dword [rel net_ip], 0
    jne     .no_dhcp
    call    net_dhcp_acquire
.no_dhcp:

    lea     rdi, [rel msg_net_info]
    call    console_write_cstr
    mov     edi, [rel net_pci_id]
    call    net_put_hex16

    cmp     byte [rel net_link_up], 0
    je      .no_link
    lea     rdi, [rel msg_net_link]
    call    console_write_cstr
    mov     edi, 1
    mov     esi, [rel net_link_speed]
    call    write_u64
    lea     rdi, [rel msg_net_mb]
    call    console_write_cstr
    cmp     dword [rel net_link_fd], 0
    je      .half
    lea     rdi, [rel msg_net_fd]
    call    console_write_cstr
    jmp     .link_done
.half:
    lea     rdi, [rel msg_net_hd]
    call    console_write_cstr
    jmp     .link_done
.no_link:
    lea     rdi, [rel msg_net_nolink]
    call    console_write_cstr
.link_done:

    lea     rdi, [rel msg_net_mac]
    call    console_write_cstr
    lea     r13, [rel net_mac]
    xor     ebx, ebx
.mac_loop:
    movzx   edi, byte [r13 + rbx]
    call    net_put_hex8
    inc     ebx
    cmp     ebx, 6
    jae     .mac_done
    mov     edi, ':'
    call    console_putc
    jmp     .mac_loop
.mac_done:
    mov     edi, 10
    call    console_putc

    lea     rdi, [rel msg_net_ipv4]
    call    console_write_cstr
    lea     rdi, [rel net_ip]
    call    net_put_ip
    lea     rdi, [rel msg_net_slash]
    call    console_write_cstr
    mov     eax, [rel net_mask]
    xor     ecx, ecx
    mov     edx, 32
.pc:
    test    eax, 1
    jz      .pc_next
    inc     ecx
.pc_next:
    shr     eax, 1
    dec     edx
    jnz     .pc
    mov     ebx, ecx
    mov     edi, 1
    mov     rsi, rbx
    call    write_u64
    lea     rdi, [rel msg_net_gw]
    call    console_write_cstr
    lea     rdi, [rel net_gw]
    call    net_put_ip
    lea     rdi, [rel msg_net_dns]
    call    console_write_cstr
    lea     rdi, [rel net_dns]
    call    net_put_ip
    mov     edi, 10
    call    console_putc

.done:
    pop     r13
    pop     r12
    pop     rbx
    ret
