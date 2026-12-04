#!/usr/bin/env bash
# ============================================================================
# scripts/install.sh — Install the asm-llm OS onto an internal disk so the
# machine boots it directly, with no USB stick and no CD.
#
# The kernel itself is a strictly read-only boot appliance: it runs entirely
# from RAM and never writes to any disk (see 02-baremetal-os/README.md).
# "Installing" therefore means copying the boot files (GRUB + kernel ELF +
# model .asmbin) onto the target disk's EFI System Partition and registering
# a firmware boot entry — exactly the layout mkiso.sh puts on the ISO, just
# on persistent storage instead of optical media.
#
# Usage:
#   sudo scripts/install.sh <kernel.elf> <model.asmbin> <target-disk> [cmdline]
#
# Examples:
#   sudo scripts/install.sh build/asm-llm-os.elf models/qwen3-0.6b-q8_0.asmbin /dev/sda
#   DISK_GB=500 sudo scripts/install.sh ... /dev/nvme0n1        # smaller partition
#   ESP=/dev/nvme0n1p1 sudo scripts/install.sh ... /dev/nvme0n1 # reuse existing ESP
#   KEEP_DATA=1 sudo scripts/install.sh ... /dev/sda            # append to GPT, keep
#                                                               # existing partitions
#
# Notes:
#   - Default mode REPLACES the GPT table on <target-disk>. Everything on that
#     disk is destroyed. Other disks are never touched.
#   - Requires UEFI firmware (the install target boots via GRUB EFI; BIOS/MBR
#     targets are refused). Tools: sgdisk or fdisk, mkfs.vfat (dosfstools),
#     grub-install (grub-efi-amd64-bin), efibootmgr, mcopy (mtools) or mount.
#   - The model must fit in RAM at boot (Multiboot 1 modules load into low
#     memory); for multi-GiB models use the native UEFI loader path instead:
#     write scripts/mkuefi_img.py's disk image to the target disk with dd.
# ============================================================================
set -euo pipefail

KERNEL="${1:?usage: install.sh <kernel.elf> <model.asmbin> <target-disk> [cmdline]}"
MODEL="${2:?missing model .asmbin}"
DISK="${3:?missing target disk (e.g. /dev/sda)}"
CMDLINE="${4:-}"

[[ -f "$KERNEL" ]] || { echo "error: kernel not found: $KERNEL" >&2; exit 1; }
[[ -f "$MODEL"  ]] || { echo "error: model not found: $MODEL" >&2; exit 1; }
[[ -b "$DISK"   ]] || { echo "error: not a block device: $DISK" >&2; exit 1; }
[[ $EUID -eq 0    ]] || { echo "error: must run as root (sudo)" >&2; exit 1; }
[[ -d /sys/firmware/efi ]] || { echo "error: booted in BIOS/Legacy mode; install requires a UEFI system" >&2; exit 1; }
[[ "$(lsblk -dnro TYPE "$DISK" 2>/dev/null || true)" == "disk" ]] || { echo "error: $DISK is not a whole disk" >&2; exit 1; }

for t in grub-install efibootmgr mkfs.vfat; do
    command -v "$t" >/dev/null 2>&1 || { echo "error: missing tool: $t (install grub-efi-amd64-bin dosfstools efibootmgr)" >&2; exit 1; }
done

# --- locate the ESP partition device for $DISK --------------------------------
find_esp() {
    local p cands=""
    shopt -s nullglob
    for p in "$DISK"[0-9] "$DISK"[0-9][0-9] "$DISK"p[0-9] "$DISK"p[0-9][0-9]; do
        [[ -b "$p" ]] && cands+="$p"$'\n'
    done
    shopt -u nullglob
    for p in $cands; do
        if lsblk -no PARTTYPE "$p" 2>/dev/null | tr -d ' \n' | grep -qi 'c12a7328\|ef00'; then
            echo "$p"; return 0
        fi
    done
    return 1
}

if [[ -n "${ESP:-}" ]]; then
    [[ -b "$ESP" ]] || { echo "error: ESP=$ESP is not a block device" >&2; exit 1; }
    echo "[install] using ESP from environment: $ESP"
elif ESP="$(find_esp || true)" && [[ -n "$ESP" ]] && blkid -o value -s TYPE "$ESP" 2>/dev/null | grep -qi vfat; then
    echo "[install] reusing existing ESP: $ESP"
else
    ESP=""
fi

MNT="$(mktemp -d /tmp/asm-llm-esp.XXXXXX)"
cleanup() { umount "$MNT" 2>/dev/null || true; rmdir "$MNT" 2>/dev/null || true; }
trap cleanup EXIT

if [[ -z "$ESP" ]]; then
    SIZE_MB="$(blockdev --getsize64 "$DISK" | awk '{print int($1/1024/1024)}')"
    NEEDED=$(( $(stat -c %s "$MODEL" | awk '{print int(($1+1023*1024)/1024/1024)}' ) + 64 ))
    DISK_GB="${DISK_GB:-$(( SIZE_MB / 1024 ))}"
    PART_MB=$(( DISK_GB * 1024 - 4 ))
    (( PART_MB >= NEEDED )) || { echo "error: DISK_GB=$DISK_GB too small for the $(( NEEDED )) MiB payload" >&2; exit 1; }

    if [[ "${KEEP_DATA:-0}" == "1" ]]; then
        command -v sgdisk >/dev/null 2>&1 || { echo "error: KEEP_DATA=1 needs sgdisk (gptfdisk)" >&2; exit 1; }
        echo "[install] KEEP_DATA=1: appending one new ESP partition in the free space of $DISK"
        sgdisk -n "0:0:+${PART_MB}M" -t 0:ef00 -c 0:"asm-llm ESP" "$DISK"
    else
        echo "[install] WARNING: replacing the partition table on $DISK (${SIZE_MB} MiB); all data on it will be lost."
        read -r -p "[install] Type the device path again to confirm: " CONFIRM
        [[ "$CONFIRM" == "$DISK" ]] || { echo "aborted"; exit 1; }
        if command -v sgdisk >/dev/null 2>&1; then
            sgdisk --zap-all --new=1:0:+${PART_MB}M --typecode=1:ef00 --change-name=1:'asm-llm ESP' "$DISK"
        else
            printf 'o\nn\n\n\n+2M\nn\n\n\n\n\nt\n2\nef00\nw\ny\n' | fdisk "$DISK" >/dev/null
        fi
    fi
    partprobe "$DISK" 2>/dev/null || udevadm settle
    sleep 1
    ESP="$(find_esp || true)"
    [[ -n "$ESP" ]] || { echo "error: could not find the new ESP partition on $DISK" >&2; exit 1; }
    echo "[install] formatting $ESP as FAT32"
    mkfs.fat -F32 -n ASM_LLM_OS "$ESP" >/dev/null
fi

mount "$ESP" "$MNT"
mkdir -p "$MNT/EFI/asm-llm" "$MNT/boot/grub"

cp --reflink=auto "$KERNEL" "$MNT/boot/asm-llm-os.elf" 2>/dev/null || cp "$KERNEL" "$MNT/boot/asm-llm-os.elf"
cp --reflink=auto "$MODEL"  "$MNT/boot/model.asmbin"   2>/dev/null || cp "$MODEL"  "$MNT/boot/model.asmbin"

cat > "$MNT/boot/grub/grub.cfg" <<EOF
serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1
terminal_input console serial
terminal_output console serial
set timeout=3
set default=0

menuentry "asm-llm OS v2.0 (installed)" {
    multiboot /boot/asm-llm-os.elf ${CMDLINE}
    module /boot/model.asmbin
    boot
}
EOF

echo "[install] installing GRUB (x86_64-efi) to $ESP"
BOOTDIR="$MNT/EFI/asm-llm" grub-install --target=x86_64-efi \
    --efi-directory="$MNT" --boot-directory="$MNT" \
    --bootloader-id=asm-llm --no-nvram --removable

echo "[install] registering firmware boot entry"
BOOTNUM="$(efibootmgr | awk '/asm-llm/{gsub("[^0-9A-Fa-f]","",$1); print substr($1,5)}' | head -1)"
if [[ -z "$BOOTNUM" ]]; then
    efibootmgr --create --disk "$DISK" --part "$(lsblk -no PARTN "$ESP" | head -1)" \
        --label "asm-llm OS" --loader '\EFI\asm-llm\grubx64.efi' >/dev/null
    BOOTNUM="$(efibootmgr | awk '/asm-llm OS/{gsub("[^0-9A-Fa-f]","",$1); print substr($1,5)}' | head -1)"
fi
[[ -n "$BOOTNUM" ]] && efibootmgr --bootnext "$BOOTNUM" >/dev/null 2>&1 || true

umount "$MNT"; trap - EXIT; rmdir "$MNT" 2>/dev/null || true

echo "[install] Done. Payload on $ESP:"
echo "    \\boot\\asm-llm-os.elf  \\boot\\model.asmbin  \\EFI\\asm-llm\\grubx64.efi"
echo "[install] Reboot and select 'asm-llm OS' in the firmware boot menu"
echo "           (or hold the boot-menu key, e.g. F12)."
echo "[install] The OS still runs read-only from RAM; this only moves the"
echo "           boot media from USB to the internal disk."
