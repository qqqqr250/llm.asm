#!/usr/bin/env bash
# ============================================================================
# scripts/mkuefi.sh — Build the UEFI boot disk (BOOTX64.EFI + kernel + chunked
# model on FAT32) and optionally boot it in QEMU/OVMF.
#
#   scripts/mkuefi.sh <model.asmbin> <out.img> [cmdline]      # build
#   RUN=1 RAM=14G SMP=16 scripts/mkuefi.sh ...                 # build + boot
#
# Independent of the Makefile: the kernel ELF64 must already be built
# (`make os` -> build/os/asm-llm-os.elf64). The GRUB/Multiboot path
# (mkiso.sh, make os-run) is unaffected.
# Put <out.img> on a native Linux filesystem: the image holds the full model.
# ============================================================================
set -euo pipefail

MODEL="${1:?usage: mkuefi.sh <model.asmbin> <out.img> [cmdline]}"
OUT_IMG="${2:?missing output disk image path}"
CMDLINE="${3:-}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-python3}"
KERNEL="${ASML_OS_ELF:-$ROOT/build/os/asm-llm-os.elf64}"
LOADER="$ROOT/build/uefi/BOOTX64.EFI"
OVMF="${OVMF:-/usr/share/ovmf/OVMF.fd}"

[[ -f "$KERNEL" ]] || { echo "error: $KERNEL missing (run: make os)" >&2; exit 1; }

mkdir -p "$(dirname "$LOADER")"
nasm -f bin -w+all -I"$ROOT/02-baremetal-os/" -I"$ROOT/shared/" \
    "$ROOT/02-baremetal-os/uefi_loader.asm" -o "$LOADER"

# Secure Boot (optional): sign BOOTX64.EFI with the project key and carry the
# enrollment material on the media. Without a key the image still boots (the
# loader is then unsigned, so firmware with Secure Boot on will refuse it).
SB_DIR="$ROOT/02-baremetal-os/secureboot"
SB_KEY="${SECUREBOOT_KEY:-$SB_DIR/db.key.pem}"
SB_CRT="${SECUREBOOT_CRT:-$SB_DIR/db.crt.pem}"
SB_CER="${SECUREBOOT_CER:-$SB_DIR/db.cer}"
SB_ARGS=()
if [[ -f "$SB_KEY" && -f "$SB_CRT" && -f "$SB_CER" ]]; then
    "$PY" "$ROOT/scripts/sign_efi.py" sign "$LOADER" --key "$SB_KEY" --cert "$SB_CRT"
    "$PY" "$ROOT/scripts/sbdb.py" --cert "$SB_CER" \
        --out "$(dirname "$LOADER")/SBD.BIN"
    "$PY" "$ROOT/scripts/sbvarsign.py" --key "$SB_KEY" --signer "$SB_CRT" \
        --cert "$SB_CER" --out "$(dirname "$LOADER")/SBPK.BIN"
    SB_ARGS=(--enroll
             --db-blob "$(dirname "$LOADER")/SBD.BIN"
             --pk-blob "$(dirname "$LOADER")/SBPK.BIN")
else
    echo "note: no Secure Boot key in $SB_DIR; the loader stays unsigned" >&2
fi

"$PY" "$ROOT/scripts/mkuefi_img.py" --loader "$LOADER" --kernel "$KERNEL" \
    --model "$MODEL" --out "$OUT_IMG" --cmdline "$CMDLINE" \
    ${SB_ARGS[@]+"${SB_ARGS[@]}"}

if [[ "${RUN:-0}" == "1" ]]; then
    ACCEL=(-cpu max)
    [[ -w /dev/kvm ]] && ACCEL=(-enable-kvm -cpu host)
    # The kernel has an AHCI driver, not virtio: attach the image as a SATA disk.
    exec qemu-system-x86_64 -machine q35 "${ACCEL[@]}" -m "${RAM:-14G}" -smp "${SMP:-4}" \
        -bios "$OVMF" \
        -drive if=none,id=d0,file="$OUT_IMG",format=raw,cache=unsafe \
        -device ide-hd,drive=d0,bus=ide.0 \
        -nographic -no-reboot
fi
