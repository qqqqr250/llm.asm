#!/usr/bin/env python3
"""Build the `db` payload the boot loader enrolls in Setup Mode.

The UEFI image security database accepts X.509 certificates (a whole image
signed by that key is trusted) and SHA-256 entries (one exact file is trusted
without a signature). Media that ship this file as \\LLM\\SBD.BIN let the loader
boot even when no signing key is available for the loader itself: its hash is
already in db.

    scripts/sbdb.py --cert db.cer --sha256 BOOTX64.EFI --out SBD.BIN
"""
import argparse
import hashlib
import struct
import sys

CERT_X509_GUID = "A5C059A1-94E4-4AA7-87B5-AB155C2BF072"
CERT_SHA256_GUID = "C1C41626-504C-4092-ACA9-41F936934328"
OWNER_GUID = "8F1E2D3C-4B5A-6978-8A9B-0C1D2E3F4A5B"


def guid_bytes(text):
    parts = text.split("-")
    return (struct.pack("<IHH", int(parts[0], 16), int(parts[1], 16),
                        int(parts[2], 16)) + bytes.fromhex(parts[3] + parts[4]))


def signature_list(type_guid, entries, owner):
    data = b"".join(owner + entry for entry in entries)
    # No padding inside a list: the firmware requires
    # SignatureListSize == 28 + SignatureHeaderSize + N * SignatureSize.
    size = 28 + len(data)
    return (guid_bytes(type_guid) + struct.pack("<III", size, 0, 16 + len(entries[0])) +
            data)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cert", action="append", default=[],
                    help="DER certificate to trust (repeatable)")
    ap.add_argument("--sha256", action="append", default=[],
                    help="file whose SHA-256 is trusted (repeatable)")
    ap.add_argument("--sha256-pe", action="append", default=[],
                    help="PE/COFF image whose Authenticode image hash is "
                         "trusted (repeatable; this is the digest firmware "
                         "computes, not the hash of the file bytes)")
    ap.add_argument("--owner", default=OWNER_GUID,
                    help="EFI_SIGNATURE_DATA owner GUID")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    if not args.cert and not args.sha256 and not args.sha256_pe:
        sys.exit("at least one --cert, --sha256 or --sha256-pe is required")

    owner = guid_bytes(args.owner)
    blob = b""
    if args.cert:
        blob += signature_list(CERT_X509_GUID,
                               [open(p, "rb").read() for p in args.cert], owner)
    digests = []
    for path in args.sha256:
        data = open(path, "rb").read()
        digests.append(hashlib.sha256(data).digest())
        print(f"sbdb: {path}: {len(data):,} B file sha256={digests[-1].hex()}")
    if args.sha256_pe:
        import sign_efi                       # same directory, shared PE parser
        for path in args.sha256_pe:
            data = open(path, "rb").read()
            digests.append(sign_efi.PE(data).digest(data))
            print(f"sbdb: {path}: {len(data):,} B PE image sha256={digests[-1].hex()}")
    if digests:
        blob += signature_list(CERT_SHA256_GUID, digests, owner)

    with open(args.out, "wb") as f:
        f.write(blob)
    print(f"sbdb: {args.out}: {len(blob)} bytes")


if __name__ == "__main__":
    main()
