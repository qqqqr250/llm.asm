#!/usr/bin/env python3
"""Build a UEFI authenticated-variable enrollment blob (PK/KEK/db/...).

Firmware accepts Platform Key updates only as *self-signed* authenticated
variables: the platform key must be able to sign its own enrollment (UEFI
2.10, 32.4.1). The signed content is

    VariableName (UCS-2, no terminator)
    VendorGuid   (16 bytes, little-endian fields)
    Attributes   (UINT32)
    TimeStamp    (EFI_TIME)
    Payload      (EFI_SIGNATURE_LIST with the DER certificate)

signed with a detached PKCS#7 SignedData. The resulting file is the raw
SetVariable() data buffer: EFI_VARIABLE_AUTHENTICATION_2 followed by the
signature list, so the boot loader can upload it without doing RSA itself.

usage:
  sbvarsign.py --key db.key.pem --signer db.crt.pem --cert db.cer \\
               [--name PK] [--guid 8BE4DF61-93CA-11D2-AA0D-00E098032B8C] \\
               [--attrs 0x27] [--time 2026-01-01T00:00:00Z] --out SBPK.BIN
"""
import argparse
import datetime
import os
import shutil
import struct
import subprocess
import sys
import tempfile

GLOBAL_VARIABLE_GUID = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C"
IMAGE_SECURITY_DATABASE_GUID = "D719B2CB-3D3A-4596-A3BC-DAD00E67656F"
CERT_X509_GUID = "A5C059A1-94E4-4AA7-87B5-AB155C2BF072"
CERT_PKCS7_GUID = "4AAFD29D-68DF-49EE-8AA9-347D375665A7"
# Arbitrary but stable owner for the signature data entries we write.
OWNER_GUID = "8F1E2D3C-4B5A-6978-8A9B-0C1D2E3F4A5B"

WIN_CERT_TYPE_EFI_GUID = 0x0EF1
WIN_CERT_REVISION_2_0 = 0x0200
ATTR_NV_BS_RT_AT = 0x27


def guid_bytes(text):
    parts = text.split("-")
    return (struct.pack("<IHH", int(parts[0], 16), int(parts[1], 16),
                        int(parts[2], 16)) + bytes.fromhex(parts[3] + parts[4]))


def efi_time(text):
    if text.lower() == "now":
        stamp = datetime.datetime.now(datetime.timezone.utc)
    else:
        stamp = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
        stamp = stamp.replace(tzinfo=datetime.timezone.utc)
    return struct.pack("<HBBBBBBIhBB", stamp.year, stamp.month, stamp.day,
                       stamp.hour, stamp.minute, stamp.second, 0, 0, 0, 0, 0)


def signature_list(cert_der):
    """EFI_SIGNATURE_LIST with one X509 EFI_SIGNATURE_DATA entry."""
    sig_size = 16 + len(cert_der)
    size = 28 + sig_size
    return (guid_bytes(CERT_X509_GUID) + struct.pack("<III", size, 0, sig_size) +
            guid_bytes(OWNER_GUID) + cert_der)


def openssl():
    return os.environ.get("OPENSSL") or shutil.which("openssl") or "openssl"


def run(cmd):
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        sys.exit("%s failed:\n%s" % (cmd[0], proc.stderr.decode("utf-8", "replace")))
    return proc.stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", required=True, help="PEM private key")
    ap.add_argument("--signer", required=True, help="PEM signing certificate")
    ap.add_argument("--cert", required=True, help="DER certificate to enroll")
    ap.add_argument("--name", default="PK")
    ap.add_argument("--guid", default=GLOBAL_VARIABLE_GUID)
    ap.add_argument("--attrs", type=lambda s: int(s, 0), default=ATTR_NV_BS_RT_AT)
    ap.add_argument("--time", default="2026-01-01T00:00:00Z",
                    help="EFI_TIME stamp, or 'now'")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    cert_der = open(args.cert, "rb").read()
    payload = signature_list(cert_der)
    stamp = efi_time(args.time)

    content = (args.name.encode("utf-16-le") + guid_bytes(args.guid) +
               struct.pack("<I", args.attrs) + stamp + payload)

    with tempfile.TemporaryDirectory() as tmp:
        in_path = os.path.join(tmp, "content.bin")
        out_path = os.path.join(tmp, "signature.p7")
        open(in_path, "wb").write(content)
        # Detached signature: the firmware supplies the content for hashing.
        run([openssl(), "cms", "-sign", "-binary", "-in", in_path,
             "-signer", args.signer, "-inkey", args.key, "-md", "sha256",
             "-nosmimecap", "-outform", "DER", "-out", out_path])
        check = run([openssl(), "cms", "-verify", "-binary", "-inform", "DER",
                     "-in", out_path, "-content", in_path,
                     "-noverify", "-out", os.devnull])
        assert check == b"", check
        p7 = open(out_path, "rb").read()

    auth_info = struct.pack("<IHH", 24 + len(p7), WIN_CERT_REVISION_2_0,
                            WIN_CERT_TYPE_EFI_GUID) + guid_bytes(CERT_PKCS7_GUID)
    blob = stamp + auth_info + p7 + payload
    with open(args.out, "wb") as f:
        f.write(blob)
    print("sbvarsign: %s: %s -> %d bytes (PKCS#7 %d, payload %d)"
          % (args.out, args.name, len(blob), len(p7), len(payload)))


if __name__ == "__main__":
    main()
