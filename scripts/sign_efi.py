#!/usr/bin/env python3
"""Authenticode-sign a PE/COFF EFI binary for UEFI Secure Boot.

UEFI firmware only runs a boot loader whose signature chains to a certificate
in the `db` variable, so a signed BOOTX64.EFI plus one enrollment step is what
lets the OS boot with Secure Boot on.

    scripts/sign_efi.py sign   BOOTX64.EFI --key db.key.pem --cert db.crt.pem
    scripts/sign_efi.py verify BOOTX64.EFI --cert db.crt.pem

The signature is the Microsoft Authenticode shape UEFI expects: a PKCS#7
SignedData whose encapsulated content is a SpcIndirectDataContent carrying the
image digest, appended as a WIN_CERTIFICATE (type 0x0002) and referenced by the
optional header's certificate-table directory entry.

The image digest follows SecurityPkg's HashPeImage():

  1. the headers from offset 0 to SizeOfHeaders, skipping the 4-byte CheckSum
     field and the 8-byte certificate-table directory entry
  2. every section with a non-zero SizeOfRawData, sorted by PointerToRawData,
     each hashed over its full SizeOfRawData
  3. any extra data between the end of the sections and the certificate table

Signing needs `openssl` on PATH (or in $OPENSSL) for the RSA operation; the PE
hashing, DER and PKCS#7 assembly are plain Python with no third-party modules.
"""
import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile

SECURITY_DIR_INDEX = 4
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002
WIN_CERT_REVISION_2_0 = 0x0200

SPC_INDIRECT_DATA_OID = "1.3.6.1.4.1.311.2.1.4"
SPC_PE_IMAGE_DATA_OID = "1.3.6.1.4.1.311.2.1.15"
SHA256_OID = "2.16.840.1.101.3.4.2.1"


# ---------------------------------------------------------------- DER helpers
def der_len(n):
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag, body):
    return bytes([tag]) + der_len(len(body)) + body


def seq(*items):
    return tlv(0x30, b"".join(items))


def oid(dotted):
    parts = [int(p) for p in dotted.split(".")]
    body = bytearray([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        body += bytes(reversed(chunk))
    return tlv(0x06, bytes(body))


def nul():
    return b"\x05\x00"


def octets(data):
    return tlv(0x04, data)


def bit_string(data, unused=0):
    return tlv(0x03, bytes([unused]) + data)


def context(n, body):
    return tlv(0xA0 | n, body)


# ------------------------------------------------------------------ PE parser
class PE:
    def __init__(self, data):
        self.data = data
        if data[:2] != b"MZ":
            raise SystemExit("not a PE file (no MZ header)")
        nt = struct.unpack_from("<I", data, 0x3C)[0]
        if data[nt:nt + 4] != b"PE\0\0":
            raise SystemExit("not a PE file (no PE signature)")
        self.nt = nt
        self.num_sections, = struct.unpack_from("<H", data, nt + 6)
        opt_size, = struct.unpack_from("<H", data, nt + 20)
        self.opt = nt + 24
        magic, = struct.unpack_from("<H", data, self.opt)
        if magic == 0x20B:
            self.rva_count = self.opt + 108
            self.dirs = self.opt + 112
        elif magic == 0x10B:
            self.rva_count = self.opt + 92
            self.dirs = self.opt + 96
        else:
            raise SystemExit(f"unknown optional header magic 0x{magic:x}")
        self.checksum = self.opt + 64
        self.size_of_headers, = struct.unpack_from("<I", data, self.opt + 60)
        self.cert_entry = self.dirs + 8 * SECURITY_DIR_INDEX
        self.sections = []
        base = self.opt + opt_size
        for i in range(self.num_sections):
            off = base + i * 40
            raw_size, raw_ptr = struct.unpack_from("<II", data, off + 16)
            self.sections.append((raw_ptr, raw_size))

    def digest(self, data):
        sha = hashlib.sha256()
        sha.update(data[0:self.checksum])
        sha.update(data[self.checksum + 4:self.cert_entry])
        sha.update(data[self.cert_entry + 8:self.size_of_headers])
        total = self.size_of_headers
        for raw_ptr, raw_size in sorted(self.sections):
            if not raw_size:
                continue
            sha.update(data[raw_ptr:raw_ptr + raw_size])
            total += raw_size
        cert_size = struct.unpack_from("<I", data, self.cert_entry + 4)[0]
        extra = len(data) - cert_size - total
        if extra > 0:
            sha.update(data[total:total + extra])
        return sha.digest()

    def strip_signature(self, data):
        cert_off, cert_size = struct.unpack_from("<II", data, self.cert_entry)
        if cert_off and cert_size and cert_off + cert_size <= len(data):
            data = data[:cert_off]
        data = bytearray(data)
        struct.pack_into("<II", data, self.cert_entry, 0, 0)
        return bytes(data)


def pe_checksum(data):
    """Standard PE checksum so the file stays well-formed after appending."""
    buf = bytearray(data)
    struct.pack_into("<I", buf, PE(buf).checksum, 0)
    total = 0
    for i in range(0, len(buf) - 1, 2):
        total += struct.unpack_from("<H", buf, i)[0]
        total = (total & 0xFFFF) + (total >> 16)
    if len(buf) % 2:
        total += buf[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + len(buf)) & 0xFFFFFFFF


# ------------------------------------------------------------------ sign/verify
def spc_indirect_data(digest):
    # SpcPeImageData = { flags BIT STRING (bit 0 set), file SpcLink }
    # The "obsolete" link is what signtool and osslsigncode emit: a UTF-16BE
    # BMPString "<<<Obsolete>>>" inside [2] EXPLICIT.
    bmp = b"".join(bytes([0, o]) for o in b"<<<Obsolete>>>")
    spc_link = context(2, tlv(0x80, bmp))
    pe_image_data = seq(bit_string(b"\x80", 7), spc_link)
    return seq(
        seq(oid(SPC_PE_IMAGE_DATA_OID), context(0, pe_image_data)),
        seq(seq(oid(SHA256_OID), nul()), octets(digest)),
    )


def openssl():
    return os.environ.get("OPENSSL") or shutil.which("openssl") or "openssl"


def run(cmd):
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode:
        sys.exit(f"{cmd[0]} failed:\n{proc.stderr.decode(errors='replace')}")
    return proc.stdout


def read_tlv(buf, pos):
    """Return (tag, header_len, length, value_start) for the TLV at pos."""
    tag = buf[pos]
    first = buf[pos + 1]
    if first < 0x80:
        length, n = first, 0
    else:
        n = first & 0x7F
        length = int.from_bytes(buf[pos + 2:pos + 2 + n], "big")
    return tag, 2 + n, length, pos + 2 + n


def sign(path, key, cert):
    data = open(path, "rb").read()
    data = PE(data).strip_signature(data)
    pe = PE(data)
    digest = pe.digest(data)

    content = spc_indirect_data(digest)
    tag, hdr, length, body_start = read_tlv(content, 0)
    if tag != 0x30 or length != len(content) - hdr:
        sys.exit("[sign_efi] internal error: bad SpcIndirectDataContent")
    body = content[body_start:]

    # Authenticode hashes the SpcIndirectDataContent *body*, not its DER
    # wrapper: signtool signatures carry sha256(body) in messageDigest, and
    # UEFI firmware recomputes exactly that. OpenSSL hashes the bytes it is
    # given, so sign the body and turn the eContent OCTET STRING into the
    # SEQUENCE that carries those bytes.
    with tempfile.TemporaryDirectory() as tmp:
        content_path = os.path.join(tmp, "content.der")
        chain_path = os.path.join(tmp, "chain.p7")
        open(content_path, "wb").write(body)
        run([openssl(), "cms", "-sign", "-binary", "-in", content_path,
             "-signer", cert, "-inkey", key, "-md", "sha256",
             "-econtent_type", SPC_INDIRECT_DATA_OID, "-nodetach",
             "-nosmimecap", "-outform", "DER", "-out", chain_path])
        chain = bytearray(open(chain_path, "rb").read())

    at = chain.find(oid(SPC_INDIRECT_DATA_OID))
    if at < 0:
        sys.exit("[sign_efi] eContentType missing from the CMS output")
    tag, hdr, length, start = read_tlv(chain, at + len(oid(SPC_INDIRECT_DATA_OID)))
    if tag != 0xA0:
        sys.exit("[sign_efi] unexpected eContent wrapper")
    tag, hdr, length, start = read_tlv(chain, start)
    if tag != 0x04 or length != len(body) or hdr != len(content) - len(body):
        sys.exit("[sign_efi] unexpected eContent encoding")
    chain[start - hdr] = 0x30             # OCTET STRING -> SpcIndirectDataContent SEQUENCE

    blob = bytearray(data)
    while len(blob) % 8:
        blob.append(0)
    cert_off = len(blob)
    # Size and dwLength cover the padding: that is what signed PE files in the
    # wild do (dwLength % 8 == 0), and Windows parses the table by that length.
    cert_size = 8 + len(chain)
    cert_size += (-cert_size) % 8
    blob += struct.pack("<IHH", cert_size, WIN_CERT_REVISION_2_0,
                        WIN_CERT_TYPE_PKCS_SIGNED_DATA)
    blob += chain
    blob += b"\x00" * (cert_size - 8 - len(chain))

    pe = PE(bytes(blob))
    struct.pack_into("<II", blob, pe.cert_entry, cert_off, cert_size)
    struct.pack_into("<I", blob, pe.checksum, pe_checksum(bytes(blob)))
    open(path, "wb").write(bytes(blob))
    print(f"[sign_efi] {path}: signed, sha256(image)={digest.hex()}, "
          f"certificate table {cert_size} B at 0x{cert_off:x}")


def der_object_len(buf):
    """Exact length of the leading DER object (WIN_CERTIFICATE payloads are padded)."""
    if buf[1] & 0x80:
        n = buf[1] & 0x7F
        length = int.from_bytes(buf[2:2 + n], "big")
        header = 2 + n
    else:
        length = buf[1]
        header = 2
    return header + length


def verify(path, cert=None):
    """Check an Authenticode signature the way UEFI firmware does: RSA over the
    signed attributes, messageDigest over the SpcIndirectDataContent body, and
    the image digest stored at the end of that body."""
    data = open(path, "rb").read()
    pe = PE(data)
    cert_off, cert_size = struct.unpack_from("<II", data, pe.cert_entry)
    if not cert_off or not cert_size:
        sys.exit(f"[sign_efi] {path}: no certificate table (unsigned)")
    win_cert = data[cert_off:cert_off + cert_size]
    revision, cert_type = struct.unpack_from("<HH", win_cert, 4)
    if revision != WIN_CERT_REVISION_2_0 or cert_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA:
        sys.exit(f"[sign_efi] {path}: unexpected WIN_CERTIFICATE "
                 f"revision=0x{revision:x} type=0x{cert_type:x}")
    p7 = win_cert[8:8 + der_object_len(win_cert[8:])]

    try:
        tag, hdr, ln, start = read_tlv(p7, 0)
        if tag != 0x30:
            raise ValueError("ContentInfo is not a SEQUENCE")
        pos = start
        tag, hdr, ln, start = read_tlv(p7, pos)
        if tag != 0x06 or p7[pos:start + ln] != oid("1.2.840.113549.1.7.2"):
            raise ValueError("not pkcs7-signedData")
        pos = start + ln
        tag, hdr, ln, start = read_tlv(p7, pos)
        if tag != 0xA0:
            raise ValueError("SignedData wrapper missing")
        tag, hdr, ln, start = read_tlv(p7, start)
        if tag != 0x30:
            raise ValueError("SignedData is not a SEQUENCE")
        pos = start
        tag, hdr, ln, start = read_tlv(p7, pos)              # version
        pos = start + ln
        tag, hdr, ln, start = read_tlv(p7, pos)              # digestAlgorithms
        pos = start + ln
        tag, hdr, ln, start = read_tlv(p7, pos)              # encapContentInfo
        pos = start + ln
        oid_pos = start
        tag, hdr, ln, start = read_tlv(p7, oid_pos)          # contentType
        if p7[oid_pos:start + ln] != oid(SPC_INDIRECT_DATA_OID):
            raise ValueError("content is not SpcIndirectDataContent")
        tag, hdr, ln, start = read_tlv(p7, start + ln)       # [0]
        if tag != 0xA0:
            raise ValueError("content wrapper missing")
        tag, hdr, ln, start = read_tlv(p7, start)            # SEQUENCE
        if tag != 0x30:
            raise ValueError("content is not a SEQUENCE")
        body = p7[start:start + ln]

        tag, hdr, ln, start = read_tlv(p7, pos)              # certs / signers
        if tag == 0xA0:
            pos = start + ln
            tag, hdr, ln, start = read_tlv(p7, pos)
        if tag != 0x31:
            raise ValueError("signerInfos is not a SET")
        tag, hdr, ln, start = read_tlv(p7, start)            # SignerInfo
        if tag != 0x30:
            raise ValueError("SignerInfo is not a SEQUENCE")
        spos = start
        tag, hdr, ln, start = read_tlv(p7, spos)             # version
        spos = start + ln
        tag, hdr, ln, start = read_tlv(p7, spos)             # sid
        spos = start + ln
        tag, hdr, ln, start = read_tlv(p7, spos)             # digestAlgorithm
        spos = start + ln
        tag, hdr, ln, start = read_tlv(p7, spos)             # signedAttrs
        if tag != 0xA0:
            raise ValueError("signed attributes missing")
        attrs = b"\x31" + p7[spos + 1:spos + hdr + ln]
        spos += hdr + ln
        tag, hdr, ln, start = read_tlv(p7, spos)             # signatureAlgorithm
        spos = start + ln
        tag, hdr, ln, start = read_tlv(p7, spos)             # signature
        if tag != 0x04:
            raise ValueError("signature is not an OCTET STRING")
        signature = p7[start:start + ln]
    except (ValueError, IndexError) as exc:
        sys.exit(f"[sign_efi] {path}: malformed signature: {exc}")

    md_oid = oid("1.2.840.113549.1.9.4")
    at = attrs.find(md_oid)
    if at < 0:
        sys.exit(f"[sign_efi] {path}: messageDigest attribute missing")
    tag, hdr, ln, start = read_tlv(attrs, at + len(md_oid))
    if tag != 0x31:
        sys.exit(f"[sign_efi] {path}: bad messageDigest attribute")
    tag, hdr, ln, start = read_tlv(attrs, start)
    if tag != 0x04:
        sys.exit(f"[sign_efi] {path}: bad messageDigest value")
    if attrs[start:start + ln] != hashlib.sha256(body).digest():
        sys.exit(f"[sign_efi] {path}: messageDigest does not cover the content")

    expected = pe.digest(pe.strip_signature(data))
    if body[-len(expected):] != expected:
        sys.exit(f"[sign_efi] {path}: embedded image digest does not match")

    with tempfile.TemporaryDirectory() as tmp:
        attrs_path = os.path.join(tmp, "attrs.der")
        sig_path = os.path.join(tmp, "sig.bin")
        pub_path = os.path.join(tmp, "pub.pem")
        open(attrs_path, "wb").write(attrs)
        open(sig_path, "wb").write(signature)
        if cert:
            wanted = run([openssl(), "x509", "-in", cert, "-outform", "DER"])
            if wanted not in p7:
                sys.exit(f"[sign_efi] {path}: embedded certificate differs from {cert}")
            run([openssl(), "x509", "-in", cert, "-pubkey", "-noout",
                 "-out", pub_path])
        else:
            p7_path = os.path.join(tmp, "chain.p7")
            certs_path = os.path.join(tmp, "certs.pem")
            open(p7_path, "wb").write(p7)
            printed = run([openssl(), "pkcs7", "-inform", "DER", "-in", p7_path,
                           "-print_certs", "-out", certs_path])
            del printed
            first = open(certs_path, "rb").read()
            marker = b"-----END CERTIFICATE-----"
            cut = first.find(marker)
            if cut < 0:
                sys.exit(f"[sign_efi] {path}: no signer certificate in the signature")
            cert_path = os.path.join(tmp, "signer.pem")
            open(cert_path, "wb").write(first[:cut + len(marker)] + b"\n")
            run([openssl(), "x509", "-in", cert_path, "-pubkey", "-noout",
                 "-out", pub_path])
        out = run([openssl(), "dgst", "-sha256", "-verify", pub_path,
                   "-signature", sig_path, attrs_path]).decode()
    if "Verified OK" not in out:
        sys.exit(f"[sign_efi] {path}: bad RSA signature: {out.strip()}")

    print(f"[sign_efi] {path}: signature OK, image sha256={expected.hex()}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign")
    s.add_argument("image")
    s.add_argument("--key", required=True)
    s.add_argument("--cert", required=True)
    v = sub.add_parser("verify")
    v.add_argument("image")
    v.add_argument("--cert")
    args = ap.parse_args()
    if args.cmd == "sign":
        sign(args.image, args.key, args.cert)
    else:
        verify(args.image, args.cert)


if __name__ == "__main__":
    main()
