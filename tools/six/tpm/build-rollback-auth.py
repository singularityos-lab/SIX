#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import argparse
import datetime
import hashlib
import pathlib
import struct
import subprocess
import uuid


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("sequence", type=int)
    parser.add_argument("timestamp")
    parser.add_argument("certificate", type=pathlib.Path)
    parser.add_argument("key", type=pathlib.Path)
    parser.add_argument("output", type=pathlib.Path)
    args = parser.parse_args()
    if not 0 < args.sequence < 1 << 64:
        parser.error("sequence must be a positive uint64")
    timestamp = datetime.datetime.strptime(args.timestamp, "%Y-%m-%dT%H:%M:%SZ")
    if not 1900 <= timestamp.year <= 9999:
        parser.error("timestamp is outside the EFI year range")
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    efi_time = struct.pack(
        "<HBBBBBBIhBB", timestamp.year, timestamp.month, timestamp.day,
        timestamp.hour, timestamp.minute, timestamp.second, 0, 0, 0, 0, 0,
    )
    vendor = uuid.UUID("9d7e2b14-3a6c-4f01-b255-1e8a6c2d7f90").bytes_le
    pkcs7 = uuid.UUID("4aafd29d-68df-49ee-8aa9-347d375665a7").bytes_le
    value = struct.pack("<Q", args.sequence)
    preimage = "SixRollbackMin".encode("utf-16le") + vendor
    preimage += struct.pack("<I", 0x27) + efi_time + value
    content = args.output / "signed-data.bin"
    signature = args.output / "signature.der"
    content.write_bytes(preimage)
    subprocess.run([
        "openssl", "cms", "-sign", "-binary", "-noattr", "-md", "sha256",
        "-in", str(content), "-signer", str(args.certificate),
        "-inkey", str(args.key), "-outform", "DER", "-out", str(signature),
    ], check=True)
    verified = args.output / "verified-data.bin"
    subprocess.run([
        "openssl", "cms", "-verify", "-binary", "-inform", "DER", "-noverify",
        "-in", str(signature), "-content", str(content), "-out", str(verified),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if verified.read_bytes() != preimage:
        raise SystemExit("PKCS7 content mismatch")
    der = signature.read_bytes()
    damaged_der = der[:-1] + bytes((der[-1] ^ 1,))
    damaged_signature = args.output / "signature-damaged.der"
    damaged_signature.write_bytes(damaged_der)
    rejected = subprocess.run([
        "openssl", "cms", "-verify", "-binary", "-inform", "DER", "-noverify",
        "-in", str(damaged_signature), "-content", str(content),
        "-out", str(args.output / "damaged-verify.bin"),
    ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if rejected.returncode == 0 or b"verification failure" not in rejected.stderr:
        raise SystemExit("damaged signature did not fail verification")
    certificate_header = struct.pack("<IHH", 24 + len(der), 0x0200, 0x0EF1)
    valid = efi_time + certificate_header + pkcs7 + der + value
    damaged = efi_time + certificate_header + pkcs7 + damaged_der + value
    if len(valid) > 65536:
        raise SystemExit("authentication exceeds the SIX ABI bound")
    (args.output / "valid.auth").write_bytes(valid)
    (args.output / "damaged.auth").write_bytes(damaged)
    lines = ["/* Generated EFI authentication fixtures. */",
             "#define SIX_TEST_SEQUENCE {}ULL".format(args.sequence)]
    for name, data in (("six_rollback_valid", valid),
                       ("six_rollback_damaged", damaged)):
        lines.append("static const unsigned char {}[] = {{".format(name))
        for start in range(0, len(data), 12):
            lines.append("\t" + ", ".join("0x{:02x}".format(byte)
                                        for byte in data[start:start + 12]) + ",")
        lines.append("};")
    (args.output / "rollback-auth.h").write_text("\n".join(lines) + "\n")
    (args.output / "inputs").write_text(
        "sequence={}\ntimestamp={}\nvalid_sha256={}\ndamaged_sha256={}\n".format(
            args.sequence, args.timestamp, hashlib.sha256(valid).hexdigest(),
            hashlib.sha256(damaged).hexdigest()))
    print("SIX_ROLLBACK_AUTH_BUILD_OK sequence={} bytes={} negative=signature".format(
        args.sequence, len(valid)))


if __name__ == "__main__":
    main()
