#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Independent PCR predictor for the SIX measured-boot harness.

A measurement nobody can independently verify proves nothing.  This tool
computes the value a SHA-256 PCR bank MUST hold after a sequence of
extends, using only the public inputs the harness itself controls (the
manifest it signed, the anchor DER, ...).  It never reads the expected
value off the machine under test.

Extend construction (matches EFI HashLogExtendEvent, vepcr.c's software
bank, and the in-kernel tpm2_pcr_extend):

    PCR := SHA256(PCR || SHA256(data))

with the PCR reset to 32 zero bytes at boot.

Usage:
    predict_pcr.py --selftest
    predict_pcr.py extend <file> [<file> ...]   # from a zero PCR
    predict_pcr.py manifest <manifest-file>     # PCR 9 after one extend
    predict_pcr.py launch <file>                # PCR 11 for launch root
"""

import hashlib
import sys

PCR_LEN = 32
ZERO = b"\x00" * PCR_LEN
LAUNCH_DOMAIN = b"SIX-PCR11-LAUNCH-v1\x00"
VERIEXEC_LAUNCH_STATE = 14


def h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def extend(pcr: bytes, data: bytes) -> bytes:
    """One TPM-style extend: fold H(data) into the PCR."""
    return hashlib.sha256(pcr + h(data)).digest()


def predict(datas, pcr=ZERO):
    for d in datas:
        pcr = extend(pcr, d)
    return pcr


def selftest() -> int:
    ok = True

    # 1. Cross-check extend() against a manual computation for data=b"abc".
    #    H("abc") is a well-known SHA-256 KAT.
    habc = h(b"abc").hex()
    if habc != ("ba7816bf8f01cfea414140de5dae2223"
                "b00361a396177a9cb410ff61f20015ad"):
        print("FAIL: SHA-256('abc') KAT mismatch")
        ok = False
    manual = hashlib.sha256(ZERO + bytes.fromhex(habc)).digest()
    if extend(ZERO, b"abc") != manual:
        print("FAIL: extend() disagrees with manual construction")
        ok = False
    else:
        print("PASS: extend() matches manual SHA256(PCR || H(data))")

    # 2. Chaining: predict([d1,d2]) == extend(extend(0,d1),d2).
    d1, d2 = b"kernel", b"module.ko"
    if predict([d1, d2]) != extend(extend(ZERO, d1), d2):
        print("FAIL: chained extend is not associative with predict()")
        ok = False
    else:
        print("PASS: chained extend composes correctly")

    # 3. Sensitivity (Phase 2.1 Control 1): a different manifest must give
    #    a different PCR.  If these ever collide the measurement is inert.
    a = predict([b"manifest-A"])
    b = predict([b"manifest-B"])
    if a == b:
        print("FAIL: distinct inputs produced the same PCR")
        ok = False
    else:
        print("PASS: distinct manifests yield distinct PCRs")

    # 4. Missing measurement (Phase 2.1 Control 2): a PCR never extended is
    #    still all-zero, distinguishable from any real extend.
    if predict([]) != ZERO:
        print("FAIL: empty extend sequence is not the zero PCR")
        ok = False
    elif predict([b"anything"]) == ZERO:
        print("FAIL: a real extend collided with the zero PCR")
        ok = False
    else:
        print("PASS: an unextended PCR stays zero and is distinguishable")

    print("\nSELFTEST PASSED" if ok else "\nSELFTEST FAILED")
    return 0 if ok else 1


def main(argv) -> int:
    if len(argv) < 2 or argv[1] == "--selftest":
        return selftest()

    cmd = argv[1]
    if cmd == "extend":
        datas = [open(p, "rb").read() for p in argv[2:]]
        print(predict(datas).hex())
        return 0
    if cmd == "manifest":
        if len(argv) != 3:
            print("usage: predict_pcr.py manifest <file>", file=sys.stderr)
            return 2
        data = open(argv[2], "rb").read()
        # PCR 9 after a single extend from a freshly reset (zero) PCR.
        print(predict([data]).hex())
        return 0
    if cmd == "launch":
        if len(argv) != 3:
            print("usage: predict_pcr.py launch <file>", file=sys.stderr)
            return 2
        fingerprint = h(open(argv[2], "rb").read())
        state = VERIEXEC_LAUNCH_STATE.to_bytes(4, "big")
        print(predict([LAUNCH_DOMAIN + state + fingerprint]).hex())
        return 0

    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
