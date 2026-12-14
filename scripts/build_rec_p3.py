#!/usr/bin/env python3
"""Build a modified Citadel rescue image for Pixel 3 XL (crosshatch).

This takes the *official* ec.rec from the matching vendor image and appends
five valid rescue packets containing 0x00 bytes at the slot-B AVB-state SFS
addresses (0x70800..0x71b38).

The rescue loader enforces only per-packet hashes and roughly
`addr + len*4 <= 0x80000`, so it writes into persistent SFS as well as the RW
image.  Writing 0x00 clears NOR bits and destroys the slot-B AVB-state record.

Combined with erasing slot A first (`citadel_updater --erase=0xc05fefee`),
the next boot's AVB-state migration sees two empty slots and formats the state
to all zeros: carrier=0, production=0, all four locks=0.

Verified with:
  Pixel 3 XL crosshatch, Android 12 SP1A.210812.016.C1
  Citadel RW_B: 0.0.3/chunk_ab7568588-df87227 (2021-07-21)
  Official ec.rec SHA-256:
    42b83b1272f5bf1092bb9dc88f6c9f339add50785a1bc72181ebf2f11fa39658

Do NOT use an ec.rec from a different build/device.  Keep the official file;
it is your recovery path.

Usage:
    python3 build_rec_p3.py /path/to/ec.rec ec_zero.rec
"""

import hashlib
import struct
import sys

PACKET = 0x420
DATA = 0x3D8
SLOT_B = 0x70800
ZERO_PACKETS = 5


def make_packet(count: int, addr: int, data: bytes) -> bytes:
    assert len(data) == DATA, "packet data must be 0x3d8 bytes"
    body = struct.pack("<II", count & 0xFFFFFFFF, addr & 0xFFFFFFFF) + data
    header = hashlib.sha256(body).digest()
    out = header + body
    footer = hashlib.sha256(out).digest().replace(b"\x00", b"\x01")
    return out + footer


def parse(path: str):
    raw = open(path, "rb").read()
    if len(raw) % PACKET:
        raise SystemExit(f"{path}: size is not a multiple of 0x420")
    packets = []
    for i in range(len(raw) // PACKET):
        p = raw[i * PACKET:(i + 1) * PACKET]
        header, body, footer = p[:0x20], p[0x20:0x400], p[0x400:0x420]
        count, addr = struct.unpack("<II", body[:8])
        data = body[8:]
        if hashlib.sha256(body).digest() != header:
            raise SystemExit(f"packet {i}: bad header hash")
        if hashlib.sha256(header + body).digest().replace(b"\x00", b"\x01") != footer:
            raise SystemExit(f"packet {i}: bad footer hash")
        packets.append((count, addr, data))
    return packets, raw


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: build_rec_p3.py <official ec.rec> <out ec_zero.rec>")
    src, dst = sys.argv[1], sys.argv[2]

    packets, raw = parse(src)
    print(f"input: {src}")
    print(f"official packets: {len(packets)}")
    print(f"input size: {len(raw)} bytes")
    print(f"input sha256: {hashlib.sha256(raw).hexdigest()}")
    if len(packets) < 2:
        raise SystemExit("unexpected ec.rec")

    # Refuse to append if the input already contains a zero-packet tail at
    # SLOT_B (e.g. it is already a modified image).
    for c, a, _ in packets[-ZERO_PACKETS:]:
        if a >= SLOT_B:
            raise SystemExit("input already appears to be modified; pass the original official ec.rec")

    # Clear the end flag on the last official packet so the loader continues.
    count, addr, data = packets[-1]
    if not (count & 0x80000000):
        raise SystemExit("last official packet does not have the end flag set")
    packets[-1] = (count & 0x7FFFFFFF, addr, data)

    base = packets[-1][0]
    for i in range(ZERO_PACKETS):
        packets.append((base + 1 + i, SLOT_B + i * DATA, b"\x00" * DATA))

    # Mark the new last packet as last.
    count, addr, data = packets[-1]
    packets[-1] = (count | 0x80000000, addr, data)

    out = b"".join(make_packet(c, a, d) for c, a, d in packets)
    open(dst, "wb").write(out)
    print(f"wrote {dst} ({len(out)} bytes, {len(packets)} packets)")
    print(f"output sha256: {hashlib.sha256(out).hexdigest()}")
    for c, a, _ in packets[-ZERO_PACKETS:]:
        print(f"  zero packet count=0x{c:08x} addr=0x{a:05x}")


if __name__ == "__main__":
    main()
