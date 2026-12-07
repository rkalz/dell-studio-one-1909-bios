#!/usr/bin/env python3
"""Merge A11 BIOS modifications into a live SPI flash backup while preserving
factory Service Tag ($TAG), NVRAM, ESCD/DMI, NVMM, and Bootblock.
"""
import argparse
import hashlib
import os
import struct
import sys

ROM_SIZE = 0x100000
PATCH_RANGES = (
    ("mod_1b", 0x000000, 0x02F000),
    ("mod_0e_06_11", 0x094000, 0x0B3000),
)


def dword_sum(buf):
    assert len(buf) % 4 == 0
    return sum(struct.unpack_from(f"<{len(buf) // 4}I", buf, 0)) & 0xFFFFFFFF


def walk_amibios8_modules(rom):
    o, s = struct.unpack_from("<HH", rom, 0xDFFFC)
    mods = []
    seen = set()
    while not (o == 0xFFFF and s == 0xFFFF):
        lin = (s << 4) + o
        assert lin not in seen, f"AMIBIOS8 module cycle at {hex(lin)}"
        seen.add(lin)
        hdr_pos = lin - 8
        sz32, _ = struct.unpack_from("<II", rom, hdr_pos)
        nxt_o, nxt_s, _, mid, flg = struct.unpack_from("<HHHBB", rom, lin)
        total = 20 + sz32
        dsum = dword_sum(rom[hdr_pos : hdr_pos + total])
        mods.append((hdr_pos, mid, flg, total, dsum))
        o, s = nxt_o, nxt_s
    return mods


def main():
    default_mod = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "rom",
        "851D1P46_A11_MOD.BIN",
    )
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", help="Path to live 1 MB SPI backup ROM")
    parser.add_argument("output", help="Path to write merged Service-Tag-preserving 1 MB ROM")
    parser.add_argument("--mod", default=default_mod, help=f"Path to modded A11 ROM (default: {default_mod})")
    args = parser.parse_args()

    with open(args.backup, "rb") as f:
        backup = f.read()
    with open(args.mod, "rb") as f:
        mod = f.read()

    if len(backup) != ROM_SIZE or len(mod) != ROM_SIZE:
        sys.exit(f"Error: both images must be {ROM_SIZE} bytes (got backup={len(backup)}, mod={len(mod)})")
    if backup[0xDFFEA:0xDFFF6] != b"AMIBIOSC0800" or mod[0xDFFEA:0xDFFF6] != b"AMIBIOSC0800":
        sys.exit("Error: missing AMIBIOSC0800 signature at 0xDFFEA")

    merged = bytearray(backup)
    for name, start, end in PATCH_RANGES:
        merged[start:end] = mod[start:end]
        print(f"Applied {name} (0x{start:06X}..0x{end - 1:06X}, {(end - start) // 1024} KB)")

    merged_bytes = bytes(merged)
    mods = walk_amibios8_modules(merged_bytes)
    assert len(mods) == 21, f"Expected 21 AMIBIOS8 modules, got {len(mods)}"
    for idx, (_, mid, _, _, dsum) in enumerate(mods):
        assert dsum == 0, f"Module {idx} (0x{mid:02X}) checksum failed: 0x{dsum:08X}"
    print(f"[OK] All {len(mods)} AMIBIOS8 modules linked cleanly (dword_sum == 0x00000000)")

    assert merged_bytes[0x060000:0x08A000] == backup[0x060000:0x08A000]
    assert merged_bytes[0x0D0000:0x0DFFEA] == backup[0x0D0000:0x0DFFEA]
    assert merged_bytes[0x0E0000:0x0F0000] == backup[0x0E0000:0x0F0000]
    assert merged_bytes[0x0F0000:0x100000] == backup[0x0F0000:0x100000]
    assert dword_sum(merged_bytes[0x0F0000:0x100000]) == 0
    print("[OK] Preserved NVRAM/$TAG (0x60000..0x89FFF), NVMM, ESCD/DMI, and live Bootblock (dword_sum == 0)")

    if merged_bytes[0x7002C:0x70030] == b"$TAG":
        tag_ascii = "".join(chr(b) for b in merged_bytes[0x7003A:0x70042] if 32 <= b < 127)
        print(f"[OK] Preserved factory $TAG block at 0x7002C (tag: {tag_ascii or 'present'})")

    out_dir = os.path.dirname(os.path.abspath(args.output))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.output, "wb") as f:
        f.write(merged_bytes)
    sha = hashlib.sha256(merged_bytes).hexdigest()
    print(f"Wrote {args.output} ({len(merged_bytes)} bytes, sha256={sha})")


if __name__ == "__main__":
    main()
