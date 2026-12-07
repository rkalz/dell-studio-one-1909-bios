#!/usr/bin/env python3
import hashlib
import io
import os
import re
import struct
import subprocess
import tempfile
import zlib

import cairo
from PIL import Image

EXE_PATH = os.environ.get("SO19_EXE_PATH", "SO19-A10.EXE")
OUT_DIR = os.environ.get("SO19_OUT_DIR", "rom")
TOOLS_DIR = os.environ.get("SO19_TOOLS_DIR", os.path.dirname(os.path.abspath(__file__)))
LH5_BIN = os.environ.get("SO19_LH5_BIN", os.path.join(TOOLS_DIR, "lh5_compress"))
PREVIEW_PATH = os.environ.get("SO19_PREVIEW_PATH", os.path.join("assets", "boot_splash_preview.png"))
UCODE_DIR = os.environ.get("SO19_UCODE_DIR", "/lib/firmware/intel-ucode")


def decode_lh5(comp, orig_size):
    pos = 0
    bitbuf = 0
    bitcount = 0
    ncomp = len(comp)

    def make_table(nchar, bitlen, tablebits):
        count = [0] * 17
        for l in bitlen:
            if l <= 16:
                count[l] += 1
        start = [0] * 18
        for i in range(1, 17):
            start[i + 1] = start[i] + (count[i] << (16 - i))
        if start[17] != (1 << 16):
            raise ValueError(f"Bad Huffman table sum: {start[17]}")
        jutbits = 16 - tablebits
        for i in range(1, tablebits + 1):
            start[i] >>= jutbits
        table = [0] * (1 << tablebits)
        left = [0] * (2 * nchar + 10)
        right = [0] * (2 * nchar + 10)
        avail = nchar
        mask = 1 << (15 - tablebits)
        for ch, l in enumerate(bitlen):
            if l == 0:
                continue
            nextcode = start[l] + (1 << (tablebits - l) if l <= tablebits else (1 << (16 - l)))
            if l <= tablebits:
                table[start[l]:nextcode] = [ch] * (nextcode - start[l])
            else:
                k = start[l]
                idx_t = k >> jutbits
                if table[idx_t] == 0:
                    table[idx_t] = avail
                    avail += 1
                node = table[idx_t]
                i = l - tablebits
                m = mask
                while i > 1:
                    if k & m:
                        if right[node] == 0:
                            right[node] = avail
                            avail += 1
                        node = right[node]
                    else:
                        if left[node] == 0:
                            left[node] = avail
                            avail += 1
                        node = left[node]
                    m >>= 1
                    i -= 1
                if k & m:
                    right[node] = ch
                else:
                    left[node] = ch
            start[l] = nextcode
        return table, left, right

    def peek(n):
        nonlocal pos, bitbuf, bitcount
        while bitcount < n:
            bitbuf = (bitbuf << 8) | (comp[pos] if pos < ncomp else 0)
            pos += 1
            bitcount += 8
        return (bitbuf >> (bitcount - n)) & ((1 << n) - 1)

    def read(n):
        nonlocal bitcount
        v = peek(n)
        bitcount -= n
        return v

    def read_pt_len(nn, nbit, i_special):
        n = read(nbit)
        if n == 0:
            return None, read(nbit)
        bitlen = [0] * nn
        i = 0
        while i < n:
            c = read(3)
            if c == 7:
                while read(1):
                    c += 1
            bitlen[i] = c
            i += 1
            if i == i_special:
                i += read(2)
        return make_table(nn, bitlen, 8), bitlen

    def decode_sym(tbl_info, tablebits, nchar):
        nonlocal bitcount
        tbl, bitlen = tbl_info
        if tbl is None:
            return bitlen
        table, left, right = tbl
        j = table[peek(tablebits)]
        if j < nchar:
            bitcount -= bitlen[j]
            return j
        bitcount -= tablebits
        while j >= nchar:
            j = right[j] if read(1) else left[j]
        return j

    def read_c_len(pt_info):
        n = read(9)
        if n == 0:
            return None, read(9)
        bitlen = [0] * 510
        i = 0
        while i < n:
            c = decode_sym(pt_info, 8, 19)
            if c <= 2:
                i += (1 if c == 0 else (read(4) + 3 if c == 1 else read(9) + 20))
            else:
                bitlen[i] = c - 2
                i += 1
        return make_table(510, bitlen, 12), bitlen

    out = bytearray()
    blocksize = 0
    while len(out) < orig_size:
        if blocksize == 0:
            blocksize = read(16)
            pt_info = read_pt_len(19, 5, 3)
            c_info = read_c_len(pt_info)
            p_info = read_pt_len(14, 4, -1)
        blocksize -= 1
        c = decode_sym(c_info, 12, 510)
        if c < 256:
            out.append(c)
        else:
            length = c - 253
            p = decode_sym(p_info, 8, 14)
            if p > 1:
                p = (1 << (p - 1)) + read(p - 1)
            dist = p + 1
            if dist >= length:
                out.extend(out[-dist : -dist + length if dist > length else None])
            else:
                for _ in range(length):
                    out.append(out[-dist])
    return bytes(out[:orig_size])


def crc16_arc(data):
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc


def make_lzh_archive(lh5_stream, orig_data):
    """Wrap raw -lh5- stream in a standard LZH Level-0 archive so 7z can verify it."""
    name = b"mod1b.bin"
    crc = crc16_arc(orig_data)
    # Level 0 header:
    # hdr_size(1), hdr_sum(1), method(5="-lh5-"), comp_sz(4), orig_sz(4),
    # dos_time(4), attr(1), level(1=0), name_len(1), name, crc16(2)
    body = bytearray()
    body.extend(b"-lh5-")
    body.extend(struct.pack("<III", len(lh5_stream), len(orig_data), 0))
    body.extend(struct.pack("<BBB", 0x20, 0x00, len(name)))
    body.extend(name)
    body.extend(struct.pack("<H", crc))
    hdr_size = len(body)
    hdr_sum = sum(body) & 0xFF
    return struct.pack("<BB", hdr_size, hdr_sum) + bytes(body) + lh5_stream + b"\x00"


def verify_lh5_with_7z_and_python(lh5_stream, expected_bytes, label):
    py_dec = decode_lh5(lh5_stream, len(expected_bytes))
    assert py_dec == expected_bytes, f"{label}: Python LH5 decode mismatch!"

    lzh_bytes = make_lzh_archive(lh5_stream, expected_bytes)
    with tempfile.NamedTemporaryFile(suffix=".lzh", delete=False) as tf:
        tf.write(lzh_bytes)
        lzh_path = tf.name
    try:
        res = subprocess.run(
            ["7z", "x", "-so", lzh_path],
            capture_output=True,
            check=True,
        )
        assert res.stdout == expected_bytes, f"{label}: 7z extracted bytes mismatch!"
    finally:
        os.unlink(lzh_path)
    print(f"  [OK] {label}: verified byte-for-byte with both Python LH5 and 7z ({len(lh5_stream)} bytes compressed -> {len(expected_bytes)} bytes)")


def compress_lh5(raw_bytes):
    with tempfile.NamedTemporaryFile(delete=False) as fin, tempfile.NamedTemporaryFile(delete=False) as fout:
        fin.write(raw_bytes)
        in_path, out_path = fin.name, fout.name
    try:
        subprocess.run([LH5_BIN, in_path, out_path], check=True)
        with open(out_path, "rb") as f:
            return f.read()
    finally:
        os.unlink(in_path)
        os.unlink(out_path)


def disasm16(buf, vma):
    fd = os.memfd_create("code")
    os.write(fd, buf)
    os.lseek(fd, 0, 0)
    res = subprocess.run(
        ["objdump", "-D", "-b", "binary", "-m", "i8086", "-M", "intel", f"--adjust-vma={hex(vma)}", f"/proc/self/fd/{fd}"],
        capture_output=True,
        text=True,
        pass_fds=(fd,),
        check=True,
    )
    os.close(fd)
    return res.stdout


def dword_sum(buf):
    assert len(buf) % 4 == 0
    return sum(struct.unpack_from(f"<{len(buf)//4}I", buf, 0)) & 0xFFFFFFFF


def walk_amibios8_modules(rom):
    o, s = struct.unpack_from("<HH", rom, 0xDFFFC)
    mods = []
    seen = set()
    while not (o == 0xFFFF and s == 0xFFFF):
        lin = (s << 4) + o
        assert lin not in seen, f"Cycle at {hex(lin)}"
        seen.add(lin)
        hdr_pos = lin - 8
        sz32, csum = struct.unpack_from("<II", rom, hdr_pos)
        nxt_o, nxt_s, sz16, mid, flg = struct.unpack_from("<HHHBB", rom, lin)
        total = 20 + sz32
        dsum = dword_sum(rom[hdr_pos : hdr_pos + total])
        mods.append((hdr_pos, mid, flg, total, dsum))
        o, s = nxt_o, nxt_s
    return mods


def bootblock_shadow_sum(rom):
    """Simulate Bootblock 0xF3E20..0xF4022 / 0xF42BD..0xF42E0 Main-BIOS checksum over 0x00000..0xDFFFF."""
    buf = bytearray(b"\xFF" * 0xE0000)
    buf[0xDFFE0:0xE0000] = rom[0xDFFE0:0xE0000]
    o, s = struct.unpack_from("<HH", rom, 0xDFFFC)
    seen = set()
    while not (o == 0xFFFF and s == 0xFFFF):
        lin = (s << 4) + o
        assert lin not in seen, f"Cycle at {hex(lin)}"
        seen.add(lin)
        hdr_pos = lin - 8
        sz32, _ = struct.unpack_from("<II", rom, hdr_pos)
        nxt_o, nxt_s, _, _, flg = struct.unpack_from("<HHHBB", rom, lin)
        copy_len = 20 if (flg & 0x40) else (20 + sz32)
        buf[hdr_pos : hdr_pos + copy_len] = rom[hdr_pos : hdr_pos + copy_len]
        o, s = nxt_o, nxt_s
    hi = struct.unpack_from("<H", rom, 0xDFFE2)[0]
    lo = struct.unpack_from("<H", rom, 0xDFFF6)[0]
    assert ((hi << 16) | lo) * 8 == 0xE0000, f"Unexpected AMIBIOSC0800 size fields: hi=0x{hi:04X}, lo=0x{lo:04X}"
    return dword_sum(buf)


def load_selected_microcodes():
    # (filename, [(cpuid, plat_mask)])
    wanted = [
        ("06-0f-02", [(0x0006F2, 0x01)]),
        ("06-0f-06", [(0x0006F6, 0x01), (0x0006F6, 0x04)]),
        ("06-0f-07", [(0x0006F7, 0x10), (0x0006F7, 0x40)]),
        ("06-0f-0b", [(0x0006FB, 0x01), (0x0006FB, 0x10), (0x0006FB, 0x04), (0x0006FB, 0x40)]),
        ("06-0f-0d", [(0x0006FD, 0x01)]),
        ("06-16-01", [(0x010661, 0x01)]),
        ("06-17-06", [(0x010676, 0x01), (0x010676, 0x10), (0x010676, 0x04), (0x010676, 0x40)]),
        ("06-17-07", [(0x010677, 0x10)]),
        ("06-17-0a", [(0x01067A, 0x11), (0x01067A, 0x44)]),
    ]
    blobs = []
    meta = []
    for fname, targets in wanted:
        buf = open(os.path.join(UCODE_DIR, fname), "rb").read()
        parsed = {}
        off = 0
        while off + 48 <= len(buf):
            hdr_ver, rev, date, sig, csum, ldr_ver, plat, dsz, tsz = struct.unpack_from("<IIIIIIIII", buf, off)
            actual_tsz = tsz if tsz else 2048
            blob = buf[off : off + actual_tsz]
            assert hdr_ver == 1 and ldr_ver == 1
            assert dword_sum(blob) == 0, f"Microcode checksum failed in {fname}"
            parsed[(sig, plat)] = (rev, date, actual_tsz, blob)
            off += actual_tsz
        for sig, plat in targets:
            assert (sig, plat) in parsed, f"Missing (0x{sig:06X}, 0x{plat:02X}) in {fname}"
            rev, date, actual_tsz, blob = parsed[(sig, plat)]
            blobs.append(blob)
            y = date & 0xFFFF
            mm = (date >> 24) & 0xFF
            dd = (date >> 16) & 0xFF
            meta.append((sig, plat, rev, f"{y:04x}-{mm:02x}-{dd:02x}", actual_tsz))
    return b"".join(blobs), meta


def simulate_bootblock_ucode_lookup(rom, target_sig, target_plat_bit):
    """Simulate Bootblock 0xf18a4..0xf1949 exact microcode matching."""
    esi = 0x99550
    edi = 0x99550 + struct.unpack_from("<I", rom, 0x9953C)[0] - 8
    while esi < edi:
        hdr_ver, rev, date, sig, csum, ldr_ver, plat, dsz, tsz = struct.unpack_from("<IIIIIIIII", rom, esi)
        if sig == target_sig and (plat & target_plat_bit) != 0:
            return rev, esi
        if hdr_ver != 1:
            break
        ebx = tsz if tsz != 0 else 0x800
        if ebx & 0x7FF:
            ebx = (ebx + 0x800) & 0xFFFFF800
        esi += ebx
    return None, None


# Official 2016+ flat Dell wordmark subpaths (omitting the outer circle from Dell_logo_2016.svg)
DELL_2016_WORDMARK_SVG_PATH = (
    "m33.479 27.059-8.942 6.879c-0.917-3.44-3.899-5.963-7.568-5.963h-6.4199v15.822h6.4199"
    "c3.6688 0 6.8785-2.5234 7.5664-5.9629l8.9434 6.8789 8.9434-6.8789v5.9629h10.088v-3.2109"
    "h-6.6484v-12.611h-3.6699v5.9609l-8.4844 6.8809-1.835-1.606 4.129-3.211 4.3555-3.4395"
    "-2.5215-2.0625-8.4844 6.6484-1.834-1.6055 8.4844-6.4199-2.5234-2.0625z"
    "m-19.49 4.125h2.752c0.57325 0 1.1325 0.13072 1.6484 0.36719 0.51592 0.23647 0.9874 0.57983 "
    "1.3887 1.0098 0.40128 0.42994 0.73164 0.94498 0.96094 1.5254s0.35742 1.2262 0.35742 1.9141"
    "c0 0.63058-0.11479 1.2467-0.32617 1.8164-0.21139 0.56967-0.51931 1.0928-0.90625 1.5371"
    "-0.38694 0.44427-0.85223 0.81007-1.3789 1.0645-0.52667 0.25438-1.1136 0.39648-1.7441 0.39648"
    "h-2.752v-9.6309z"
    "m49.987 9.4031v3.2102h-10.089v-15.822h3.6688v12.611h6.4204z"
)


def _trace_svg_path(ctx, d):
    """Parse and trace SVG path commands (M/L/H/V/C/S/Z, abs & rel) onto a pycairo Context."""
    tokens = re.findall(r"[MmLlHhVvCcSsZz]|[-+]?(?:\d*\.\d+|\d+\.?)(?:[eE][-+]?\d+)?", d)
    i = 0
    cmd = None
    cx = cy = 0.0
    sx = sy = 0.0
    prev_cp2x = prev_cp2y = 0.0
    prev_cmd = None

    def next_f():
        nonlocal i
        v = float(tokens[i])
        i += 1
        return v

    def is_num():
        return i < len(tokens) and tokens[i] not in "MmLlHhVvCcSsZz"

    while i < len(tokens):
        if tokens[i] in "MmLlHhVvCcSsZz":
            cmd = tokens[i]
            i += 1
        if cmd in ("Z", "z"):
            ctx.close_path()
            cx, cy = sx, sy
            prev_cmd = cmd
            cmd = None
            continue
        while is_num():
            if cmd in ("M", "m"):
                x, y = next_f(), next_f()
                if cmd == "m":
                    x += cx
                    y += cy
                ctx.move_to(x, y)
                cx, cy = x, y
                sx, sy = x, y
                prev_cmd = cmd
                cmd = "l" if cmd == "m" else "L"
            elif cmd in ("L", "l"):
                x, y = next_f(), next_f()
                if cmd == "l":
                    x += cx
                    y += cy
                ctx.line_to(x, y)
                cx, cy = x, y
                prev_cmd = cmd
            elif cmd in ("H", "h"):
                x = next_f()
                if cmd == "h":
                    x += cx
                ctx.line_to(x, cy)
                cx = x
                prev_cmd = cmd
            elif cmd in ("V", "v"):
                y = next_f()
                if cmd == "v":
                    y += cy
                ctx.line_to(cx, y)
                cy = y
                prev_cmd = cmd
            elif cmd in ("C", "c"):
                x1, y1, x2, y2, x, y = next_f(), next_f(), next_f(), next_f(), next_f(), next_f()
                if cmd == "c":
                    x1 += cx
                    y1 += cy
                    x2 += cx
                    y2 += cy
                    x += cx
                    y += cy
                ctx.curve_to(x1, y1, x2, y2, x, y)
                prev_cp2x, prev_cp2y = x2, y2
                cx, cy = x, y
                prev_cmd = cmd
            elif cmd in ("S", "s"):
                x2, y2, x, y = next_f(), next_f(), next_f(), next_f()
                if cmd == "s":
                    x2 += cx
                    y2 += cy
                    x += cx
                    y += cy
                if prev_cmd in ("C", "c", "S", "s"):
                    x1 = 2.0 * cx - prev_cp2x
                    y1 = 2.0 * cy - prev_cp2y
                else:
                    x1, y1 = cx, cy
                ctx.curve_to(x1, y1, x2, y2, x, y)
                prev_cp2x, prev_cp2y = x2, y2
                cx, cy = x, y
                prev_cmd = cmd


def render_modern_dell_logo_pcx(orig_mod0e):
    """Render an 800x600 8-bit PCX with the flat 2016+ white Dell wordmark on pure black."""
    mfr, ver, enc, bpp, xmin, ymin, xmax, ymax = struct.unpack_from("<BBBBHHHH", orig_mod0e, 0)
    bpl = struct.unpack_from("<H", orig_mod0e, 66)[0]
    assert (mfr, ver, enc, bpp) == (0x0A, 5, 1, 8) and (xmax - xmin + 1, ymax - ymin + 1) == (800, 600)
    assert bpl == 800 and orig_mod0e[-769] == 0x0C
    pal = orig_mod0e[-768:]
    assert (pal[255 * 3], pal[255 * 3 + 1], pal[255 * 3 + 2]) == (0, 0, 0)

    # Measure SVG wordmark extents
    tmp_surf = cairo.ImageSurface(cairo.FORMAT_A8, 1, 1)
    tmp_ctx = cairo.Context(tmp_surf)
    _trace_svg_path(tmp_ctx, DELL_2016_WORDMARK_SVG_PATH)
    x0, y0, x1, y1 = tmp_ctx.path_extents()
    cx_svg = (x0 + x1) / 2.0
    cy_svg = (y0 + y1) / 2.0
    scale = 6.0  # ~320 px wide x ~95 px tall centered at (400, 245)

    surf = cairo.ImageSurface(cairo.FORMAT_A8, 800, 600)
    ctx = cairo.Context(surf)
    ctx.set_fill_rule(cairo.FILL_RULE_EVEN_ODD)
    ctx.set_antialias(cairo.ANTIALIAS_BEST)
    ctx.set_source_rgba(1.0, 1.0, 1.0, 1.0)
    ctx.translate(400.0, 245.0)
    ctx.scale(scale, scale)
    ctx.translate(-cx_svg, -cy_svg)
    _trace_svg_path(ctx, DELL_2016_WORDMARK_SVG_PATH)
    ctx.fill()
    surf.flush()

    stride = surf.get_stride()
    raw_a8 = bytes(surf.get_data())

    # Map grayscale intensities to pure grayscale entries in the original 256-color palette
    gray_entries = [(i, pal[i * 3]) for i in range(256) if pal[i * 3] == pal[i * 3 + 1] == pal[i * 3 + 2]]
    assert any(rgb == 255 for _, rgb in gray_entries)
    lut = [255] + [min(gray_entries, key=lambda e, v=v: abs(e[1] - v))[0] for v in range(1, 256)]

    indexed = bytearray(800 * 600)
    for y in range(600):
        row_src = raw_a8[y * stride : y * stride + 800]
        dst_off = y * 800
        for x in range(800):
            indexed[dst_off + x] = lut[row_src[x]]

    # Encode row-by-row ZSoft PCX RLE (preserving exact 128-byte header & 768-byte palette)
    rle = bytearray()
    for y in range(600):
        row = indexed[y * 800 : (y + 1) * 800]
        x = 0
        while x < 800:
            val = row[x]
            run = 1
            while x + run < 800 and run < 63 and row[x + run] == val:
                run += 1
            if run > 1 or val >= 0xC0:
                rle.append(0xC0 | run)
                rle.append(val)
            else:
                rle.append(val)
            x += run

    new_pcx = bytes(orig_mod0e[:128]) + bytes(rle) + b"\x0c" + pal
    chk_img = Image.open(io.BytesIO(new_pcx))
    assert chk_img.size == (800, 600) and chk_img.mode == "P"
    assert chk_img.tobytes() == bytes(indexed), "PCX round-trip pixel mismatch!"
    return new_pcx


def main():
    os.makedirs(OUT_DIR, exist_ok=True)

    # Step 1: Extract original 851D1P46.BIN
    print("[Step 1] Extracting original 851D1P46.BIN...")
    exe_data = open(EXE_PATH, "rb").read()
    idx = exe_data.find(b"$_BIN_FILE_$")
    assert idx != -1
    comp_exe_sz = struct.unpack_from("<I", exe_data, idx + 12)[0]
    raw_dec = zlib.decompress(exe_data[idx + 16 : idx + 16 + comp_exe_sz])
    assert len(raw_dec) == 0x100130
    orig_rom = raw_dec[0x130:]
    assert len(orig_rom) == 0x100000

    orig_path = os.path.join(OUT_DIR, "851D1P46_ORIG.BIN")
    with open(orig_path, "wb") as f:
        f.write(orig_rom)
    print(f"  Wrote {orig_path} ({len(orig_rom)} bytes, sha256={hashlib.sha256(orig_rom).hexdigest()})")

    # Step 2: Self-test LH5 compressor on original mod1b
    print("\n[Step 2] Self-testing C LH5 compressor on original Module 0x1B...")
    orig_1b_sz32 = struct.unpack_from("<I", orig_rom, 0x00008)[0]
    orig_1b_comp, orig_1b_uncomp = struct.unpack_from("<II", orig_rom, 0x0001C)
    assert orig_1b_sz32 == 192300 and orig_1b_comp == 192297 and orig_1b_uncomp == 421993
    mod1b_orig = decode_lh5(orig_rom[0x00024 : 0x0001C + orig_1b_comp], orig_1b_uncomp)
    assert len(mod1b_orig) == 421993

    recomp_orig = compress_lh5(mod1b_orig)
    assert 8 + len(recomp_orig) <= 192300, f"Original recomp too big: {8 + len(recomp_orig)}"
    verify_lh5_with_7z_and_python(recomp_orig, mod1b_orig, "Self-test original mod1b")

    # Step 3: Patch Module 0x1B (512 MB GPU Frame Buffer + v2 Setup unlocks & ACPI v2.0 default)
    print("\n[Step 3] Patching Module 0x1B (v2: 512 MB GPU FB + Setup unlocks + ACPI v2.0 default)...")
    mod1b = bytearray(mod1b_orig)

    patches = [
        (0x17824, b"\xbb\x04\x00", b"\xbb\x05\x00", "POST auto-sizing ceiling: 256MB (4) -> 512MB (5)"),
        (0x3606F, b"\xbb\x04\x00", b"\xbb\x05\x00", "Setup callback auto-sizing ceiling: 256MB (4) -> 512MB (5)"),
        (0x36035, b"\x74\x0c", b"\xeb\x0c", "Unlock Setup Frame Buffer Size menu (je -> jmp)"),
        (0x17329, b"\x74\x03", b"\xeb\x03", "Prevent POST from overwriting manual FB choice (je -> jmp)"),
        (0x00F2C, b"\x3a", b"\x3d", "CMOS default byte 0x9c token 0x34e0: 64MB (2) -> 512MB (5)"),
        (0x00F33, b"\x2e", b"\x6e", "CMOS default byte 0xa3 token 0x251e (ACPI Version): v1.0 (0) -> v2.0 (1)"),
        (0x00ABA, b"A10  10/29/2010\x00", b"A11  12/07/2026\x00", "Setup System Info BIOS Version & Date: A10 10/29/2010 -> A11 12/07/2026"),
        (0x00AFA, b"A10\x00", b"A11\x00", "F000 Dell BIOS Version string: A10 -> A11"),
        (0x0F7BA, b"10/29/10", b"12/07/26", "AMIBIOS F000 header date: 10/29/10 -> 12/07/26"),
        (0x0F83A, b"102910", b"120726", "AMIBIOS ID string date: 102910 -> 120726"),
        (0x1039F, b"10/29/10\x00", b"12/07/26\x00", "Runtime F000:FFF5 BIOS date: 10/29/10 -> 12/07/26"),
        (0x4AC3D, b"A10\x00Studio One\x00", b"A11\x00Studio One\x00", "POST / F12 Splash Banner Version: A10 -> A11"),
    ]
    for off, old, new, desc in patches:
        actual = bytes(mod1b[off : off + len(old)])
        assert actual == old, f"Mismatch at {hex(off)}: expected {old.hex()}, got {actual.hex()}"
        mod1b[off : off + len(old)] = new
        print(f"  Patched 0x{off:05x}: {old.hex()} -> {new.hex()} ({desc})")

    # Relocate & expand Advanced Chipset Settings and Advanced Settings into the dead/unreferenced
    # PATA IDE Setup pages (0x32a49..0x32c08, strictly before SATA0 at 0x32c09).
    SETUP_BASE = 0x31B69
    assert bytes(mod1b[0x32A49:0x32A51]) == bytes.fromhex("4401930144006c01"), "Expected Primary IDE Master at 0x32a49"
    assert bytes(mod1b[0x32C09:0x32C11]) == bytes.fromhex("4401930144007101"), "Expected SATA0 at 0x32c09"

    adv_chipset_orig = bytes(mod1b[0x32DED:0x32E0C])
    assert adv_chipset_orig == bytes.fromhex(
        "4401930144008501430141f80a410a0b41af0c41b80c41070a419e0d41ac0d"
    ), f"Unexpected Advanced Chipset Settings bytes: {adv_chipset_orig.hex()}"
    adv_chipset_new = adv_chipset_orig + bytes.fromhex("41190a41d00c00")  # + Frame Buffer Size (0x0a19), + HPET (0x0cd0)
    assert len(adv_chipset_new) == 38

    adv_settings_orig = bytes(mod1b[0x32A28:0x32A46])
    assert adv_settings_orig == bytes.fromhex(
        "44019301440069014301421800016a1283006a01421a00016e1383006b01"
    ), f"Unexpected Advanced Settings bytes: {adv_settings_orig.hex()}"
    adv_settings_new = adv_settings_orig + bytes.fromhex(
        "42860101a41283008601"  # SUBMENU 'Performance Options' -> 0x12a4 (@0x32e0d)
        "428b01010c1383008b01"  # SUBMENU 'General ACPI Configuration' -> 0x130c (@0x32e75)
        "428c01011d1383008c01"  # SUBMENU 'Advanced ACPI Configuration' -> 0x131d (@0x32e86)
        "430000"                # SEP(0) + terminator
    )
    assert len(adv_settings_new) == 63

    adv_chipset_addr = 0x32A49
    adv_settings_addr = adv_chipset_addr + len(adv_chipset_new)  # 0x32a6f
    zero_start = adv_settings_addr + len(adv_settings_new)       # 0x32aae
    assert adv_settings_addr == 0x32A6F and zero_start == 0x32AAE and zero_start < 0x32C09

    mod1b[adv_chipset_addr:adv_settings_addr] = adv_chipset_new
    mod1b[adv_settings_addr:zero_start] = adv_settings_new
    mod1b[zero_start:0x32C09] = b"\x00" * (0x32C09 - zero_start)
    assert bytes(mod1b[0x32C09:0x32C11]) == bytes.fromhex("4401930144007101"), "SATA0 clobbered!"
    print(f"  Placed expanded Advanced Chipset Settings @ 0x{adv_chipset_addr:05x} (rel 0x{adv_chipset_addr - SETUP_BASE:04x}, {len(adv_chipset_new)}B)")
    print(f"  Placed expanded Advanced Settings         @ 0x{adv_settings_addr:05x} (rel 0x{adv_settings_addr - SETUP_BASE:04x}, {len(adv_settings_new)}B)")
    print(f"  Zeroed unused PATA IDE page tail          @ 0x{zero_start:05x}..0x32c09 ({0x32C09 - zero_start}B)")

    main_ptrs = [
        (0x3296E, b"\xbf\x0e", b"\x06\x0f", "Main Menu 'Advanced BIOS Features' -> 0x0f06 (0x32a6f)"),
        (0x32978, b"\x84\x12", b"\xe0\x0e", "Main Menu 'Advanced Chipset Features' -> 0x0ee0 (0x32a49)"),
    ]
    for off, old, new, desc in main_ptrs:
        actual = bytes(mod1b[off : off + len(old)])
        assert actual == old, f"Mismatch at {hex(off)}: expected {old.hex()}, got {actual.hex()}"
        mod1b[off : off + len(old)] = new
        print(f"  Patched 0x{off:05x}: {old.hex()} -> {new.hex()} ({desc})")

    assert len(mod1b) == 421993
    mod1b_patched = bytes(mod1b)
    comp_stream = compress_lh5(mod1b_patched)
    comp_sz = 8 + len(comp_stream)
    assert comp_sz <= 192300, f"Patched mod1b too large: {comp_sz} > 192300"
    verify_lh5_with_7z_and_python(comp_stream, mod1b_patched, "Patched mod1b")

    print("\n  Disassembly check on round-trip decoded patched mod1b:")
    rt_mod1b = decode_lh5(comp_stream, len(mod1b_patched))
    print("  --- 0x17320..0x17340 ---")
    print(disasm16(rt_mod1b[0x17320:0x17340], 0x17320))
    print("  --- 0x17815..0x17835 ---")
    print(disasm16(rt_mod1b[0x17815:0x17835], 0x17815))
    print("  --- 0x36028..0x3607c ---")
    print(disasm16(rt_mod1b[0x36028:0x3607c], 0x36028))

    rom = bytearray(orig_rom)
    new_sz32 = (comp_sz + 3) & ~3
    assert new_sz32 <= 192300
    struct.pack_into("<I", rom, 0x00008, new_sz32)
    struct.pack_into("<I", rom, 0x0000C, 0)
    struct.pack_into("<II", rom, 0x0001C, comp_sz, len(mod1b_patched))
    rom[0x00024 : 0x00024 + len(comp_stream)] = comp_stream
    # Pad remainder up to next module at 0x2ef48 with 0xFF
    rom[0x00024 + len(comp_stream) : 0x2EF48] = b"\xFF" * (0x2EF48 - (0x00024 + len(comp_stream)))
    # Recompute 32-bit DWORD checksum of Module 0x1B (0x00008 .. 0x00008 + 20 + new_sz32)
    s1b = dword_sum(rom[0x00008 : 0x00008 + 20 + new_sz32])
    struct.pack_into("<I", rom, 0x0000C, (-s1b) & 0xFFFFFFFF)
    assert dword_sum(rom[0x00008 : 0x00008 + 20 + new_sz32]) == 0

    # Step 4: Patch Module 0x11 (Microcodes)
    print("\n[Step 4] Patching Module 0x11 with holistic LGA775 + LGA771 Xeon microcodes...")
    ucode_payload, ucode_meta = load_selected_microcodes()
    orig_11_sz32 = struct.unpack_from("<I", orig_rom, 0x9953C)[0]
    assert orig_11_sz32 == 0x19808  # 104456 bytes (0x99550..0xb2d58)
    assert len(ucode_payload) == 81920 and len(ucode_payload) <= orig_11_sz32
    assert (0x99550 % 16) == 0

    rom[0x99550 : 0x99550 + len(ucode_payload)] = ucode_payload
    rom[0x99550 + len(ucode_payload) : 0xB2D58] = b"\x00" * (0xB2D58 - (0x99550 + len(ucode_payload)))
    struct.pack_into("<I", rom, 0x99540, 0)
    s11 = dword_sum(rom[0x9953C : 0xB2D58])
    struct.pack_into("<I", rom, 0x99540, (-s11) & 0xFFFFFFFF)
    assert dword_sum(rom[0x9953C : 0xB2D58]) == 0

    for sig, plat, rev, dt, sz in ucode_meta:
        print(f"  Microcode CPUID=0x{sig:06X} Plat=0x{plat:02X} Rev=0x{rev:04X} Date={dt} Size={sz}")

    # Step 4b: Patch Module 0x06 (SMBIOS / DMI _AMIDMI_ at 0x98998) for A11 (12/07/2026) OS reporting
    print("\n[Step 4b] Patching Module 0x06 (SMBIOS/DMI Type 0 BIOS Version -> A11, Date -> 12/07/2026)...")
    orig_06_sz32, _, _, _, orig_06_sz16, orig_06_mid, _, _ = struct.unpack_from("<IIHHHBB4s", orig_rom, 0x98998)
    orig_06_comp, orig_06_uncomp = struct.unpack_from("<II", orig_rom, 0x989AC)
    assert orig_06_mid == 0x06 and orig_06_sz32 == 592 and orig_06_sz16 == 592
    assert orig_06_comp == 589 and orig_06_uncomp == 2175
    assert orig_rom[0x98BFC:0x99000] == b"\xFF" * 1028

    mod06_orig = decode_lh5(orig_rom[0x989B4 : 0x989AC + orig_06_comp], orig_06_uncomp)
    assert len(mod06_orig) == 2175
    assert mod06_orig[0x28:0x41] == b"Dell Inc.\x00A10\x0010/29/2010\x00", f"Unexpected mod06 Type 0: {mod06_orig[0x28:0x41]!r}"
    mod06 = bytearray(mod06_orig)
    mod06[0x32:0x41] = b"A11\x0012/07/2026\x00"
    mod06_patched = bytes(mod06)

    comp06_stream = compress_lh5(mod06_patched)
    comp06_sz = 8 + len(comp06_stream)
    new_06_sz32 = (comp06_sz + 3) & ~3
    assert 0x989AC + new_06_sz32 <= 0x99000, f"Patched mod06 overflows slot: 0x{0x989AC + new_06_sz32:x} > 0x99000"
    verify_lh5_with_7z_and_python(comp06_stream, mod06_patched, "Patched mod06 (SMBIOS A11)")

    struct.pack_into("<I", rom, 0x98998, new_06_sz32)
    struct.pack_into("<I", rom, 0x9899C, 0)
    struct.pack_into("<H", rom, 0x989A4, new_06_sz32)
    struct.pack_into("<II", rom, 0x989AC, comp06_sz, len(mod06_patched))
    rom[0x989B4 : 0x989B4 + len(comp06_stream)] = comp06_stream
    rom[0x989B4 + len(comp06_stream) : 0x99000] = b"\xFF" * (0x99000 - (0x989B4 + len(comp06_stream)))
    s06 = dword_sum(rom[0x98998 : 0x98998 + 20 + new_06_sz32])
    struct.pack_into("<I", rom, 0x9899C, (-s06) & 0xFFFFFFFF)
    assert dword_sum(rom[0x98998 : 0x98998 + 20 + new_06_sz32]) == 0
    print(f"  [OK] Module 0x06 updated (sz32={new_06_sz32}, comp_sz={comp06_sz}, dword_sum=0x00000000)")

    # Step 4c: Patch Module 0x0E (800x600 Boot Splash PCX @ 0x94C04..0x979E0 -> Modern 2016+ Dell Logo)
    print("\n[Step 4c] Patching Module 0x0E (800x600 Boot Splash PCX -> Modern 2016+ Dell Wordmark)...")
    orig_0e_sz32, _, _, _, orig_0e_sz16, orig_0e_mid, _, _ = struct.unpack_from("<IIHHHBB4s", orig_rom, 0x94C04)
    orig_0e_comp, orig_0e_uncomp = struct.unpack_from("<II", orig_rom, 0x94C18)
    assert orig_0e_mid == 0x0E and orig_0e_sz32 == 11720 and orig_0e_sz16 == 11720
    assert orig_0e_comp == 11719 and orig_0e_uncomp == 31947

    mod0e_orig = decode_lh5(orig_rom[0x94C20 : 0x94C18 + orig_0e_comp], orig_0e_uncomp)
    assert len(mod0e_orig) == 31947
    mod0e_patched = render_modern_dell_logo_pcx(mod0e_orig)
    assert len(mod0e_patched) <= orig_0e_uncomp, f"Patched PCX larger than original buffer: {len(mod0e_patched)} > {orig_0e_uncomp}"

    comp0e_stream = compress_lh5(mod0e_patched)
    comp0e_sz = 8 + len(comp0e_stream)
    new_0e_sz32 = (comp0e_sz + 3) & ~3
    assert new_0e_sz32 <= 11720, f"Patched mod0e overflows slot: {new_0e_sz32} > 11720"
    verify_lh5_with_7z_and_python(comp0e_stream, mod0e_patched, "Patched mod0e (Modern Dell Logo PCX)")

    struct.pack_into("<I", rom, 0x94C04, new_0e_sz32)
    struct.pack_into("<I", rom, 0x94C08, 0)
    struct.pack_into("<H", rom, 0x94C10, new_0e_sz32)
    struct.pack_into("<II", rom, 0x94C18, comp0e_sz, len(mod0e_patched))
    rom[0x94C20 : 0x94C20 + len(comp0e_stream)] = comp0e_stream
    rom[0x94C20 + len(comp0e_stream) : 0x979E0] = b"\xFF" * (0x979E0 - (0x94C20 + len(comp0e_stream)))
    s0e = dword_sum(rom[0x94C04 : 0x94C04 + 20 + new_0e_sz32])
    struct.pack_into("<I", rom, 0x94C08, (-s0e) & 0xFFFFFFFF)
    assert dword_sum(rom[0x94C04 : 0x94C04 + 20 + new_0e_sz32]) == 0
    print(f"  [OK] Module 0x0E updated (uncomp={len(mod0e_patched)}B, sz32={new_0e_sz32}, comp_sz={comp0e_sz}, dword_sum=0x00000000)")

    # Step 4d: Update AMIBIOSC0800 Main-BIOS 32-bit DWORD checksum @ 0xDFFF8
    print("\n[Step 4d] Updating AMIBIOSC0800 Main-BIOS checksum @ 0xDFFF8...")
    orig_dfff8 = struct.unpack_from("<I", orig_rom, 0xDFFF8)[0]
    struct.pack_into("<I", rom, 0xDFFF8, 0)
    shadow_s = bootblock_shadow_sum(rom)
    new_dfff8 = (-shadow_s) & 0xFFFFFFFF
    struct.pack_into("<I", rom, 0xDFFF8, new_dfff8)
    assert bootblock_shadow_sum(rom) == 0
    print(f"  [OK] Updated AMIBIOSC0800 Main-BIOS checksum @ 0xDFFF8: 0x{orig_dfff8:08X} -> 0x{new_dfff8:08X} (shadow_sum=0x00000000)")

    # Step 5: Comprehensive Final Verification
    print("\n[Step 5] Running comprehensive verification...")
    final_rom = bytes(rom)
    assert len(final_rom) == 0x100000

    mods = walk_amibios8_modules(final_rom)
    assert len(mods) == 21, f"Expected 21 modules, got {len(mods)}"
    for idx_m, (hdr_pos, mid, flg, total, dsum) in enumerate(mods):
        assert dsum == 0, f"Module {idx_m} (0x{mid:02x}) failed dword_sum: 0x{dsum:08x}"
    print(f"  [OK] All {len(mods)} AMIBIOS8 modules linked cleanly and have dword_sum == 0x00000000")

    assert final_rom[0xF0000:0x100000] == orig_rom[0xF0000:0x100000], "Bootblock modified!"
    assert dword_sum(final_rom[0xF0000:0x100000]) == 0
    assert final_rom[0xD0000:0xDFFEA] == orig_rom[0xD0000:0xDFFEA], "NVMM/AMIBIOSC region modified!"
    assert final_rom[0xDFFEA:0xDFFF8] == orig_rom[0xDFFEA:0xDFFF8], "AMIBIOSC0800 header modified!"
    assert final_rom[0xDFFFC:0xE0000] == orig_rom[0xDFFFC:0xE0000], "AMIBIOSC0800 module head modified!"
    assert bootblock_shadow_sum(orig_rom) == 0, "Original ROM failed Bootblock shadow checksum!"
    assert bootblock_shadow_sum(final_rom) == 0, "Final ROM failed Bootblock shadow checksum!"
    print("  [OK] Bootblock (0xF0000..0x100000), NVMM (0xD0000..0xDFFEA), and Bootblock shadow sum (0x00000000) verified")

    test_cpus = [
        ("E5300 R0 (0x1067A, Plat 0x01)", 0x01067A, 0x01, 0x0A0B),
        ("E5300 M0 / E5200 / E8400 C0 (0x10676, Plat 0x01)", 0x010676, 0x01, 0x060F),
        ("Q8200 M1 (0x10676, Plat 0x10)", 0x010676, 0x10, 0x060F),
        ("Q9550 C1 (0x10677, Plat 0x10)", 0x010677, 0x10, 0x070A),
        ("Q9550S / Q9650 / Q8400 / E8600 (0x1067A, Plat 0x10)", 0x01067A, 0x10, 0x0A0B),
        ("Xeon E5450 E0 SLBBM / L5430 / L5420 (0x1067A, Plat 0x40)", 0x01067A, 0x40, 0x0A0B),
        ("Xeon E5450 E0 SLBBM (0x1067A, Plat 0x04)", 0x01067A, 0x04, 0x0A0B),
        ("Xeon E5450 C0 SLANQ (0x10676, Plat 0x40)", 0x010676, 0x40, 0x060F),
        ("Q6600 G0 (0x0006FB, Plat 0x10)", 0x0006FB, 0x10, 0x00BA),
    ]
    for label, sig, pbit, exp_rev in test_cpus:
        rev, pos = simulate_bootblock_ucode_lookup(final_rom, sig, pbit)
        assert rev == exp_rev, f"{label}: expected rev 0x{exp_rev:04X}, got {rev}"
        print(f"  [OK] Bootblock loader matched {label} -> Rev 0x{rev:04X} at 0x{pos:05X}")

    # Re-extract 1B from final_rom and verify
    f_comp, f_uncomp = struct.unpack_from("<II", final_rom, 0x0001C)
    f_stream = final_rom[0x00024 : 0x0001C + f_comp]
    verify_lh5_with_7z_and_python(f_stream, mod1b_patched, "Final ROM Module 0x1B re-extraction")

    # Round-trip decode mod1b + mod21 from final_rom and verify Setup menus & CMOS defaults
    rt_final_1b = decode_lh5(f_stream, f_uncomp)
    mod21_hdr = next(h for h, mid, _, _, _ in mods if mid == 0x21)
    m21_comp, m21_uncomp = struct.unpack_from("<II", final_rom, mod21_hdr + 20)
    rt_final_21 = decode_lh5(final_rom[mod21_hdr + 28 : mod21_hdr + 20 + m21_comp], m21_uncomp)
    off0_21 = struct.unpack_from("<H", rt_final_21, 0x18)[0]

    def get_str(sid):
        tbl_off = 0x18 + sid * 2
        assert tbl_off + 2 <= 0x18 + off0_21, f"Bad string ID 0x{sid:04x}"
        o = struct.unpack_from("<H", rt_final_21, tbl_off)[0] + 0x18
        end = rt_final_21.find(b"\x00", o)
        return rt_final_21[o:end].decode("latin1", errors="replace")

    def read_cmos_def(tok):
        bit_off = tok & 0xFFF
        bit_len = (tok >> 12) or 16
        cmos_b = bit_off >> 3
        bit_p = bit_off & 7
        assert cmos_b >= 0x10
        raw16 = struct.unpack_from("<H", rt_final_1b, 0xEA0 + (cmos_b - 0x10))[0]
        return (raw16 >> bit_p) & ((1 << bit_len) - 1)

    def parse_setup_page(start_abs):
        p = start_abs
        submenus = []
        items = []
        hdrs = []
        while p < 0x33100:
            op = rt_final_1b[p]
            if op == 0x00:
                return hdrs, submenus, items, p + 1
            elif op == 0x44:
                hdrs.append(get_str(struct.unpack_from("<H", rt_final_1b, p + 2)[0]))
                p += 4
            elif op == 0x43:
                p += 2
            elif op == 0x41:
                rel = struct.unpack_from("<H", rt_final_1b, p + 1)[0]
                ip = SETUP_BASE + rel
                tsid, tok = struct.unpack_from("<HH", rt_final_1b, ip + 1)
                items.append((get_str(tsid), tok, rel))
                p += 3
            elif op == 0x45:
                p += 6
            elif op == 0x42:
                sid = struct.unpack_from("<H", rt_final_1b, p + 1)[0]
                kind = rt_final_1b[p + 3]
                if kind == 0x01:
                    tgt = struct.unpack_from("<H", rt_final_1b, p + 4)[0]
                    flg = struct.unpack_from("<H", rt_final_1b, p + 6)[0]
                    submenus.append((get_str(sid), SETUP_BASE + tgt))
                    p += 8 + (2 if (flg & 0x80) else 0) + (2 if (flg & 0x20) else 0)
                elif kind == 0x06:
                    p += 12
                    if rt_final_1b[p] not in (0x00, 0x41, 0x42, 0x43, 0x44, 0x45):
                        p += 2
                else:
                    raise AssertionError(f"Unexpected 0x42 kind {kind} at 0x{p:05x}")
            else:
                raise AssertionError(f"Unexpected setup op 0x{op:02x} at 0x{p:05x}")
        raise AssertionError(f"Unterminated setup page from 0x{start_abs:05x}")

    _, main_subs, _, _ = parse_setup_page(0x32956)
    main_map = {name: addr for name, addr in main_subs}
    assert "Advanced BIOS Features" in main_map and "Advanced Chipset Features" in main_map and "Standard CMOS Features" in main_map

    _, adv_subs, _, _ = parse_setup_page(main_map["Advanced BIOS Features"])
    adv_sub_names = [n for n, _ in adv_subs]
    assert adv_sub_names == [
        "CPU Feature",
        "USB Device Setting",
        "Performance Options",
        "General ACPI Configuration",
        "Advanced ACPI Configuration",
    ], f"Unexpected Advanced BIOS submenus: {adv_sub_names}"

    _, _, chip_items, _ = parse_setup_page(main_map["Advanced Chipset Features"])
    chip_item_names = [n for n, _, _ in chip_items]
    assert "Frame Buffer Size" in chip_item_names and "SouthBridge ACPI HPET TABLE" in chip_item_names, chip_item_names

    _, perf_subs, perf_items, _ = parse_setup_page(dict(adv_subs)["Performance Options"])
    assert len(perf_items) >= 10, f"Unexpected Performance Options items: {perf_items}"
    _, _, gen_acpi_items, _ = parse_setup_page(dict(adv_subs)["General ACPI Configuration"])
    assert len(gen_acpi_items) == 2
    _, _, adv_acpi_items, _ = parse_setup_page(dict(adv_subs)["Advanced ACPI Configuration"])
    assert [n for n, _, _ in adv_acpi_items][0] == "ACPI Version Features"

    _, std_subs, _, _ = parse_setup_page(main_map["Standard CMOS Features"])
    std_sub_names = [n.strip() for n, _ in std_subs]
    assert std_sub_names == ["SATA0", "SATA1", "AHCI Port0", "AHCI Port1"], f"Standard CMOS broken: {std_sub_names}"
    for sname, saddr in std_subs:
        parse_setup_page(saddr)

    print(f"  [OK] Round-trip Setup Advanced BIOS Features -> {adv_sub_names}")
    print(f"  [OK] Round-trip Setup Advanced Chipset Features -> {chip_item_names}")
    print(f"  [OK] Round-trip Setup Standard CMOS Features -> {std_sub_names}")

    cmos_checks = [
        ("Frame Buffer Size", 0x34E0, 5),
        ("SATA Mode select", 0x251C, 2),
        ("ACPI Version Features", 0x251E, 1),
        ("Onboard LAN Controller", 0x15A7, 0),
        ("Onboard LAN Boot ROM", 0x15A8, 1),
    ]
    for label, tok, exp in cmos_checks:
        got = read_cmos_def(tok)
        assert got == exp, f"{label} (0x{tok:04x}): expected {exp}, got {got}"
        print(f"  [OK] CMOS default {label} (0x{tok:04x}) == {got}")

    assert rt_final_1b[0x00ABA:0x00ACA] == b"A11  12/07/2026\x00"
    assert rt_final_1b[0x00AFA:0x00AFE] == b"A11\x00"
    assert rt_final_1b[0x0F7BA:0x0F7C2] == b"12/07/26"
    assert rt_final_1b[0x0F83A:0x0F840] == b"120726"
    assert rt_final_1b[0x1039F:0x103A8] == b"12/07/26\x00"
    assert rt_final_1b[0x4AC3D:0x4AC4C] == b"A11\x00Studio One\x00"
    assert rt_final_1b[0x09A41:0x09A58] == b"A10$102910$D1$Pinehurst", "Unexpected $FB$B2$ string"
    print("  [OK] Module 0x1B A11 + 12/07/2026 branding verified (Setup, F000, AMIBIOS ID, F000:FFF5, Splash); $FB$B2$A10$ preserved")

    f06_comp, f06_uncomp = struct.unpack_from("<II", final_rom, 0x989AC)
    f06_stream = final_rom[0x989B4 : 0x989AC + f06_comp]
    verify_lh5_with_7z_and_python(f06_stream, mod06_patched, "Final ROM Module 0x06 re-extraction")
    rt_final_06 = decode_lh5(f06_stream, f06_uncomp)
    assert rt_final_06[0x28:0x41] == b"Dell Inc.\x00A11\x0012/07/2026\x00"
    print("  [OK] Module 0x06 SMBIOS Type 0 BIOS Version == 'A11', Release Date == '12/07/2026'")

    f0e_comp, f0e_uncomp = struct.unpack_from("<II", final_rom, 0x94C18)
    f0e_stream = final_rom[0x94C20 : 0x94C18 + f0e_comp]
    verify_lh5_with_7z_and_python(f0e_stream, mod0e_patched, "Final ROM Module 0x0E re-extraction")
    rt_final_0e = decode_lh5(f0e_stream, f0e_uncomp)
    rt_img = Image.open(io.BytesIO(rt_final_0e))
    assert rt_img.size == (800, 600) and rt_img.mode == "P"
    preview_path = PREVIEW_PATH
    os.makedirs(os.path.dirname(preview_path) or ".", exist_ok=True)
    rt_img.convert("RGB").save(preview_path)
    print(f"  [OK] Module 0x0E round-trip PCX verified (800x600 mode=P); saved preview to {preview_path}")

    mod_path = os.path.join(OUT_DIR, "851D1P46_A11_MOD.BIN")
    with open(mod_path, "wb") as f:
        f.write(final_rom)
    print(f"\n  Wrote {mod_path} ({len(final_rom)} bytes, sha256={hashlib.sha256(final_rom).hexdigest()})")


if __name__ == "__main__":
    main()
