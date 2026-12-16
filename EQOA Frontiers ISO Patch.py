#!/usr/bin/env python3
"""
patch_dnas.py — Combined patcher for DNAS255.IMG and UTIL.REL.

Auto-detects the input file type by magic bytes and applies the appropriate
patches:

    'CD001' at offset 0x8001  →  PS2 ISO. The script will:
                                  • verify the ISO's SHA-256 matches
                                    EXPECTED_ISO_SHA256 (eject-fast on a
                                    completely wrong file).
                                  • read SYSTEM.CNF, parse BOOT2 to find
                                    the main game ELF (e.g. SLUS_207.44),
                                    and verify its 32-bit XOR checksum
                                    matches EXPECTED_ELF_CHECKSUM. Aborts
                                    without modification on mismatch.
                                  • locate MODULES/DNAS255.IMG and patch
                                    its embedded CDVDMAN byte-store.
                                  • walk the ISO tree to find every
                                    UTIL.REL file (any directory) and patch
                                    each one with the DNAS2 stubs.
    'RESET'                    →  raw DNAS255.IMG (CDVDMAN patch only)
    'SNR1'                     →  UTIL.REL  (DNAS2 stubs only)

Patches applied to DNAS255.IMG:
    File offset 0x000235CC (inside CDVDMAN.IRX):
        00 00 62 A0  (sb $v0,   0($v1))
      → 00 00 60 A0  (sb $zero, 0($v1))

Patches applied to UTIL.REL (10 sceDNAS2* functions stubbed to return 0):
    sceDNAS2InitNoHDD          @ file 0x00010570
    sceDNAS2AuthInstall        @ file 0x00010590
    sceDNAS2AuthDataDownload   @ file 0x00010940
    sceDNAS2AuthDataDownload2  @ file 0x00010DF8
    sceDNAS2AuthGetUniqueID    @ file 0x00011070
    sceDNAS2Shutdown           @ file 0x00011228
    sceDNAS2Abort              @ file 0x00011448
    sceDNAS2GetStatus          @ file 0x00011570  (fills status struct)
    sceDNAS2SetProxy           @ file 0x000115C8
    sceDNAS2GetProxy           @ file 0x00011640

UTIL.REL load base = 0x00170E80; file_offset = (pnach_addr & 0x0FFFFFFF) - 0x00170E80.

After overwriting function bodies, the script also rewrites the SNR1
relocation table to redirect any relocations that targeted instructions
inside the patched function bodies. Without this step the SNR1 loader
would re-apply those relocations on top of the patched stubs at load
time, corrupting the stub instructions and crashing on first call to
any of the DNAS2 functions.

All patches verify the original bytes (or detect already-patched bytes)
before writing, so the script will refuse to corrupt a different build.

Usage:
    python3 patch_dnas.py <DNAS255.IMG | game.iso | UTIL.REL>
"""

import struct
import sys
import os
import re
import array
import hashlib
import json
import time
# Force-bundle stdlib used by the bundled engine (eqoa_emu_byok.py / pydes_min.py).
# PyInstaller can't see these from a data file, so import them here too.
import zlib          # noqa: F401
import collections   # noqa: F401
import importlib.util  # noqa: F401
import runpy         # noqa: F401
import math          # noqa: F401
import tempfile      # noqa: F401

# ─────────────────────────────────────────────────────────────────────────────
#  ISO SHA-256 integrity check
# ─────────────────────────────────────────────────────────────────────────────
#
# A SHA-256 hash of the entire input ISO file. This is a strong fingerprint
# of the exact ISO bytes — far more discriminating than the XOR-fold ELF
# check below, but also fragile against any modification (including this
# script's own patches). Used as a first-line "is this even the right file?"
# gate before the more granular ELF-build check.
#
# Computed over the raw bytes of the ISO file as supplied by the user.
# Re-running this script after a successful patch will produce a different
# hash; add the post-patch hash to ACCEPTED_ISO_SHA256S after observing it
# once if you want to keep idempotent re-runs working.

EXPECTED_ISO_SHA256 = 'F1DB24A5723553D426A0E4857F24A49495F05973305222C82748C2F038A2FB1A'

ACCEPTED_ISO_SHA256S = {
    EXPECTED_ISO_SHA256.lower(): 'unmodified',
    # 'XX...XX': 'fully patched',  # add observed post-patch hash here
}


def compute_file_sha256(path, chunk_size=1 << 20):
    """Stream-compute the SHA-256 of a file. Returns lowercase hex digest."""
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ─────────────────────────────────────────────────────────────────────────────
#  Game ELF integrity check
# ─────────────────────────────────────────────────────────────────────────────
#
# This is a 32-bit word-wise XOR checksum, equivalent to the C++ routine:
#
#     u32 CRC = 0;
#     const u32* srcdata = ...;   // pointer to ELF data
#     for (u32 i = size / 4; i; --i, ++srcdata)
#         CRC ^= *srcdata;        // XOR every 4 bytes
#     return CRC;
#
# Words are read in little-endian order. Any trailing bytes that don't form
# a complete 32-bit word are silently dropped (matches the C++ loop, which
# only iterates `size / 4` times). PS2 ELFs are always word-aligned in
# practice so this never matters here.
#
# Despite the variable being called "CRC" in the C++ code, this is a plain
# XOR fold and not a polynomial CRC.

# Expected XOR checksum of the main game ELF (the SLUS_xxx.xx file pointed
# at by BOOT2 in SYSTEM.CNF). The script aborts if the ELF in the ISO
# doesn't match. This fingerprints the specific game build whose offsets
# the patches target.
EXPECTED_ELF_CHECKSUM = 0xEEEE1FCC

# Additional checksums that are accepted as "known states". Patching the
# ISO doesn't change the main ELF (we only touch DNAS255.IMG and UTIL.REL),
# so the ELF checksum stays constant across runs and idempotency is
# automatic — no second value needed.
ACCEPTED_ELF_CHECKSUMS = {
    EXPECTED_ELF_CHECKSUM: 'unmodified game build',
    # The SLUS .AUT-loader patch (option 3) DOES modify the main ELF, so after
    # it runs the XOR checksum changes. Accept the known post-patch values so
    # re-runs (e.g. to also apply iLinkID/DNAS) don't trip this gate.
    0x765033E5: 'SLUS .AUT-loader + sig-bypass patched (pre-malloc-bound)',
    0xFFD2CC15: 'SLUS .AUT-loader + sig-bypass patched (+declen-safety, pre-malloc-bound)',
    # With the 0x29B0 malloc-bound word (prevents the real-PS2 black screen):
    0x765233C2: 'SLUS .AUT-loader + sig-bypass + malloc-bound patched',
    0xFFD0CC32: 'SLUS .AUT-loader + sig-bypass + malloc-bound patched (+declen-safety)',
}


def xor_checksum_bytes(data):
    """32-bit word-wise XOR checksum of a bytes-like object. Trailing
    bytes that don't form a full word are dropped (matches the C++
    `size / 4` loop)."""
    n = (len(data) // 4) * 4
    if n == 0:
        return 0
    a = array.array('I')
    a.frombytes(bytes(data[:n]))
    # array.array('I') unpacks in native byte order. The PS2 is
    # little-endian and so are virtually all hosts the user will run
    # this on (x86, x86_64, ARM in LE mode). If we ever needed BE-host
    # support we'd byteswap here.
    crc = 0
    for w in a:
        crc ^= w
    return crc & 0xFFFFFFFF


def xor_checksum_iso_region(f, byte_offset, size, chunk_size=1 << 20):
    """Stream-compute the XOR checksum of a region inside an open file
    handle, starting at byte_offset and covering `size` bytes. Used to
    checksum a file embedded inside an ISO without loading the whole ISO
    into memory."""
    chunk_size = (chunk_size // 4) * 4
    crc = 0
    remaining = size
    f.seek(byte_offset)
    carry = b''
    while remaining > 0:
        to_read = min(chunk_size, remaining)
        buf = f.read(to_read)
        if not buf:
            break
        remaining -= len(buf)
        buf = carry + buf
        n_full = (len(buf) // 4) * 4
        carry = buf[n_full:]
        if n_full:
            crc ^= xor_checksum_bytes(buf[:n_full])
    return crc & 0xFFFFFFFF

# ─────────────────────────────────────────────────────────────────────────────
#  ISO9660 helpers
# ─────────────────────────────────────────────────────────────────────────────

SECTOR_SIZE = 2048
PVD_SECTOR  = 16


def read_sector(f, lba):
    f.seek(lba * SECTOR_SIZE)
    return f.read(SECTOR_SIZE)


def parse_dir_record(buf, off):
    """Parse one ISO9660 directory record. Returns (name, lba, size, rec_len,
    is_dir) or None for end-of-records."""
    length = buf[off]
    if length == 0:
        return None
    lba   = struct.unpack_from('<I', buf, off + 2)[0]
    size  = struct.unpack_from('<I', buf, off + 10)[0]
    flags = buf[off + 25]
    nlen  = buf[off + 32]
    name_bytes = buf[off + 33 : off + 33 + nlen]
    name = name_bytes.decode('ascii', 'replace').split(';')[0].upper()
    is_dir = bool(flags & 0x02)
    return name, lba, size, length, is_dir


def iso_get_root(f):
    """Return (root_lba, root_size) from the ISO9660 PVD, or None if not an ISO."""
    pvd = read_sector(f, PVD_SECTOR)
    if len(pvd) < 6 or pvd[0] != 1 or pvd[1:6] != b'CD001':
        return None
    root_lba  = struct.unpack_from('<I', pvd, 156 + 2)[0]
    root_size = struct.unpack_from('<I', pvd, 156 + 10)[0]
    return root_lba, root_size


def iso_find_path(f, path):
    """Find a file by exact path (e.g. 'MODULES/DNAS255.IMG'). Returns
    (byte_offset, size) or raises FileNotFoundError."""
    root = iso_get_root(f)
    if root is None:
        raise ValueError("Not a valid ISO9660 image")
    cur_lba, cur_size = root
    for part in (p for p in path.replace('\\', '/').split('/') if p):
        sectors = (cur_size + SECTOR_SIZE - 1) // SECTOR_SIZE
        found = None
        for s in range(sectors):
            sect = read_sector(f, cur_lba + s)
            pos = 0
            while pos < SECTOR_SIZE:
                if sect[pos] == 0:
                    break
                rec = parse_dir_record(sect, pos)
                if rec is None:
                    break
                name, lba, size, rec_len, _ = rec
                if name == part.upper():
                    found = (lba, size)
                    break
                pos += rec_len
            if found:
                break
        if not found:
            raise FileNotFoundError(f"'{part}' not found in ISO (path: {path})")
        cur_lba, cur_size = found
    return cur_lba * SECTOR_SIZE, cur_size


def iso_walk_for_basename(f, target_basename):
    """Walk the entire ISO directory tree and return all files whose basename
    matches `target_basename` (case-insensitive). Returns list of
    (full_path, byte_offset, size)."""
    root = iso_get_root(f)
    if root is None:
        return []
    target_upper = target_basename.upper()
    matches = []
    queue = [('', root[0], root[1])]
    visited_lbas = set()
    while queue:
        path, lba, size = queue.pop(0)
        if lba in visited_lbas:
            continue
        visited_lbas.add(lba)
        sectors = (size + SECTOR_SIZE - 1) // SECTOR_SIZE
        for s in range(sectors):
            sect = read_sector(f, lba + s)
            pos = 0
            while pos < SECTOR_SIZE:
                if sect[pos] == 0:
                    break
                rec = parse_dir_record(sect, pos)
                if rec is None:
                    break
                name, child_lba, child_size, rec_len, is_dir = rec
                # Skip '.' and '..' (raw 0x00 / 0x01 single-byte names)
                if name and name not in ('\x00', '\x01'):
                    full = f"{path}/{name}" if path else name
                    if is_dir:
                        queue.append((full, child_lba, child_size))
                    elif name == target_upper:
                        matches.append((full, child_lba * SECTOR_SIZE, child_size))
                pos += rec_len
    return matches


def iso_get_main_elf_name(f):
    """Read SYSTEM.CNF from the ISO root and return the main ELF filename
    pointed at by the BOOT2 line (e.g. 'SLUS_207.44'), or None if SYSTEM.CNF
    isn't present or can't be parsed.

    Standard PS2 retail SYSTEM.CNF format:
        BOOT2 = cdrom0:\\SLUS_207.44;1
        VER   = 1.00
        VMODE = NTSC
    """
    try:
        offset, size = iso_find_path(f, 'SYSTEM.CNF')
    except FileNotFoundError:
        return None
    f.seek(offset)
    data = f.read(size)
    text = data.decode('ascii', 'replace')
    for line in text.splitlines():
        if '=' not in line:
            continue
        key, _, value = line.partition('=')
        if key.strip().upper() != 'BOOT2':
            continue
        # value looks like 'cdrom0:\SLUS_207.44;1'
        v = value.strip()
        # Strip device prefix
        if ':' in v:
            v = v.split(':', 1)[1]
        # Strip leading slashes / backslashes
        v = v.lstrip('\\/').replace('\\', '/')
        # Strip ;version suffix
        v = v.split(';', 1)[0]
        # Take the basename (BOOT2 is usually root-relative anyway)
        v = v.rsplit('/', 1)[-1]
        return v
    return None


# ─────────────────────────────────────────────────────────────────────────────
#  DNAS255.IMG (CDVDMAN) patch
# ─────────────────────────────────────────────────────────────────────────────

DNAS_PATCH_OFFSET   = 0x000235CC
DNAS_PATCH_LEN      = 4
DNAS_EXPECTED_ORIG  = bytes.fromhex('000062a0')   # sb $v0,   0($v1)
DNAS_PATCH_BYTES    = bytes.fromhex('000060a0')   # sb $zero, 0($v1)


def patch_dnas255(f, img_base, label='DNAS255.IMG'):
    """Apply the CDVDMAN byte-store patch. img_base is the offset to the
    start of DNAS255.IMG inside the file (0 for raw IMG, ISO offset
    otherwise)."""
    target = img_base + DNAS_PATCH_OFFSET
    f.seek(target)
    orig = f.read(DNAS_PATCH_LEN)

    print(f"\n[*] {label} patch (CDVDMAN byte-store)")
    print(f"    Target offset: 0x{target:08X}")
    print(f"    Original:      {orig.hex(' ')}")

    if orig == DNAS_PATCH_BYTES:
        print(f"    [*] Already patched — no changes made.")
        return 0

    if orig != DNAS_EXPECTED_ORIG:
        print(f"    Expected:      {DNAS_EXPECTED_ORIG.hex(' ')}")
        print(f"[!] Original bytes don't match expected build for {label}.")
        print(f"[!] Aborting to avoid corruption.")
        return 1

    f.seek(target)
    f.write(DNAS_PATCH_BYTES)
    print(f"    [+] Patched at 0x{target:08X}")
    print(f"        Was: {DNAS_EXPECTED_ORIG.hex(' ')}  (sb $v0,   0($v1))")
    print(f"        Now: {DNAS_PATCH_BYTES.hex(' ')}  (sb $zero, 0($v1))")
    return 0


# ─────────────────────────────────────────────────────────────────────────────
#  UTIL.REL patches
# ─────────────────────────────────────────────────────────────────────────────

SNR1_MAGIC      = b'SNR1'
UTIL_LOAD_BASE  = 0x00170E80   # UTIL.REL's runtime load address in EE memory

# Relocation table location & layout (read from the SNR1 header at file start).
# Header layout (32-bit LE words):
#   [0] magic 'SNR1'
#   [1] reloc_table_offset
#   [2] reloc_count
#   [3] symbol_table_offset
#   [4] symbol_count
# Each reloc entry is 12 bytes: { target_in_file (u32), type (u32), addend (u32) }.
# Each symbol entry is 12 bytes: { name_offset (u32), value (u32), extra (u32) }.

# Scratch byte offset for redirecting "bad" relocations (relocations whose
# target falls inside a patched function body). The 192-byte region at file
# offsets 0x40..0xFF is alignment padding (post-header, pre-text); writing
# stray relocation immediates there at load time is harmless because that
# region is never executed.
UTIL_RELOC_SCRATCH_OFFSET = 0x00000040
UTIL_RELOC_SCRATCH_SIZE   = 0xC0   # 0x40..0xFF inclusive (192 bytes / 48 words)

UTIL_PATCHES = {
    'sceDNAS2InitNoHDD': [
        (0x201813F0, 0x27BDFFF0),
        (0x201813F4, 0xFFBF0000),
        (0x201813F8, 0x0000102D),
        (0x201813FC, 0xDFBF0000),
        (0x20181400, 0x03E00008),
        (0x20181404, 0x27BD0010),
    ],
    'sceDNAS2AuthInstall': [
        (0x20181410, 0x27BDFFD0), (0x20181414, 0xFFB00000), (0x20181418, 0xFFB20010),
        (0x2018141C, 0xFFB30018), (0x20181420, 0xFFB10008), (0x20181424, 0xFFBF0020),
        (0x20181428, 0x0000102D), (0x2018142C, 0xDFB00000), (0x20181430, 0xDFB10008),
        (0x20181434, 0xDFB20010), (0x20181438, 0xDFB30018), (0x2018143C, 0xDFBF0020),
        (0x20181440, 0x03E00008), (0x20181444, 0x27BD0030),
    ],
    'sceDNAS2AuthDataDownload': [
        (0x201817C0, 0x27BDFFD0), (0x201817C4, 0xFFB00000), (0x201817C8, 0xFFB20010),
        (0x201817CC, 0xFFB10008), (0x201817D0, 0xFFB30018), (0x201817D4, 0xFFBF0020),
        (0x201817D8, 0x0000102D), (0x201817DC, 0xDFB00000), (0x201817E0, 0xDFB10008),
        (0x201817E4, 0xDFB20010), (0x201817E8, 0xDFB30018), (0x201817EC, 0xDFBF0020),
        (0x201817F0, 0x03E00008), (0x201817F4, 0x27BD0030),
    ],
    'sceDNAS2AuthDataDownload2': [
        (0x20181C78, 0x27BDFFD0), (0x20181C7C, 0xFFB00000), (0x20181C80, 0xFFB10008),
        (0x20181C84, 0xFFB20010), (0x20181C88, 0xFFB30018), (0x20181C8C, 0xFFB40020),
        (0x20181C90, 0xFFBF0028), (0x20181C94, 0x0000102D), (0x20181C98, 0xDFB00000),
        (0x20181C9C, 0xDFB10008), (0x20181CA0, 0xDFB20010), (0x20181CA4, 0xDFB30018),
        (0x20181CA8, 0xDFB40020), (0x20181CAC, 0xDFBF0028), (0x20181CB0, 0x03E00008),
        (0x20181CB4, 0x27BD0030),
    ],
    'sceDNAS2AuthGetUniqueID': [
        (0x20181EF0, 0x27BDFFD0), (0x20181EF4, 0xFFB00000), (0x20181EF8, 0xFFB20010),
        (0x20181EFC, 0xFFB10008), (0x20181F00, 0xFFB30018), (0x20181F04, 0xFFBF0020),
        (0x20181F08, 0x0000102D), (0x20181F0C, 0xDFB00000), (0x20181F10, 0xDFB10008),
        (0x20181F14, 0xDFB20010), (0x20181F18, 0xDFB30018), (0x20181F1C, 0xDFBF0020),
        (0x20181F20, 0x03E00008), (0x20181F24, 0x27BD0030),
    ],
    'sceDNAS2Shutdown': [
        (0x201820A8, 0x27BDFFE0), (0x201820AC, 0xFFB20010), (0x201820B0, 0xFFB00000),
        (0x201820B4, 0xFFB10008), (0x201820B8, 0xFFBF0018), (0x201820BC, 0x0000102D),
        (0x201820C0, 0xDFB00000), (0x201820C4, 0xDFB10008), (0x201820C8, 0xDFB20010),
        (0x201820CC, 0xDFBF0018), (0x201820D0, 0x03E00008), (0x201820D4, 0x27BD0020),
    ],
    'sceDNAS2Abort': [
        (0x201822C8, 0x27BDFFC0), (0x201822CC, 0xFFB00030), (0x201822D0, 0xFFBF0038),
        (0x201822D4, 0x0000102D), (0x201822D8, 0xDFB00030), (0x201822DC, 0xDFBF0038),
        (0x201822E0, 0x03E00008), (0x201822E4, 0x27BD0040),
    ],
    'sceDNAS2GetStatus': [
        (0x201823F0, 0x3C050400), (0x201823F4, 0x0000102D), (0x201823F8, 0x24030005),
        (0x201823FC, 0x34A50004), (0x20182400, 0x24060003), (0x20182404, 0xAC830000),
        (0x20182408, 0xAC850004), (0x2018240C, 0xAC860008), (0x20182410, 0x03E00008),
        (0x20182414, 0xAC80000C),
    ],
    'sceDNAS2SetProxy': [
        (0x20182448, 0x27BDFFE0), (0x2018244C, 0xFFB10008), (0x20182450, 0xFFB00000),
        (0x20182454, 0xFFBF0010), (0x20182458, 0x0000102D), (0x2018245C, 0xDFB00000),
        (0x20182460, 0xDFB10008), (0x20182464, 0xDFBF0010), (0x20182468, 0x03E00008),
        (0x2018246C, 0x27BD0020),
    ],
    'sceDNAS2GetProxy': [
        (0x201824C0, 0x27BDFFE0), (0x201824C4, 0xFFB10008), (0x201824C8, 0xFFB00000),
        (0x201824CC, 0xFFBF0010), (0x201824D0, 0x0000102D), (0x201824D4, 0xDFB00000),
        (0x201824D8, 0xDFB10008), (0x201824DC, 0xDFBF0010), (0x201824E0, 0x03E00008),
        (0x201824E4, 0x27BD0020),
    ],
}

UTIL_EXPECTED_OFFSETS = {
    'sceDNAS2InitNoHDD':         0x00010570,
    'sceDNAS2AuthInstall':       0x00010590,
    'sceDNAS2AuthDataDownload':  0x00010940,
    'sceDNAS2AuthDataDownload2': 0x00010DF8,
    'sceDNAS2AuthGetUniqueID':   0x00011070,
    'sceDNAS2Shutdown':          0x00011228,
    'sceDNAS2Abort':             0x00011448,
    'sceDNAS2GetStatus':         0x00011570,
    'sceDNAS2SetProxy':          0x000115C8,
    'sceDNAS2GetProxy':          0x00011640,
}


def util_pnach_to_offset(pnach_addr):
    return (pnach_addr & 0x0FFFFFFF) - UTIL_LOAD_BASE


def patch_util_rel(f, file_base, label='UTIL.REL'):
    """Apply all UTIL.REL DNAS2 patches. file_base is the start of the
    UTIL.REL data within the file (0 for a raw .REL, ISO offset for an
    embedded REL).

    After patching the function bodies, this also rewrites the SNR1
    relocation table to neutralize any relocations that target instructions
    inside the patched ranges — otherwise the loader corrupts our stubs at
    load time."""
    # Verify SNR1 magic at file_base
    f.seek(file_base)
    if f.read(4) != SNR1_MAGIC:
        print(f"[!] {label}: SNR1 magic missing at offset 0x{file_base:X}")
        return 1

    # Sanity-check the pnach→offset mapping against our symbol-table-derived
    # expected offsets.
    for name, words in UTIL_PATCHES.items():
        computed = util_pnach_to_offset(words[0][0])
        if computed != UTIL_EXPECTED_OFFSETS[name]:
            print(f"[!] {name}: pnach mapping says 0x{computed:X}, "
                  f"symbol table says 0x{UTIL_EXPECTED_OFFSETS[name]:X}")
            print(f"[!] Aborting due to mapping mismatch.")
            return 1

    # Read the SNR1 header to locate the relocation table.
    f.seek(file_base + 4)
    reloc_offset = struct.unpack('<I', f.read(4))[0]
    reloc_count  = struct.unpack('<I', f.read(4))[0]
    print(f"\n[*] {label} DNAS2 stub patches  (load base 0x{UTIL_LOAD_BASE:08X})")
    print(f"    Reloc table: 0x{reloc_offset:08X} × {reloc_count} entries (12 bytes each)")

    # Compute patched ranges in module-relative file offsets.
    patched_ranges = []
    for name, words in UTIL_PATCHES.items():
        rel_start = util_pnach_to_offset(words[0][0])
        rel_end   = rel_start + len(words) * 4
        patched_ranges.append((name, rel_start, rel_end))

    def in_patched_range(rel_off):
        for name, s, e in patched_ranges:
            if s <= rel_off < e:
                return name
        return None

    # ── Step 1: write the function-body patches ──
    total_changed   = 0
    total_unchanged = 0
    for name, words in UTIL_PATCHES.items():
        rel_base    = util_pnach_to_offset(words[0][0])
        absolute    = file_base + rel_base
        changed_in_func = 0
        for pnach_addr, new_word in words:
            file_off = file_base + util_pnach_to_offset(pnach_addr)
            f.seek(file_off)
            cur = struct.unpack('<I', f.read(4))[0]
            if cur == new_word:
                total_unchanged += 1
                continue
            f.seek(file_off)
            f.write(struct.pack('<I', new_word))
            total_changed   += 1
            changed_in_func += 1
        if changed_in_func == 0:
            print(f"    {name:<28s} @ 0x{absolute:08X}  (already patched)")
        else:
            print(f"    {name:<28s} @ 0x{absolute:08X}  "
                  f"({changed_in_func}/{len(words)} words written)")

    print(f"\n    Function-body words written: {total_changed}")
    print(f"    Already-correct skipped:    {total_unchanged}")

    # ── Step 2: rewrite the relocation table ──
    # Walk every reloc entry; if its target falls inside a patched range,
    # redirect the target field to point at a slot in the scratch region.
    # The relocation will still be processed at load time, but the resulting
    # write goes to harmless padding instead of clobbering our stub.
    print(f"\n[*] Scanning relocation table for entries targeting patched ranges...")

    bad_entries = []          # list of (entry_index, target_offset_in_module)
    already_redirected = []
    scratch_max = UTIL_RELOC_SCRATCH_OFFSET + UTIL_RELOC_SCRATCH_SIZE

    for i in range(reloc_count):
        entry_off = file_base + reloc_offset + i * 12
        f.seek(entry_off)
        a, b, c = struct.unpack('<III', f.read(12))
        # 'a' is a module-relative file offset (matches the format we use).
        if in_patched_range(a):
            bad_entries.append((i, a, b, c, entry_off))
        elif (UTIL_RELOC_SCRATCH_OFFSET <= a
              < UTIL_RELOC_SCRATCH_OFFSET + UTIL_RELOC_SCRATCH_SIZE):
            already_redirected.append((i, a))

    print(f"    Found {len(bad_entries)} relocation(s) targeting patched function bodies")
    if already_redirected:
        print(f"    (Already-redirected entries from a previous run: "
              f"{len(already_redirected)})")

    if not bad_entries:
        print(f"    Nothing to fix.")
        return 0

    # Pick a single scratch slot to redirect everything to. Using one slot
    # keeps the patch minimal. The loader will write to it repeatedly as it
    # processes each entry; since the slot is just padding and is never
    # executed, the resulting value doesn't matter.
    scratch_slot = UTIL_RELOC_SCRATCH_OFFSET    # 0x40

    print(f"    Redirecting target offsets → 0x{scratch_slot:08X} (scratch padding)")
    by_func = {}
    for i, a, b, c, entry_off in bad_entries:
        name = in_patched_range(a)
        by_func.setdefault(name, []).append((i, a, b, c, entry_off))
        # Rewrite the target field of this reloc entry. Keep type & addend
        # intact (the loader still does the relocation math, but writes to
        # the scratch slot).
        f.seek(entry_off)
        f.write(struct.pack('<III', scratch_slot, b, c))

    for name, _, _ in patched_ranges:
        n = len(by_func.get(name, []))
        if n:
            print(f"      {name:<28s}  {n} reloc(s) redirected")

    print(f"\n    Total relocations redirected: {len(bad_entries)}")
    return 0


# ─────────────────────────────────────────────────────────────────────────────
#  Bundled-resource helper (works as .py and as a PyInstaller .exe)
# ─────────────────────────────────────────────────────────────────────────────

def resource_path(*parts):
    """Resolve a path to a bundled data file. Under PyInstaller the data lives
    in sys._MEIPASS; otherwise it's beside this script."""
    base = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, *parts)


# ─────────────────────────────────────────────────────────────────────────────
#  SLUS main-ELF patch:  load plain .AUT from the memory card + bypass the
#  DNAS signature/MAC checks + skip decryption (inflate the plain content).
#  Offsets verified against the SLUS_207.44 build (ELF XOR 0xEEEE1FCC).
# ─────────────────────────────────────────────────────────────────────────────
#
#  A) sig/MAC bypass — force each DNAS return-check to 'success':
#       0x2760 PersonalizeDataLength  0601000c -> 0401000c
#       0x27f4 PersonalizeData        0441000d -> 0401000d
#       0x2910 ExtractDataLength      1200001e -> 1000001e
#       0x29dc ExtractData            0601001f -> 0401001f
#  B) load .AUT from card: "...%s.ENC" -> "...%s.AUT"
#  C) skip-decrypt — inflate from the pristine input buffer (s3 = input+8)
#     instead of the decrypted scratch buffer; ExtractData still runs and
#     corrupts the throwaway buffer, harmlessly:
#       0x2a64 lw v1,0(s1)    8e230000 -> 8e630000   (lw v1,0(s3))
#       0x2a7c lw a1,8(sp)    8fa50008 -> 02402821   (move a1,s2 ; s2=len-8)
#       0x2a84 addiu a0,s1,4  26240004 -> 26640004   (addiu a0,s3,4)
#  Requires each .AUT on the card to carry an 8-byte pad (the loader does
#  input+8). The card writer below adds it.

# 0x29b0 movz a1,s2,v0 -> move a1,s2 (daddu a1,s2,zero): bound the scratch
#   malloc to the module size (s2 = moduleSize-8) instead of max(junk,size-8).
#   On a plain .AUT the bypassed DNAS ExtractDataLength leaves a garbage
#   "decrypted size" in [sp+8] (e.g. 0x7FFFFFEB); unbounded, malloc returns a
#   buffer past the top of 32MB EE RAM and the follow-on memcpy writes into
#   unmapped space -> TLB miss on PCSX2, bus-error BLACK SCREEN on real PS2.
SLUS_PATCH_WORDS = [
    (0x2760, 0x0601000C, 0x0401000C), (0x27F4, 0x0441000D, 0x0401000D),
    (0x2910, 0x1200001E, 0x1000001E), (0x29DC, 0x0601001F, 0x0401001F),
    (0x2A64, 0x8E230000, 0x8E630000), (0x2A7C, 0x8FA50008, 0x02402821),
    (0x2A84, 0x26240004, 0x26640004), (0x29B0, 0x0242280A, 0x0240282D),
]
SLUS_PATH_OLD = b'mc0:/BASLUS-20744EQONLINE/%s.ENC'
SLUS_PATH_NEW = b'mc0:/BASLUS-20744EQONLINE/%s.AUT'
# Optional Fallback-1: force declen = len-8 via a dead delay-slot instr, so the
# ignored scratch buffer stays bounded even if ExtractDataLength returns junk.
SLUS_DECLEN_SAFETY = (0x299C, 0x2630FFF8, 0xAFB20008)   # addiu s0,s1,-8 -> sw s2,8(sp)


def patch_slus_in_iso(f, elf_offset, elf_size, declen_safety=False,
                      label='SLUS (main ELF)'):
    """Apply the .AUT-loader + sig-bypass + skip-decrypt patches to the main
    ELF embedded at elf_offset. Verifies every original byte first; refuses
    (no write) on any mismatch."""
    f.seek(elf_offset)
    data = bytearray(f.read(elf_size))
    print(f"\n[*] {label} .AUT-loader + sig-bypass patch")
    print(f"    ELF at ISO offset 0x{elf_offset:08X}  ({elf_size:,} bytes)")

    words = list(SLUS_PATCH_WORDS)
    if declen_safety:
        words.append(SLUS_DECLEN_SAFETY)

    # verify-or-detect-already-patched for every word before writing anything
    to_write = []
    for off, old, new in words:
        cur = struct.unpack_from('<I', data, off)[0]
        if cur == new:
            continue
        if cur != old:
            print(f"[!] @0x{off:05X}: have {cur:08X}, expected {old:08X}.")
            print(f"[!] Not the expected SLUS build — aborting without modification.")
            return 1
        to_write.append((off, new))

    # path string (idempotent: present-as-ENC -> rewrite; already-AUT -> skip)
    pos = data.find(SLUS_PATH_OLD)
    path_fix = None
    if pos >= 0:
        path_fix = pos
    elif data.find(SLUS_PATH_NEW) < 0:
        print(f"[!] Memory-card path string not found — aborting without modification.")
        return 1

    if not to_write and path_fix is None:
        print(f"    [*] Already patched — no changes made.")
        return 0

    for off, new in to_write:
        struct.pack_into('<I', data, off, new)
    if path_fix is not None:
        data[path_fix:path_fix + len(SLUS_PATH_NEW)] = SLUS_PATH_NEW

    # write back only the changed bytes
    for off, new in to_write:
        f.seek(elf_offset + off)
        f.write(struct.pack('<I', new))
    if path_fix is not None:
        f.seek(elf_offset + path_fix)
        f.write(SLUS_PATH_NEW)

    for off, new in to_write:
        print(f"    [+] 0x{off:05X} -> {new:08X}")
    if path_fix is not None:
        print(f"    [+] mc0 path .ENC -> .AUT @0x{path_fix:X}")
    if declen_safety:
        print(f"    [+] Fallback-1 declen-safety included")
    return 0


# ─────────────────────────────────────────────────────────────────────────────
#  PS2 memory-card (.ps2 ECC image) reader/writer  +  .ENC -> .AUT conversion
#  ECC = mymc column+line Hamming (validated 99.99% against a real card).
# ─────────────────────────────────────────────────────────────────────────────

MC_PAGE = 512
MC_SPARE = 16
MC_PHYS = MC_PAGE + MC_SPARE

_MC_CPMASKS = [0x55, 0x33, 0x0F, 0x00, 0xAA, 0xCC, 0xF0]
_MC_PAR = [bin(b).count('1') & 1 for b in range(256)]
_MC_CPM = [0] * 256
for _b in range(256):
    _v = 0
    for _i, _m in enumerate(_MC_CPMASKS):
        if _MC_PAR[_b & _m]:
            _v |= 1 << _i
    _MC_CPM[_b] = _v


def _mc_ecc_sector(sec):
    cp = 0x77; lp0 = 0x7F; lp1 = 0x7F
    for i, b in enumerate(sec):
        cp ^= _MC_CPM[b]
        if _MC_PAR[b]:
            lp0 ^= (~i) & 0x7F; lp1 ^= i & 0x7F
    return bytes([cp, lp0 & 0x7F, lp1 & 0x7F])


def _mc_page_spare(data512):
    sp = bytearray(16)
    for c in range(4):
        sp[c * 3:c * 3 + 3] = _mc_ecc_sector(data512[c * 128:c * 128 + 128])
    return bytes(sp)


class PS2MC:
    def __init__(self, path):
        self.path = path
        self.raw = bytearray(open(path, 'rb').read())
        self.npages = len(self.raw) // MC_PHYS
        self.img = bytearray(b''.join(self.raw[i * MC_PHYS:i * MC_PHYS + MC_PAGE]
                                      for i in range(self.npages)))
        self.ppc = struct.unpack_from('<H', self.img, 0x2A)[0]
        self.alloc = struct.unpack_from('<I', self.img, 0x34)[0]
        self.root = struct.unpack_from('<I', self.img, 0x3C)[0]
        self.ifc0 = struct.unpack_from('<I', self.img, 0x50)[0]
        self.CLUS = MC_PAGE * self.ppc
        ind = self._clus(self.ifc0)
        fatclus = [struct.unpack_from('<I', ind, 4 * i)[0] for i in range(self.CLUS // 4)]
        self.FAT = []
        for fc in fatclus:
            if fc in (0, 0xFFFFFFFF):
                break
            c = self._clus(fc)
            self.FAT += [struct.unpack_from('<I', c, 4 * i)[0] for i in range(self.CLUS // 4)]
        self.fatclus = [fc for fc in fatclus if fc not in (0, 0xFFFFFFFF)]

    def _clus(self, n):
        return self.img[n * self.CLUS:(n + 1) * self.CLUS]

    def _chain(self, first):
        out = []; c = first
        while c != 0xFFFFFFFF and 0 <= c < len(self.FAT):
            out.append(c); nxt = self.FAT[c]
            if nxt == 0xFFFFFFFF:
                break
            c = nxt & 0x7FFFFFFF
            if c in out:
                break
        return out

    def _dir(self, first):
        raw = b''.join(self._clus(self.alloc + c) for c in self._chain(first))
        ents = []
        for off in range(0, len(raw), 512):
            mode = struct.unpack_from('<H', raw, off)[0]
            if mode == 0:
                continue
            length = struct.unpack_from('<I', raw, off + 4)[0]
            clu = struct.unpack_from('<I', raw, off + 0x10)[0]
            name = raw[off + 0x40:off + 0x60].split(b'\0')[0].decode('latin1', 'replace')
            ents.append({'name': name, 'mode': mode, 'length': length,
                         'clu': clu, 'first': first, 'idx': off // 512})
        return ents

    def find(self, dirname, fname):
        for e in self._dir(self.root):
            if e['name'] == dirname:
                for fl in self._dir(e['clu']):
                    if fl['name'] == fname:
                        fl['parent'] = e
                        return fl
        return None

    def read(self, ent):
        data = b''.join(self._clus(self.alloc + c) for c in self._chain(ent['clu']))
        return data[:ent['length']]

    def _set_page(self, pageno, data512):
        self.img[pageno * MC_PAGE:(pageno + 1) * MC_PAGE] = data512
        off = pageno * MC_PHYS
        self.raw[off:off + MC_PAGE] = data512
        self.raw[off + MC_PAGE:off + MC_PHYS] = _mc_page_spare(data512)

    def _write_cluster(self, cl, data1024):
        base = self.alloc + cl
        for pp in range(self.ppc):
            self._set_page(base * self.ppc + pp, data1024[pp * MC_PAGE:(pp + 1) * MC_PAGE])

    def _free_cluster_scan(self):
        return [i for i, v in enumerate(self.FAT) if v == 0x7FFFFFFF]

    def _set_fat(self, cl, val):
        per = self.CLUS // 4
        fc = self.fatclus[cl // per]
        self.FAT[cl] = val
        cstart = (cl // per) * per
        buf = bytearray(self.CLUS)
        for k in range(per):
            struct.pack_into('<I', buf, k * 4, self.FAT[cstart + k] & 0xFFFFFFFF)
        for pp in range(self.ppc):
            self._set_page(fc * self.ppc + pp, bytes(buf[pp * MC_PAGE:(pp + 1) * MC_PAGE]))

    def replace_file(self, dirname, oldname, newname, newdata):
        ent = self.find(dirname, oldname)
        if not ent:
            raise Exception("file not found: %s/%s" % (dirname, oldname))
        chain = self._chain(ent['clu'])
        need = (len(newdata) + self.CLUS - 1) // self.CLUS
        if need > len(chain):
            frees = self._free_cluster_scan()
            if len(frees) < need - len(chain):
                raise Exception("not enough free clusters")
            extra = frees[:need - len(chain)]
            prev = chain[-1]
            for nc in extra:
                self._set_fat(prev, 0x80000000 | nc); prev = nc
            self._set_fat(prev, 0xFFFFFFFF)
            chain = chain + extra
        pad = newdata + bytes(need * self.CLUS - len(newdata))
        for i in range(need):
            self._write_cluster(chain[i], pad[i * self.CLUS:(i + 1) * self.CLUS])
        if need < len(chain):
            self._set_fat(chain[need - 1], 0xFFFFFFFF)
            for c in chain[need:]:
                self._set_fat(c, 0x7FFFFFFF)
        pent = ent['parent']
        draw = bytearray(b''.join(self._clus(self.alloc + c) for c in self._chain(pent['clu'])))
        off = ent['idx'] * 512
        struct.pack_into('<I', draw, off + 4, len(newdata))
        nb = newname.encode('latin1')
        draw[off + 0x40:off + 0x60] = nb + bytes(32 - len(nb))
        dchain = self._chain(pent['clu'])
        for i, c in enumerate(dchain):
            self._write_cluster(c, bytes(draw[i * self.CLUS:(i + 1) * self.CLUS]))

    def save(self, path=None):
        open(path or self.path, 'wb').write(self.raw)


MC_DIR = 'BASLUS-20744EQONLINE'
# ───── EQOA content decryptor (standalone, no emulator) ─────
# .ENC content cipher = RC6-20 double sweep. Per-module keysets (SLUS_207.44 build).
# Verified byte-exact against all 5 modules. ~1-2s per module.
_RC6M = 0xffffffff
def _rotr(x, n):
    n &= 31
    return ((x >> n) | (x << (32 - n))) & _RC6M if n else x & _RC6M
def _rotl(x, n):
    n &= 31
    return ((x << n) | (x >> (32 - n))) & _RC6M if n else x & _RC6M
def _rcf(x):
    return _rotl((x * (2 * x + 1)) & _RC6M, 5)
def _rc6_dec(block, S):
    A, B, C, D = struct.unpack("<4I", block)
    A = (A - S[42]) & _RC6M; C = (C - S[43]) & _RC6M
    for i in range(20, 0, -1):
        A, B, C, D = D, A, B, C
        u = _rcf(D); t = _rcf(B)
        C = _rotr((C - S[2 * i + 1]) & _RC6M, t) ^ u
        A = _rotr((A - S[2 * i]) & _RC6M, u) ^ t
    B = (B - S[0]) & _RC6M; D = (D - S[1]) & _RC6M
    return struct.pack("<4I", A, B, C, D)

# -- BYOK key derivation (Path A) --------------------------------------------
# Content keys are NOT shipped in this repo. On first run they are derived
# from the user's OWN UTIL.REL (inside their ISO) by executing the real DNAS
# key-setup code in a bundled pure-Python PS2 EE interpreter (eqoa_emu_byok.py
# + pydes_min.py), then cached in keysets.cache.json next to this tool.
import subprocess
try:
    import multiprocessing as _mp
except Exception:
    _mp = None
import concurrent.futures as _cf

def _tool_dir():
    try:
        return os.path.dirname(os.path.abspath(__file__))
    except NameError:
        return os.path.dirname(os.path.abspath(sys.argv[0]))

def _is_frozen():
    return getattr(sys, 'frozen', False)

def _bundle_dir():
    # where the bundled engine/pydes live (PyInstaller temp when frozen)
    return getattr(sys, '_MEIPASS', _tool_dir())

def _persist_dir():
    # where the key cache lives: next to the .exe when frozen, else beside the script
    return os.path.dirname(os.path.abspath(sys.executable)) if _is_frozen() else _tool_dir()

_BYOK_ENGINE  = os.path.join(_bundle_dir(), 'eqoa_emu_byok.py')
_BYOK_PYDES   = os.path.join(_bundle_dir(), 'pydes_min.py')
_KEYSET_CACHE = os.path.join(_persist_dir(), 'keysets.cache.json')

# Calibration: proxy(3M) ~ 0.512 s on the reference machine, where one module
# takes ~108 s single-threaded. ETA scales linearly with the proxy time.
_CALIB_PROXY_REF      = 0.512
_CALIB_PER_MODULE_REF = 108.0

EQOA_KEYSETS = {}   # filled from the cache by _load_keysets()

def _load_keysets():
    global EQOA_KEYSETS
    try:
        with open(_KEYSET_CACHE) as fh:
            EQOA_KEYSETS = json.load(fh)
    except Exception:
        EQOA_KEYSETS = {}
    return EQOA_KEYSETS

def _keys_present():
    ks = _load_keysets()
    return all(m in ks and ks[m].get('S1') and ks[m].get('S2') for m in MC_MODULES)

def _proxy_bench(n=3000000):
    x = 0; t0 = time.time()
    for i in range(n):
        x = (x * 1103515245 + 12345) & 0xffffffff
        x ^= (x >> 7); x = (x + i) & 0xffffffff
    return time.time() - t0

def _estimate_eta():
    """(per_module_s, total_s, ncores) time estimate for this machine."""
    try:
        per = _CALIB_PER_MODULE_REF * (_proxy_bench() / _CALIB_PROXY_REF)
    except Exception:
        per = _CALIB_PER_MODULE_REF
    ncores = 1
    try:
        if _mp:
            ncores = max(1, _mp.cpu_count())
    except Exception:
        pass
    n = len(MC_MODULES)
    waves = -(-n // max(1, min(ncores, n)))
    return per, per * waves, ncores

def _fmt_eta(sec):
    m, s = int(sec // 60), int(sec % 60)
    return ("~%d min %d sec" % (m, s)) if m else ("~%d sec" % s)

def _derive_one(job):
    util_path, enc_path, module, outp = job
    env = dict(os.environ, UTILFILE=util_path, ENCFILE=enc_path,
               MODULE=module, KEYSETOUT=outp, PYDES=_BYOK_PYDES)
    if _is_frozen():
        # re-invoke this same .exe in engine mode (no separate python available)
        cmd = [sys.executable]
        env['EQOA_BYOK_ENGINE'] = '1'
    else:
        cmd = [sys.executable, '-I', _BYOK_ENGINE]
    try:
        subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=7200)
        if os.path.exists(outp):
            with open(outp) as fh:
                return module, json.load(fh)
    except Exception:
        pass
    return module, None

def _derive_keysets(util_bytes, enc_map, progress=True):
    """enc_map: {MODULE: enc_bytes}. Runs the DNAS key-setup per module in
    parallel subprocesses, caches the result, returns the derived dict."""
    import tempfile
    work = tempfile.mkdtemp(prefix='eqoa_byok_')
    util_path = os.path.join(work, 'UTIL.REL')
    with open(util_path, 'wb') as fh:
        fh.write(util_bytes)
    jobs = []
    for m, enc in enc_map.items():
        ep = os.path.join(work, m + '.ENC'); op = os.path.join(work, m + '.ks.json')
        with open(ep, 'wb') as fh:
            fh.write(enc)
        jobs.append((util_path, ep, m, op))
    nproc = 1
    try:
        if _mp:
            nproc = max(1, min(_mp.cpu_count(), len(jobs)))
    except Exception:
        pass
    results = {}
    with _cf.ThreadPoolExecutor(max_workers=nproc) as ex:
        for m, ks in ex.map(_derive_one, jobs):
            if ks:
                results[m] = ks
            if progress:
                print("    [+] %s key derived" % m if ks else "    [!] %s failed" % m)
    if results:
        existing = _load_keysets()
        existing.update(results)
        with open(_KEYSET_CACHE, 'w') as fh:
            json.dump(existing, fh, indent=1)
        _load_keysets()
    return results

def _eqoa_decrypt(enc_bytes, module_name):
    """Decrypt a full .ENC file -> plain [uint32 usize][zlib] module bytes."""
    name = module_name.upper().replace(".ENC", "").replace(".AUT", "")
    if name not in EQOA_KEYSETS:
        raise KeyError("no keyset for module %r" % name)
    ks = EQOA_KEYSETS[name]
    def _sched(v):   # cached schedules are 44 hex-strings; accept ints too
        return [int(x, 16) if isinstance(x, str) else x for x in v]
    S1 = _sched(ks["S1"]); S2 = _sched(ks["S2"])
    SH = ks["SH"]; SHIFT = ks["SHIFT"]
    IV2 = bytes.fromhex(ks["IV2"]); declen = ks["DECLEN"]
    ct = enc_bytes[8:]
    s2_end = ((SHIFT + declen + 15) // 16 * 16) + 0x10
    s1_end = s2_end + SH + 0x10
    orig = bytearray(ct)
    need = s1_end + SH + 0x20
    if len(orig) < need:
        orig += bytes(need - len(orig))
    M = bytearray(orig)
    for w in range(0x580, s1_end, 16):                      # sweep1 (S1), CBC over ct
        M[w:w + 16] = bytes(a ^ b for a, b in zip(_rc6_dec(bytes(orig[w:w + 16]), S1), bytes(orig[w - 0x10:w])))
    M1 = bytes(M); prev = IV2
    for w in range(0, s2_end, 16):                          # sweep2 (S2), CBC over sweep1 out
        r = w + SH; Cc = bytes(M1[r:r + 16])
        M[w:w + 16] = bytes(a ^ b for a, b in zip(_rc6_dec(Cc, S2), prev)); prev = Cc
    return bytes(M[SHIFT:SHIFT + declen])


MC_MODULES = ['STATION', 'CLIENT', 'SETUP', 'SUPPORT', 'MCERR']


def _edit_setup_url(plain, url):
    """Rewrite the patch-server host:port inside decrypted SETUP ([usize][zlib]).
    TLD-agnostic (handles .com/.net/custom and re-editing a previously-set host),
    and uses the full fixed slot (host + trailing null padding) so the new host
    can be as long as the original field allows regardless of prior edits."""
    import zlib, re
    if not url:
        return plain
    body = bytearray(zlib.decompress(plain[4:]))
    # SETUP holds exactly one HOST:PORT token (the patch server); match it by
    # structure (IP:port or host.tld:port) so any host, not just patch.*, re-edits.
    m = (re.search(rb'(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}'
                   rb'|[A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,}):\d{2,5}', body)
         or re.search(rb'patch\.[A-Za-z0-9.\-]+', body))         # fallback: patch.HOST
    if not m:
        print("    [-] patch-server string not found in SETUP; leaving as-is.")
        return plain
    i = m.start()
    e = i
    while e < len(body) and body[e] != 0:          # end of the current string
        e += 1
    slot = e
    while slot < len(body) and body[slot] == 0:    # extend through null padding
        slot += 1
    avail = (slot - i) - 1                          # keep >=1 null terminator
    nb = url.encode()
    if len(nb) > avail:
        raise Exception("host:port too long for SETUP field (max %d chars)" % avail)
    body[i:slot] = nb + bytes((slot - i) - len(nb))
    print("    [+] patch-server -> %s  (was %s)" % (url, m.group().decode()))
    return struct.pack('<I', len(body)) + zlib.compress(bytes(body), 9)


_SW_TARGET  = b'stationdata/servers/stationLiveHosts.txt'
_SW_OPTIONS = b'stationdata/config/options.cfg'
# host inside an http:// URL, up to the ':' port or '/' path; well-formed only
# (requires a real .TLD boundary), so malformed/garbled entries are left untouched
# and a previously-set host re-edits cleanly.
_NEWS_HOST_RE = re.compile(rb'(http://)([A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,})(?=[:/])')

def _sub_news_host(content, patch_host):
    return _NEWS_HOST_RE.subn(lambda m: m.group(1) + patch_host.encode('ascii'), content)

def _edit_station_wad(wad, hostport=None, patch_host=None):
    """Rewrite host strings in all 4 .pak blocks of a WADF station.wad:
      - hostport   : stationLiveHosts.txt login host:port (e.g. 'auth.eqoaemu.com:9735')
      - patch_host : hostname written into every NewsURL in options.cfg (the patch host)
    Either/both may be given. Re-flows each block and fixes the directory
    offset/size; per-pak checksums are preserved (the loader does not recompute
    or enforce them). Returns the new station.wad bytes."""
    if wad[:4] != b'WADF':
        raise Exception("not a WADF archive (station.wad)")
    if hostport is None and patch_host is None:
        return wad
    login_content = (hostport.encode('ascii') + b'\r\n') if hostport else None
    out = bytearray(wad[:76])          # header + 4-entry directory (csum kept)
    delta_total = 0
    news_hits = 0
    for i in range(4):
        off    = struct.unpack_from('<L', wad, 0x10 * (i + 1))[0]
        length = struct.unpack_from('<L', wad, 0x10 * (i + 1) + 4)[0]
        p = off
        out += wad[p:p + 256]; p += 256          # 256-byte pak header (not in size)
        end = off + 256 + length                 # walk the whole block's records
        block_delta = 0
        while p < end:                           # (path, content) record pairs
            sl = struct.unpack_from('>L', wad, p)[0]
            name = wad[p + 4:p + 4 + sl]
            out += wad[p:p + 4 + sl]; p += 4 + sl         # path record: verbatim
            cl = struct.unpack_from('>L', wad, p)[0]
            content = wad[p + 4:p + 4 + cl]; p += 4 + cl
            if name == _SW_TARGET and login_content is not None:
                out += struct.pack('>L', len(login_content)) + login_content
                block_delta += len(login_content) - cl
            elif name == _SW_OPTIONS and patch_host is not None:
                newc, n = _sub_news_host(content, patch_host)
                news_hits += n
                out += struct.pack('>L', len(newc)) + newc
                block_delta += len(newc) - cl
            else:
                out += struct.pack('>L', cl) + content    # content record: verbatim
        struct.pack_into('<L', out, 0x10 * (i + 1),     off + delta_total)
        struct.pack_into('<L', out, 0x10 * (i + 1) + 4, length + block_delta)
        delta_total += block_delta
    if patch_host is not None:
        print("    [+] station.wad NewsURL host -> %s  (%d entries)" % (patch_host, news_hits))
    return bytes(out)


def patch_memcard(ps2_path, url=None, login_hostport=None):
    """Memory-card operations, in place with valid ECC:
      - optionally rewrite the login host:port inside station.wad (plain file,
        no content keys needed);
      - decrypt each module's .ENC and write it back as padded .AUT, optionally
        overriding the patch-server DNS in SETUP (needs content keys)."""
    print("\n[*] Memory card operations   (%s)" % os.path.basename(ps2_path))
    if url and ':' not in url:                 # default the patch-server port
        url = url + ':7000'
    mc = PS2MC(ps2_path)
    did = False

    # station.wad edits (unencrypted; work on an already-.AUT card too):
    #   - login host  from login_hostport
    #   - NewsURL host in options.cfg from the patch host (url), so the MOTD/news
    #     fetch points at the patch server instead of patch.everquestonlineadventures.com
    if login_hostport and ':' not in login_hostport:   # default the login port
        login_hostport = login_hostport + ':9735'
    news_host = url.split(':')[0] if url else None      # hostname only; NewsURL keeps :7000
    if login_hostport or news_host:
        ent = mc.find(MC_DIR, 'station.wad')
        if not ent:
            print("    [-] station.wad not on card; skipping station.wad edits.")
        else:
            try:
                new_wad = _edit_station_wad(mc.read(ent), login_hostport, news_host)
                mc.replace_file(MC_DIR, 'station.wad', 'station.wad', new_wad)
                if login_hostport:
                    print("    [+] station.wad login host -> %s" % login_hostport)
                print("    [+] station.wad saved  (%d bytes)" % len(new_wad))
                did = True
            except Exception as e:
                print("    [!] station.wad edit failed: %s" % e)

    # .ENC -> .AUT (+ optional SETUP DNS). Content keys required.
    has_enc = any(mc.find(MC_DIR, m + '.ENC') for m in MC_MODULES)
    if has_enc:
        if not _keys_present():
            print("    [!] Content keys are not set up, so .ENC files can't be")
            print("        decrypted. Re-run the tool and accept the key-setup")
            print("        step (needs your ISO for UTIL.REL) to convert them.")
        else:
            for mod in MC_MODULES:
                ent = mc.find(MC_DIR, mod + '.ENC')
                if not ent:
                    print("    [-] %s already .AUT / not present; skipping." % mod)
                    continue
                try:
                    plain = _eqoa_decrypt(mc.read(ent), mod)
                except Exception as e:
                    print("    [!] %s decrypt failed: %s" % (mod, e)); return 1
                if mod == 'SETUP':
                    plain = _edit_setup_url(plain, url)
                data = b'\x00' * 8 + plain                # loader reads input+8
                mc.replace_file(MC_DIR, mod + '.ENC', mod + '.AUT', data)
                print("    [+] %s.AUT  (%d bytes incl 8-byte pad)" % (mod, len(data)))
                did = True

    # SETUP patch host on an already-converted card: edit SETUP.AUT in place
    # (only when SETUP wasn't just made from .ENC above, to avoid double work).
    if url and not mc.find(MC_DIR, 'SETUP.ENC'):
        sent = mc.find(MC_DIR, 'SETUP.AUT')
        if not sent:
            print("    [-] SETUP.AUT not on card; can't set patch host.")
        else:
            try:
                aut = mc.read(sent)
                new_aut = aut[:8] + _edit_setup_url(aut[8:], url)   # [8 pad][usize][zlib]
                if new_aut != aut:
                    mc.replace_file(MC_DIR, 'SETUP.AUT', 'SETUP.AUT', new_aut)
                    print("    [+] SETUP.AUT patch host -> %s" % url)
                    did = True
                else:
                    print("    [-] SETUP.AUT unchanged (host not found or already set).")
            except Exception as e:
                print("    [!] SETUP.AUT edit failed: %s" % e)

    if did:
        mc.save()
        print("    [+] card saved in place with valid ECC")
        return 0
    print("    [-] nothing to change on the card.")
    return 1


# ─────────────────────────────────────────────────────────────────────────────
#  File-type detection
# ─────────────────────────────────────────────────────────────────────────────

def detect_file_type(f):
    """Inspect the file and return one of: 'iso', 'dnas255_img', 'util_rel'."""
    f.seek(0)
    head = f.read(8)
    if head[:4] == SNR1_MAGIC:
        return 'util_rel'
    if head.startswith(b'RESET'):
        return 'dnas255_img'
    if iso_get_root(f) is not None:
        return 'iso'
    return None


# ─────────────────────────────────────────────────────────────────────────────
#  Main
# ─────────────────────────────────────────────────────────────────────────────

def _prompt_yes_no(message, default='no'):
    """Ask the user a yes/no question and return True/False.

    `default` is 'yes' or 'no' and selects what pressing Enter does.

    For non-interactive runs (no TTY), returns False unless the
    EQOA_OVERRIDE_INTEGRITY environment variable is set to '1'/'yes'/
    'true' (case-insensitive). This lets automation explicitly opt in
    without us blocking on a prompt that nobody will answer.
    """
    # Env-var override for automation. Useful for CI/scripted runs that
    # know they want to proceed despite a warning.
    env_override = os.environ.get('EQOA_OVERRIDE_INTEGRITY', '').strip().lower()
    if env_override in ('1', 'yes', 'true', 'y'):
        print(f"[*] EQOA_OVERRIDE_INTEGRITY is set; continuing despite warning.")
        return True

    # If we're not interactive and there's no env override, refuse.
    try:
        interactive = (sys.stdin and sys.stdin.isatty() and
                       sys.stdout and sys.stdout.isatty())
    except Exception:
        interactive = False
    if not interactive:
        print("[!] Non-interactive run; refusing to proceed past integrity warning.")
        print("[!] Set EQOA_OVERRIDE_INTEGRITY=1 in the environment to override.")
        return False

    suffix = '[Y/n]' if default == 'yes' else '[y/N]'
    while True:
        try:
            answer = input(f"{message} {suffix}: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return False

        if answer == '':
            return default == 'yes'
        if answer in ('y', 'yes'):
            return True
        if answer in ('n', 'no'):
            return False
        print(f"  Please answer y or n.")


def _prompt_patch_mode():
    """Ask the user which patches to apply: DNAS bypass only, iLinkID
    fix only, or both. Returns one of 'dnas', 'ilink', 'both'.

    For non-interactive runs (no TTY), defaults to 'both' so that
    automated/scripted invocations behave the same as before this
    prompt was added. Users wanting to override that in automation can
    set the EQOA_PATCH_MODE environment variable.
    """
    # Honor an explicit env-var override if set (useful for scripting).
    env_mode = os.environ.get('EQOA_PATCH_MODE', '').strip().lower()
    if env_mode in ('dnas', 'ilink', 'both'):
        print(f"[*] Patch mode (from EQOA_PATCH_MODE): {env_mode}")
        return env_mode

    # If we're not running interactively, default to both. Don't block
    # waiting for input that will never come.
    try:
        interactive = (sys.stdin and sys.stdin.isatty() and
                       sys.stdout and sys.stdout.isatty())
    except Exception:
        interactive = False
    if not interactive:
        print("[*] Non-interactive run; applying BOTH patches (default).")
        return 'both'

    # Interactive prompt.
    print()
    print("Which patches do you want to apply?")
    print("  [1] DNAS bypass only       (modifies UTIL.REL)")
    print("  [2] iLinkID fix only       (modifies DNAS255.IMG)")
    print("  [3] Both                   (default)")
    print()
    print("WARNING: this script modifies the ISO IN PLACE. Once you pick,")
    print("the patch is permanent for that ISO. If you choose 1 or 2 and")
    print("later decide you want the other patch too, you must start from")
    print("a fresh COPY of the original unmodified ISO -- the integrity")
    print("checks won't accept a partially-patched ISO on a re-run.")
    print()

    while True:
        try:
            choice = input("Enter 1, 2, or 3 (or just press Enter for both): ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            raise

        if choice == '' or choice == '3':
            return 'both'
        if choice == '1':
            return 'dnas'
        if choice == '2':
            return 'ilink'
        print(f"  Unrecognized: {choice!r}. Please enter 1, 2, or 3.")


def patch_iso(f, path, mode='both'):
    """For an ISO: optionally patch DNAS255.IMG (iLinkID fix) and/or
    every UTIL.REL on the disc (DNAS bypass), depending on `mode`.

      mode='dnas'  -> apply ONLY the DNAS bypass (UTIL.REL stubs)
      mode='ilink' -> apply ONLY the iLinkID fix (DNAS255.IMG byte-store)
      mode='both'  -> apply both (default)

    Returns 0 if everything we touched succeeded (including no-ops);
    returns 1 only if something we attempted FAILED. Missing-file
    conditions are reported but don't fail the run."""

    overall_rc = 0
    something_done = False

    do_ilink = (mode in ('ilink', 'both'))
    do_dnas  = (mode in ('dnas',  'both'))

    # ── DNAS255.IMG (iLinkID fix) ──
    if do_ilink:
        print("[*] Locating MODULES/DNAS255.IMG ...")
        try:
            img_base, img_size = iso_find_path(f, 'MODULES/DNAS255.IMG')
            print(f"    Found at ISO offset 0x{img_base:08X}  ({img_size} bytes)")
            f.seek(img_base)
            if f.read(5) == b'RESET':
                rc = patch_dnas255(f, img_base, label='MODULES/DNAS255.IMG')
                if rc != 0:
                    overall_rc = 1
                something_done = True
            else:
                print("[!] DNAS255.IMG missing RESET magic - skipping iLinkID patch.")
                overall_rc = 1
        except FileNotFoundError as e:
            print(f"    [-] Not found: {e}  (skipping iLinkID patch)")
        except ValueError as e:
            print(f"[!] {e}")
            overall_rc = 1
    else:
        print("[*] Skipping iLinkID fix (DNAS255.IMG) per user selection.")

    # ── UTIL.REL (DNAS bypass — search whole tree) ──
    if do_dnas:
        print("\n[*] Searching ISO for UTIL.REL files ...")
        util_matches = iso_walk_for_basename(f, 'UTIL.REL')
        if not util_matches:
            print("    [-] No UTIL.REL files found in ISO.")
        else:
            print(f"    Found {len(util_matches)} UTIL.REL file(s):")
            for path_, off, size in util_matches:
                print(f"      /{path_}  @ 0x{off:08X}  ({size:,} bytes)")
            # Patch each one. Verify SNR1 magic; skip files that aren't actually REL.
            for path_, off, size in util_matches:
                f.seek(off)
                head = f.read(4)
                if head != SNR1_MAGIC:
                    print(f"\n[!] /{path_}: not a SNR1 file (magic={head!r}); skipping.")
                    continue
                rc = patch_util_rel(f, file_base=off, label=f'/{path_}')
                if rc != 0:
                    overall_rc = 1
                something_done = True
    else:
        print("\n[*] Skipping DNAS bypass (UTIL.REL) per user selection.")

    if not something_done:
        print("\n[!] Nothing patched.")
        return 1
    return overall_rc


def main(path):
    if not os.path.isfile(path):
        print(f"[!] File not found: {path}")
        return 1

    size = os.path.getsize(path)
    mb = size // (1024 * 1024)
    print(f"[*] Opening {path}  ({size:,} bytes, {mb} MB)")

    # Peek the file type read-only first so we can do an integrity check
    # before opening for write (an ISO with the wrong checksum must not be
    # touched at all).
    with open(path, 'rb') as f:
        kind = detect_file_type(f)
    if kind is None:
        print("[!] Unrecognized file type (not SNR1, not RESET, not ISO9660)")
        return 1

    # ── SHA-256 integrity check (ISO inputs only) ──
    # First-line gate: verify the entire ISO matches a known-good hash.
    # On mismatch we WARN rather than abort -- repackaged-but-otherwise-
    # identical ISOs (different rippers, repacked releases, etc.) can
    # produce a different hash with no functional difference. The user
    # is given a chance to continue if they know what they're doing.
    # The stricter ELF-XOR check below is the actual hard gate against
    # a different game build.
    if kind == 'iso':
        print(f"[*] Verifying ISO SHA-256...")
        actual_sha = compute_file_sha256(path)
        sha_label = ACCEPTED_ISO_SHA256S.get(actual_sha)
        if sha_label is not None:
            print(f"    SHA-256:  {actual_sha}  ✓ ({sha_label})")
        else:
            print(f"    SHA-256:  {actual_sha}")
            print(f"")
            print(f"[!] WARNING: ISO SHA-256 does not match the expected unmodified retail")
            print(f"[!] build. This can happen for legitimate reasons (the ISO was ripped")
            print(f"[!] differently, repacked, or is a different region/revision), or it")
            print(f"[!] can mean the ISO is genuinely modified or corrupted.")
            print(f"[!]")
            print(f"[!]   expected {EXPECTED_ISO_SHA256.lower()}")
            for h, lbl in ACCEPTED_ISO_SHA256S.items():
                if h != EXPECTED_ISO_SHA256.lower():
                    print(f"[!]   or       {h}  ({lbl})")
            print(f"[!]   actual   {actual_sha}")
            print(f"[!]")
            print(f"[!] If you continue, the script will still verify the main game ELF")
            print(f"[!] checksum below before patching anything. If that ELF check fails,")
            print(f"[!] the script WILL abort -- patches at hardcoded offsets cannot be")
            print(f"[!] safely applied to a different game build.")
            print(f"[!]")
            print(f"[!] BEFORE CONTINUING: make sure you have a backup copy of this ISO")
            print(f"[!] in case patching produces an unusable result.")
            print(f"")
            if not _prompt_yes_no("Continue past the SHA-256 warning?", default='no'):
                print(f"[!] Aborting without modification.")
                return 1
            print(f"[*] Continuing past SHA-256 warning per user choice.")

    # ── Game-ELF integrity check (ISO inputs only) ──
    # The expected checksum is the XOR fold over the main game ELF (the
    # SLUS_xxx.xx file pointed at by BOOT2 in SYSTEM.CNF). It fingerprints
    # the specific game build whose offsets the patches target. The check
    # runs on the ELF, not the whole ISO, because the patches don't modify
    # the ELF — so its checksum is invariant across runs and idempotency
    # is automatic. Mismatched ISOs are rejected before any write.
    if kind == 'iso':
        with open(path, 'rb') as f:
            elf_name = iso_get_main_elf_name(f)
            if elf_name is None:
                print("[!] Couldn't read SYSTEM.CNF / BOOT2 from ISO; "
                      "can't identify main game ELF.")
                print("[!] Aborting without modification.")
                return 1
            try:
                elf_offset, elf_size = iso_find_path(f, elf_name)
            except FileNotFoundError:
                print(f"[!] SYSTEM.CNF points at '{elf_name}' but that file "
                      "wasn't found in the ISO root.")
                print("[!] Aborting without modification.")
                return 1
            print(f"[*] Verifying main game ELF checksum")
            print(f"    File:     /{elf_name}  ({elf_size:,} bytes)")
            print(f"    Expected: 0x{EXPECTED_ELF_CHECKSUM:08X}")
            actual = xor_checksum_iso_region(f, elf_offset, elf_size)

        label = ACCEPTED_ELF_CHECKSUMS.get(actual)
        if label is not None:
            print(f"    Actual:   0x{actual:08X}  ✓ ({label})")
        else:
            print(f"    Actual:   0x{actual:08X}")
            print(f"[!] Game ELF checksum mismatch.")
            print(f"[!]   expected 0x{EXPECTED_ELF_CHECKSUM:08X}  (unmodified game build)")
            for v, lbl in ACCEPTED_ELF_CHECKSUMS.items():
                if v != EXPECTED_ELF_CHECKSUM:
                    print(f"[!]   or       0x{v:08X}  ({lbl})")
            print(f"[!]   actual   0x{actual:08X}")
            print(f"[!] This script's offsets are tied to a specific game build.")
            print(f"[!] Aborting without modification.")
            return 1

    # ── Prompt user for which patches to apply (ISO inputs only) ──
    # The raw IMG/REL paths only have one patch each, so no prompt needed.
    iso_patch_mode = 'both'
    if kind == 'iso':
        iso_patch_mode = _prompt_patch_mode()

    with open(path, 'r+b') as f:
        if kind == 'util_rel':
            print("    Detected UTIL.REL (SNR1)")
            return patch_util_rel(f, file_base=0)

        if kind == 'dnas255_img':
            print("    Detected raw DNAS255.IMG")
            return patch_dnas255(f, img_base=0)

        if kind == 'iso':
            print("    Detected ISO9660 image")
            return patch_iso(f, path, mode=iso_patch_mode)

        print(f"[!] Unhandled file kind: {kind}")
        return 1


def _wait_for_keypress():
    """Pause until the user presses a key, so a double-clicked Windows
    binary doesn't close its console window before they can read the
    output. Skipped when not running in an interactive terminal (e.g.
    in CI, in a pipeline, or when output is being captured) so
    automated invocations don't hang forever."""
    # If stdin or stdout isn't a TTY, we're being scripted -- no point
    # blocking on keypress. Also covers the case where stdin was closed.
    try:
        if not (sys.stdin and sys.stdin.isatty() and
                sys.stdout and sys.stdout.isatty()):
            return
    except Exception:
        return

    print()  # blank line for visual separation
    try:
        if os.name == 'nt':
            # Windows: msvcrt.getch() returns immediately on any keypress
            # (no Enter required). Available in the standard library on
            # Windows-only.
            import msvcrt
            print("Press any key to exit...", end='', flush=True)
            msvcrt.getch()
            print()
        else:
            # POSIX: Enter-to-continue is the simplest portable approach.
            # Avoids fiddling with termios for raw single-key reads.
            input("Press Enter to exit...")
    except (KeyboardInterrupt, EOFError):
        # User hit Ctrl-C or stdin was closed -- proceed to exit.
        pass


# ─────────────────────────────────────────────────────────────────────────────
#  Interactive menu  (double-click entry point)
# ─────────────────────────────────────────────────────────────────────────────

def _iso_integrity_ok(path):
    """Run the SHA-256 (warn) + ELF-XOR (hard) gates on an ISO. Returns True
    to proceed, False to abort. Accepts post-SLUS-patch ELF checksums."""
    actual_sha = compute_file_sha256(path)
    if ACCEPTED_ISO_SHA256S.get(actual_sha) is None:
        print(f"[!] ISO SHA-256 not the known unmodified hash (ok if ripped/repacked,")
        print(f"[!] or if you've already patched this ISO once).  actual {actual_sha}")
        if not _prompt_yes_no("Continue past the SHA-256 warning?", default='yes'):
            print("[!] Aborting without modification.")
            return False
    with open(path, 'rb') as f:
        elf_name = iso_get_main_elf_name(f)
        if not elf_name:
            print("[!] Couldn't read SYSTEM.CNF/BOOT2 — can't identify the game ELF.")
            return False
        try:
            elf_off, elf_size = iso_find_path(f, elf_name)
        except FileNotFoundError:
            print(f"[!] BOOT2 names '{elf_name}' but it's missing from the ISO root.")
            return False
        actual = xor_checksum_iso_region(f, elf_off, elf_size)
    label = ACCEPTED_ELF_CHECKSUMS.get(actual)
    if label is None:
        print(f"[!] Game ELF checksum 0x{actual:08X} is not a known {elf_name} build.")
        print(f"[!] These patches are build-specific — aborting without modification.")
        return False
    print(f"[*] Game ELF /{elf_name}: 0x{actual:08X}  ✓ ({label})")
    return True


def _autofind(exts):
    """Find candidate files with the given extensions in the launch dir and
    the tool's own dir."""
    import glob
    dirs = [os.getcwd(),
            getattr(sys, '_MEIPASS', None),
            os.path.dirname(os.path.abspath(sys.argv[0] if getattr(sys, 'frozen', False)
                                            else __file__))]
    seen = []
    for d in dirs:
        if not d:
            continue
        for ext in exts:
            for p in glob.glob(os.path.join(d, '*' + ext)):
                if p not in seen and '.bak' not in os.path.basename(p):
                    seen.append(p)
    return seen


def _ask_path(kind, exts, hint=None):
    """Resolve a file path: use hint, else auto-find (confirm if one), else ask."""
    if hint and os.path.isfile(hint):
        return hint
    cands = _autofind(exts)
    if len(cands) == 1:
        if _prompt_yes_no(f"Use {kind}: {os.path.basename(cands[0])}?", default='yes'):
            return cands[0]
    elif len(cands) > 1:
        print(f"Multiple {kind} files found:")
        for i, c in enumerate(cands, 1):
            print(f"   {i}) {os.path.basename(c)}")
    try:
        p = input(f"Path to {kind}{' (blank=cancel)' if True else ''}: ").strip().strip('"')
    except (EOFError, KeyboardInterrupt):
        return None
    return p if p and os.path.isfile(p) else None


def _read_iso_file(iso_path, basename):
    """Return the bytes of the first file named `basename` in the ISO, or None."""
    try:
        with open(iso_path, 'rb') as f:
            m = iso_walk_for_basename(f, basename)
            if not m:
                return None
            off, size = m[0][1], m[0][2]
            f.seek(off)
            return f.read(size)
    except Exception:
        return None


def _ensure_keys_at_boot(iso_hint=None, card_hint=None):
    """Make sure content-decryption keys exist before the menu. Keys are
    derived once from the user's own UTIL.REL (never shipped) and cached."""
    if _keys_present():
        return True
    print("\n" + "-" * 64)
    print("  Content-decryption keys are not set up on this machine yet.")
    print("-" * 64)
    print("  They're required for option 4 (memory-card .ENC -> .AUT).")
    print("  The ISO options (1/2/3) do NOT need them.")
    print("  Nothing is bundled: the keys are derived from YOUR game's")
    print("  UTIL.REL by running the real DNAS key-setup code locally.")
    per, total, ncores = _estimate_eta()
    print("  Estimated time on this machine (%d core(s)): %s"
          % (ncores, _fmt_eta(total)))
    print("  (%s per module; varies with CPU speed and age.)" % _fmt_eta(per))
    if not _prompt_yes_no("  Derive the keys now?", default='yes'):
        print("[*] Skipping. Option 4 stays unavailable until keys are derived.")
        return False

    iso = _ask_path('ISO/disc image (for UTIL.REL)', ['.iso', '.bin'], iso_hint)
    if not iso:
        print("[!] An ISO is required to read UTIL.REL. Key setup cancelled.")
        return False
    util_bytes = _read_iso_file(iso, 'UTIL.REL')
    if not util_bytes:
        print("[!] UTIL.REL was not found inside that ISO. Key setup cancelled.")
        return False

    enc_map = {}
    card = _ask_path('memory card (.ps2) holding the .ENC modules',
                     ['.ps2'], card_hint)
    if card:
        try:
            mc = PS2MC(card)
            for m in MC_MODULES:
                ent = mc.find(MC_DIR, m + '.ENC')
                if ent:
                    enc_map[m] = mc.read(ent)
        except Exception as e:
            print("[!] Could not read .ENC from the card: %s" % e)
    for m in MC_MODULES:                       # fall back to .ENC inside the ISO
        if m in enc_map:
            continue
        b = _read_iso_file(iso, m + '.ENC')
        if b:
            enc_map[m] = b
    if not enc_map:
        print("[!] No .ENC modules found on the card or in the ISO.")
        return False

    print("\n[*] Deriving keys for %d module(s) - running the real DNAS"
          % len(enc_map))
    print("    key-setup; please wait (%s). You only do this once." % _fmt_eta(total))
    _derive_keysets(util_bytes, enc_map)
    if _keys_present():
        print("[+] All keys derived and cached to keysets.cache.json.")
        return True
    print("[!] Key derivation incomplete; option 4 may not work for all modules.")
    return bool(_load_keysets())


def run_menu(iso_hint=None, card_hint=None):
    print("=" * 64)
    print("  EQOA Frontiers patch tool")
    print("=" * 64)
    _ensure_keys_at_boot(iso_hint, card_hint)

    ran = False
    last_rc = 0
    while True:
        print("\nPick the operations to run (e.g. '1 3 4', or 'A' for all):")
        print("  1) iLinkID fix                 (DNAS255.IMG in the ISO)")
        print("  2) DNAS2 bypass                (UTIL.REL in the ISO)")
        print("  3) SLUS: load .AUT + sig bypass (main ELF in the ISO)")
        print("  4) Memory card .ENC -> .AUT    (+ optional DNS override)")
        print("  A) All of the above  (recommended)")
        print("  q) Quit")
        try:
            sel = input("> ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return last_rc if ran else 1
        if sel in ('q', 'quit'):
            print("Bye.")
            return last_rc
        if sel == '':
            continue
        chosen = set('1234') if sel in ('a', 'all') else set(c for c in sel if c in '1234')
        if not chosen:
            print("No valid options selected.")
            continue

        do_iso = bool(chosen & {'1', '2', '3'})
        overall = 0

        # ── ISO operations ──
        if do_iso:
            iso = _ask_path('ISO/disc image', ['.iso', '.bin'], iso_hint)
            if not iso:
                print("[!] No ISO provided; skipping ISO operations.")
            else:
                print(f"\n[*] ISO: {iso}")
                if not _iso_integrity_ok(iso):
                    overall = 1
                else:
                    declen = False
                    if '3' in chosen:
                        # WARNING: declen-safety overwrites the stock memcpy-length
                        # calc at file 0x299C (addiu s0,s1,-8). Because the base .AUT
                        # patch forces the 0x2910 branch unconditional, s0 is then left
                        # holding the DNAS call's return value instead of (size-8) ->
                        # garbage copy length -> overrun past 0x2000000 -> client freeze
                        # (observed on SUPPORT.AUT). Leave OFF. Only enable for a build
                        # you have specifically verified needs it.
                        declen = _prompt_yes_no(
                            "   include declen-safety in the SLUS patch? "
                            "(NOT recommended: can freeze the client on large modules "
                            "like SUPPORT -- leave off unless you know you need it)",
                            default='no')
                    if _prompt_yes_no("   back up the ISO first? (large copy)", default='no'):
                        import shutil
                        shutil.copy(iso, iso + '.bak')
                        print(f"   backed up -> {os.path.basename(iso)}.bak")
                    with open(iso, 'r+b') as f:
                        if '1' in chosen:
                            if patch_iso(f, iso, mode='ilink') != 0:
                                overall = 1
                        if '2' in chosen:
                            if patch_iso(f, iso, mode='dnas') != 0:
                                overall = 1
                        if '3' in chosen:
                            elf_name = iso_get_main_elf_name(f)
                            elf_off, elf_size = iso_find_path(f, elf_name)
                            if patch_slus_in_iso(f, elf_off, elf_size,
                                                 declen_safety=declen,
                                                 label=f'/{elf_name}') != 0:
                                overall = 1

        # ── Memory-card operation ──
        if '4' in chosen:
            card = _ask_path('memory card (.ps2)', ['.ps2'], card_hint)
            if not card:
                print("[!] No memory card provided; skipping card operation.")
            else:
                try:
                    url = input("   patch-server host:port for SETUP "
                                "(blank = leave as-is): ").strip()
                except (EOFError, KeyboardInterrupt):
                    url = ''
                try:
                    login = input("   login host:port for station.wad, e.g. "
                                  "patch.eqoaemu.com:9735 (blank = skip): ").strip()
                except (EOFError, KeyboardInterrupt):
                    login = ''
                import shutil
                shutil.copy(card, card + '.bak')
                print(f"   backed up card -> {os.path.basename(card)}.bak")
                try:
                    if patch_memcard(card, url=url or None,
                                     login_hostport=login or None) != 0:
                        overall = 1
                except Exception as e:
                    print(f"[!] Memory-card patch failed: {e}")
                    overall = 1

        ran = True
        last_rc = overall
        print("\n[+] Done." if overall == 0 else "\n[!] Finished with errors.")
        print("\nReturning to the menu. Choose another option or 'q' to quit.")


if __name__ == '__main__':
    # Engine mode: when frozen, the key-derivation subprocess re-invokes this
    # same .exe with EQOA_BYOK_ENGINE=1 and runs the bundled interpreter.
    if os.environ.get('EQOA_BYOK_ENGINE') == '1':
        import runpy
        try:
            runpy.run_path(_BYOK_ENGINE, run_name='__main__')
        finally:
            sys.exit(0)

    rc = 1
    try:
        # Backward-compatible quick path: a single file dragged onto the tool.
        #   raw DNAS255.IMG / UTIL.REL  -> patch directly
        #   .iso/.bin or .ps2           -> open the menu pre-filled with it
        iso_hint = card_hint = None
        if len(sys.argv) == 2 and os.path.isfile(sys.argv[1]):
            p = sys.argv[1]
            ext = os.path.splitext(p)[1].lower()
            if ext == '.ps2':
                card_hint = p
                rc = run_menu(card_hint=card_hint)
            elif ext in ('.iso', '.bin'):
                iso_hint = p
                rc = run_menu(iso_hint=iso_hint)
            else:
                rc = main(p)          # raw IMG/REL
                if rc == 0:
                    print(f"\n[+] Done.")
        else:
            rc = run_menu()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
        rc = 130
    except Exception as e:
        import traceback
        print(f"\n[!] Unexpected error: {e}")
        traceback.print_exc()
        rc = 1
    finally:
        _wait_for_keypress()
    sys.exit(rc)