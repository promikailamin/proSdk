#!/usr/bin/env python3
import hashlib
import struct
import sys
import zlib

def verify_dex(path, expected_ver):
    with open(path, "rb") as f:
        data = f.read()

    assert len(data) >= 0x70, f"DEX too small: {len(data)}"
    magic = data[0:8]
    exp_magic = f"dex\n{expected_ver}\0".encode("ascii")
    assert magic == exp_magic, f"Bad magic: {magic!r} != {exp_magic!r}"

    checksum, = struct.unpack_from("<I", data, 8)
    calc_adler = zlib.adler32(data[12:]) & 0xFFFFFFFF
    assert checksum == calc_adler, f"Checksum mismatch: {checksum:#x} != {calc_adler:#x}"

    sig = data[12:32]
    calc_sha1 = hashlib.sha1(data[32:]).digest()
    assert sig == calc_sha1, "SHA-1 signature mismatch"

    file_size, hdr_size, endian = struct.unpack_from("<III", data, 32)
    assert file_size == len(data), f"file_size mismatch: {file_size} != {len(data)}"
    assert hdr_size == 0x70, f"header_size != 0x70: {hdr_size:#x}"
    assert endian == 0x12345678, f"Bad endian_tag: {endian:#x}"

    (map_off, str_sz, str_off, typ_sz, typ_off,
     pro_sz, pro_off, fld_sz, fld_off, mth_sz, mth_off,
     cls_sz, cls_off, data_sz, data_off) = struct.unpack_from("<15I", data, 52)

    assert map_off >= data_off and map_off < file_size, "Invalid map_off"
    assert cls_sz >= 1, "No class_defs"

    # Verify strings are strictly sorted
    prev_s = None
    for i in range(str_sz):
        soff, = struct.unpack_from("<I", data, str_off + i * 4)
        p = soff
        while data[p] & 0x80:
            p += 1
        p += 1
        end = data.index(0, p)
        s = data[p:end].decode("utf-8", errors="replace")
        if prev_s is not None:
            assert prev_s < s, f"Strings not sorted: {prev_s!r} >= {s!r}"
        prev_s = s

    # Verify types are strictly sorted by descriptor_idx
    prev_t = -1
    for i in range(typ_sz):
        didx, = struct.unpack_from("<I", data, typ_off + i * 4)
        assert prev_t < didx, f"Types not sorted at {i}"
        prev_t = didx

    print(f"[PASS] {path}: magic=dex\\n{expected_ver} size={file_size} strings={str_sz} types={typ_sz} methods={mth_sz} classes={cls_sz}")

if __name__ == "__main__":
    verify_dex(sys.argv[1], sys.argv[2])
