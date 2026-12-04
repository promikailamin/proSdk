#!/usr/bin/env python3
import struct
import sys
import zipfile

def check_has_res_map(axml_bytes, label):
    pos = 8
    found_map = False
    while pos + 8 <= len(axml_bytes):
        ctype, chdr, csz = struct.unpack_from("<HHI", axml_bytes, pos)
        if ctype == 0x0180:
            found_map = True
            break
        pos += csz
    assert found_map, f"{label}: missing RES_XML_RESOURCE_MAP_TYPE (0x0180)"

def verify_apk(apk_path):
    with zipfile.ZipFile(apk_path, "r") as zf:
        names = zf.namelist()
        assert "AndroidManifest.xml" in names, "Missing AndroidManifest.xml"
        assert "resources.arsc" in names, "Missing resources.arsc"
        assert "res/layout/activity_main.xml" in names, "Missing layout XML"
        assert "assets/hello.txt" in names, "Missing assets/hello.txt"

        manifest = zf.read("AndroidManifest.xml")
        m_type, m_hdr, m_sz = struct.unpack_from("<HHI", manifest, 0)
        assert m_type == 0x0003 and m_hdr == 8 and m_sz == len(manifest), "Bad AXML manifest"
        check_has_res_map(manifest, "AndroidManifest.xml")

        arsc = zf.read("resources.arsc")
        a_type, a_hdr, a_sz, a_pkgs = struct.unpack_from("<HHII", arsc, 0)
        assert a_type == 0x0002 and a_hdr == 12 and a_sz == len(arsc) and a_pkgs == 1, "Bad ARSC table"

        layout = zf.read("res/layout/activity_main.xml")
        l_type, l_hdr, l_sz = struct.unpack_from("<HHI", layout, 0)
        assert l_type == 0x0003 and l_sz == len(layout), "Bad AXML layout"
        check_has_res_map(layout, "activity_main.xml")

    print(f"[PASS] {apk_path}: valid APK (AXML+0x0180 manifest={len(manifest)}B, ARSC={len(arsc)}B, layout={len(layout)}B, assets ok)")

if __name__ == "__main__":
    verify_apk(sys.argv[1])
