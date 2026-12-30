"""Copy a PE with its debug data directory zeroed (and the CodeView record blanked), so no tool can
locate its PDB.   python3 -I strip_debugdir.py <in.exe> <out.exe>"""
import struct, sys

d = bytearray(open(sys.argv[1], "rb").read())
pe = struct.unpack_from("<I", d, 0x3C)[0]
opt = pe + 24
assert struct.unpack_from("<H", d, opt)[0] == 0x20B, "PE32+ only"
nsec = struct.unpack_from("<H", d, pe + 6)[0]
sec0 = opt + struct.unpack_from("<H", d, pe + 20)[0]
dd = opt + 112 + 6 * 8                    # IMAGE_DIRECTORY_ENTRY_DEBUG
rva, size = struct.unpack_from("<II", d, dd)


def off(r):
    for i in range(nsec):
        s = sec0 + 40 * i
        vs, va, rs, ro = struct.unpack_from("<IIII", d, s + 8)
        if va <= r < va + max(vs, rs):
            return ro + r - va
    return None


if rva and size:
    o = off(rva)
    for k in range(size // 28):          # IMAGE_DEBUG_DIRECTORY entries: blank what they point at
        e = o + 28 * k
        dsz, _, raw = struct.unpack_from("<III", d, e + 16)
        if raw and dsz:
            d[raw:raw + dsz] = bytes(dsz)
        d[e:e + 28] = bytes(28)
    struct.pack_into("<II", d, dd, 0, 0)
open(sys.argv[2], "wb").write(bytes(d))
