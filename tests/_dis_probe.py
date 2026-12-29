import pefile, capstone
P = r'E:\SteamLibrary\steamapps\common\Halo Campaign Evolved\Meteorite\Binaries\Win64\HaloSimulation_tag_release.dll'
pe = pefile.PE(P)
img = pe.get_memory_mapped_image()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); md.detail = True
import sys
ranges = [(int(a,16),int(b,16)) for a,b in (x.split(':') for x in sys.argv[1:])]
for lo,hi in ranges:
    print('--- 0x%X' % lo)
    for i in md.disasm(bytes(img[lo:hi]), 0x180000000+lo):
        print('  %X  %-26s %s %s' % (i.address-0x180000000, i.bytes.hex(' '), i.mnemonic, i.op_str))
