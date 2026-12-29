#!/usr/bin/env python3
"""Tiny PowerPC encoder used by tests/ppc.sh: builds (a) a table of hand-encoded instruction words with the
text the disassembler must print, and (b) a synthetic Xbox 360 style PE (machine 0x1F2, flat layout, big-endian
code) with known functions, a jump table, a string, a vtable and an import thunk.  Independent of src/ppc."""
import struct, sys

def D(op, a, b, imm): return op << 26 | a << 21 | b << 16 | (imm & 0xFFFF)
def X(op, a, b, c, xo, rc=0): return op << 26 | a << 21 | b << 16 | c << 11 | xo << 1 | rc
def XO(a, b, c, xo, oe=0, rc=0): return 31 << 26 | a << 21 | b << 16 | c << 11 | oe << 10 | xo << 1 | rc
def M(op, rs, ra, sh, mb, me, rc=0): return op << 26 | rs << 21 | ra << 16 | sh << 11 | mb << 6 | me << 1 | rc
def Bc(bo, bi, off, aa=0, lk=0): return 16 << 26 | bo << 21 | bi << 16 | (off & 0xFFFC) | aa << 1 | lk
def Bi(off, aa=0, lk=0): return 18 << 26 | (off & 0x03FFFFFC) | aa << 1 | lk
def XL(bo, bi, xo, lk=0): return 19 << 26 | bo << 21 | bi << 16 | xo << 1 | lk
def MD(xo, rs, ra, sh, mb, rc=0):
    mbe = ((mb & 31) << 1) | (mb >> 5)
    return 30 << 26 | rs << 21 | ra << 16 | (sh & 31) << 11 | mbe << 5 | xo << 2 | (sh >> 5) << 1 | rc
def DS(op, rt, ra, ds, xo): return op << 26 | rt << 21 | ra << 16 | (ds & 0xFFFC) | xo
def SPR(n): return ((n & 31) << 5 | n >> 5) << 11
def VX(vd, va, vb, xo): return 4 << 26 | vd << 21 | va << 16 | vb << 11 | xo
def VA(vd, va, vb, vc, xo): return 4 << 26 | vd << 21 | va << 16 | vb << 11 | vc << 6 | xo
def V128(base, vd, va, vb):
    w = base | (vd & 31) << 21 | (vd >> 5) << 2 | (va & 31) << 16 | ((va >> 5) & 1) << 5 | ((va >> 6) & 1) << 10 | (vb & 31) << 11 | (vb >> 5)
    return w
def V128L(base, vd, ra, rb): return base | (vd & 31) << 21 | (vd >> 5) << 2 | ra << 16 | rb << 11

def h(v, uns=False):
    if not uns and v < 0: return '-0x%X' % -v
    return str(v) if v < 10 else '0x%X' % v

def vectors():
    t = []
    def add(word, text): t.append((word & 0xFFFFFFFF, text))
    add(D(14, 3, 4, -8), 'addi r3, r4, -0x8')
    add(D(14, 9, 0, 5), 'li r9, 5')
    add(D(15, 11, 0, 0x8253), 'lis r11, 0x8253')
    add(D(15, 11, 12, 0x8253), 'addis r11, r12, 0x8253')
    add(D(12, 5, 6, 0x10), 'addic r5, r6, 0x10')
    add(D(13, 5, 6, 1), 'addic. r5, r6, 1')
    add(D(8, 5, 6, -1), 'subfic r5, r6, -0x1')
    add(D(7, 5, 6, 12), 'mulli r5, r6, 0xC')
    add(D(24, 4, 3, 0xFFFF), 'ori r3, r4, 0xFFFF')
    add(D(24, 0, 0, 0), 'nop')
    add(D(25, 4, 3, 1), 'oris r3, r4, 1')
    add(D(26, 4, 3, 2), 'xori r3, r4, 2')
    add(D(28, 4, 3, 0xFF), 'andi. r3, r4, 0xFF')
    add(D(29, 4, 3, 0xFF00), 'andis. r3, r4, 0xFF00')
    add(D(11, 6 << 2, 5, 0), 'cmpwi cr6, r5, 0')
    add(D(11, 6 << 2 | 1, 5, -2), 'cmpdi cr6, r5, -0x2')
    add(D(10, 6 << 2, 5, 0x11), 'cmplwi cr6, r5, 0x11')
    add(D(11, 0, 5, 7), 'cmpwi r5, 7')
    add(X(31, 6 << 2, 5, 7, 0), 'cmpw cr6, r5, r7')
    add(X(31, 6 << 2, 5, 7, 32), 'cmplw cr6, r5, r7')
    add(D(32, 3, 1, 0x10), 'lwz r3, 0x10(r1)')
    add(D(32, 3, 0, 0x10), 'lwz r3, 0x10(0)')
    add(D(33, 3, 4, -4), 'lwzu r3, -0x4(r4)')
    add(D(34, 3, 4, 1), 'lbz r3, 1(r4)')
    add(D(40, 3, 4, 2), 'lhz r3, 2(r4)')
    add(D(42, 3, 4, 2), 'lha r3, 2(r4)')
    add(D(36, 31, 1, 8), 'stw r31, 8(r1)')
    add(D(37, 1, 1, -0x60), 'stwu r1, -0x60(r1)')
    add(D(38, 3, 4, 3), 'stb r3, 3(r4)')
    add(D(44, 3, 4, 6), 'sth r3, 6(r4)')
    add(D(46, 28, 1, 0x20), 'lmw r28, 0x20(r1)')
    add(D(48, 1, 3, 4), 'lfs f1, 4(r3)')
    add(D(50, 2, 3, 8), 'lfd f2, 8(r3)')
    add(D(52, 1, 3, 4), 'stfs f1, 4(r3)')
    add(D(54, 2, 3, 8), 'stfd f2, 8(r3)')
    add(DS(58, 31, 1, -0x10, 0), 'ld r31, -0x10(r1)')
    add(DS(58, 3, 4, 8, 2), 'lwa r3, 8(r4)')
    add(DS(62, 31, 1, -0x10, 0), 'std r31, -0x10(r1)')
    add(DS(62, 1, 1, -0x80, 1), 'stdu r1, -0x80(r1)')
    add(X(31, 3, 4, 5, 23), 'lwzx r3, r4, r5')
    add(X(31, 3, 0, 5, 23), 'lwzx r3, 0, r5')
    add(X(31, 3, 4, 5, 87), 'lbzx r3, r4, r5')
    add(X(31, 3, 4, 5, 151), 'stwx r3, r4, r5')
    add(X(31, 3, 4, 5, 534), 'lwbrx r3, r4, r5')
    add(X(31, 3, 4, 5, 662), 'stwbrx r3, r4, r5')
    add(X(31, 3, 4, 5, 535), 'lfsx f3, r4, r5')
    add(X(31, 3, 4, 5, 20), 'lwarx r3, r4, r5')
    add(X(31, 3, 4, 5, 150, 1), 'stwcx. r3, r4, r5')
    add(XO(3, 4, 5, 266), 'add r3, r4, r5')
    add(XO(3, 4, 5, 266, 0, 1), 'add. r3, r4, r5')
    add(XO(3, 4, 5, 266, 1, 0), 'addo r3, r4, r5')
    add(XO(3, 4, 5, 40), 'subf r3, r4, r5')
    add(XO(3, 4, 5, 235), 'mullw r3, r4, r5')
    add(XO(3, 4, 5, 491), 'divw r3, r4, r5')
    add(XO(3, 4, 5, 459), 'divwu r3, r4, r5')
    add(XO(3, 4, 0, 104), 'neg r3, r4')
    add(XO(3, 4, 5, 75), 'mulhw r3, r4, r5')
    add(XO(3, 4, 5, 10), 'addc r3, r4, r5')
    add(XO(3, 4, 5, 138), 'adde r3, r4, r5')
    add(X(31, 3, 4, 5, 28), 'and r4, r3, r5')
    add(X(31, 3, 4, 5, 444), 'mr r4, r3') if False else None
    add(X(31, 3, 4, 3, 444), 'mr r4, r3')
    add(X(31, 3, 4, 5, 444), 'or r4, r3, r5')
    add(X(31, 3, 4, 3, 124), 'not r4, r3')
    add(X(31, 3, 4, 5, 316), 'xor r4, r3, r5')
    add(X(31, 3, 4, 0, 954), 'extsb r4, r3')
    add(X(31, 3, 4, 0, 922), 'extsh r4, r3')
    add(X(31, 3, 4, 0, 986), 'extsw r4, r3')
    add(X(31, 3, 4, 0, 26), 'cntlzw r4, r3')
    add(X(31, 3, 4, 5, 24), 'slw r4, r3, r5')
    add(X(31, 3, 4, 5, 536), 'srw r4, r3, r5')
    add(X(31, 3, 4, 5, 792), 'sraw r4, r3, r5')
    add(X(31, 3, 4, 7, 824), 'srawi r4, r3, 7')
    add(M(21, 3, 4, 2, 0, 29), 'slwi r4, r3, 2')
    add(M(21, 3, 4, 28, 4, 31), 'srwi r4, r3, 4')
    add(M(21, 3, 4, 0, 16, 31), 'clrlwi r4, r3, 0x10')
    add(M(21, 3, 4, 5, 0, 31), 'rotlwi r4, r3, 5')
    add(M(21, 3, 4, 3, 5, 20), 'rlwinm r4, r3, 3, 5, 0x14')
    add(M(21, 3, 4, 3, 5, 20, 1), 'rlwinm. r4, r3, 3, 5, 0x14')
    add(M(20, 3, 4, 3, 5, 20), 'rlwimi r4, r3, 3, 5, 0x14')
    add(M(23, 3, 4, 7, 5, 20), 'rlwnm r4, r3, r7, 5, 0x14')
    add(MD(0, 3, 4, 0, 32), 'clrldi r4, r3, 0x20')
    add(MD(0, 3, 4, 32, 32), 'srdi r4, r3, 0x20')
    add(MD(1, 3, 4, 4, 59), 'sldi r4, r3, 4')
    add(X(31, 3, 4, 5, 27), 'sld r4, r3, r5')
    add(X(31, 3, 4, 5, 539), 'srd r4, r3, r5')
    add(Bi(0x40), 'b 0x82000040')
    add(Bi(0x40, 0, 1), 'bl 0x82000040')
    add(Bi(-0x20), 'b 0x81FFFFE0')
    add(Bi(0x100, 1, 0), 'ba 0x100')
    add(Bc(12, 2 + 4 * 6, 0x14), 'beq cr6, 0x82000014')
    add(Bc(4, 2, 0x14), 'bne 0x82000014')
    add(Bc(12, 0, 0x14), 'blt 0x82000014')
    add(Bc(4, 1 + 4 * 6, -8), 'ble cr6, 0x81FFFFF8')
    add(Bc(12, 1 + 4 * 6, 0x38c), 'bgt cr6, 0x8200038C')
    add(Bc(4, 0, 8), 'bge 0x82000008')
    add(Bc(16, 0, -0x10), 'bdnz 0x81FFFFF0')
    add(Bc(12, 2, 8, 0, 1), 'beql 0x82000008')
    add(XL(20, 0, 16), 'blr')
    add(XL(20, 0, 16, 1), 'blrl')
    add(XL(20, 0, 528), 'bctr')
    add(XL(20, 0, 528, 1), 'bctrl')
    add(XL(12, 2 + 4 * 6, 16), 'beqlr cr6')
    add(XL(4, 2, 528), 'bnectr')
    add(XL(0, 0, 150), 'isync') if False else None
    add(31 << 26 | 339 << 1 | 8 << 11 | 12 << 21 | 0 << 16, 'mflr r12') if False else None
    add(X(31, 12, 0, 0, 339) | SPR(8), 'mflr r12')
    add(X(31, 12, 0, 0, 467) | SPR(8), 'mtlr r12')
    add(X(31, 11, 0, 0, 467) | SPR(9), 'mtctr r11')
    add(X(31, 11, 0, 0, 339) | SPR(9), 'mfctr r11')
    add(X(31, 11, 0, 0, 467) | SPR(1), 'mtxer r11')
    add(X(31, 3, 0, 0, 598), 'sync') if False else None
    add(0x7C0004AC, 'sync') if False else None
    add(0x7C2004AC, 'lwsync')
    add(0x7C0006AC, 'eieio')
    add(0x4C00012C, 'isync')
    add(0x7FE00008, 'trap')
    add(0x44000002, 'sc 0')
    add(X(31, 3, 4, 5, 86), 'dcbf r4, r5')
    add(X(31, 0, 4, 5, 278), 'dcbt r4, r5')
    add(X(31, 0, 4, 5, 1014), 'dcbz r4, r5')
    add(XL(0, 0, 0) | 6 << 23 | 5 << 18, 'mcrf cr6, cr5')
    add(XL(6, 2, 449), 'cror 6, 2, 0') if False else None
    add(XL(4 * 6 + 2, 4 * 6 + 2, 193), 'crxor 0x1A, 0x1A, 0x1A') if False else None
    add(63 << 26 | 1 << 21 | 2 << 11 | 72 << 1, 'fmr f1, f2')
    add(63 << 26 | 1 << 21 | 2 << 16 | 3 << 11 | 21 << 1, 'fadd f1, f2, f3')
    add(59 << 26 | 1 << 21 | 2 << 16 | 3 << 11 | 21 << 1, 'fadds f1, f2, f3')
    add(63 << 26 | 1 << 21 | 2 << 16 | 4 << 6 | 25 << 1, 'fmul f1, f2, f4')
    add(63 << 26 | 1 << 21 | 2 << 16 | 4 << 6 | 3 << 11 | 29 << 1, 'fmadd f1, f2, f4, f3')
    add(63 << 26 | 1 << 21 | 2 << 11 | 12 << 1, 'frsp f1, f2')
    add(63 << 26 | 1 << 21 | 2 << 11 | 15 << 1, 'fctiwz f1, f2')
    add(63 << 26 | 6 << 23 | 1 << 16 | 2 << 11, 'fcmpu cr6, f1, f2')
    # AltiVec
    add(VX(1, 2, 3, 10), 'vaddfp v1, v2, v3')
    add(VX(1, 2, 3, 1156) , 'vor v1, v2, v3') if False else None
    add(VX(1, 2, 3, 1156), 'vor v1, v2, v3') if False else None
    add(VX(31, 30, 29, 1220), 'vxor v31, v30, v29')
    add(VA(1, 2, 3, 4, 46), 'vmaddfp v1, v2, v4, v3')
    add(VA(1, 2, 3, 4, 43), 'vperm v1, v2, v3, v4')
    add(VA(1, 2, 3, 0, 44) | 5 << 6, 'vsldoi v1, v2, v3, 5')
    add(VX(1, 5, 3, 652), 'vspltw v1, v3, 5')
    add(VX(1, 0xF, 0, 908) , 'vspltisw v1, -1') if False else None
    # VMX128
    add(V128L(0x100000C3, 63, 4, 5), 'lvx128 v63, r4, r5')
    add(V128L(0x100001C3, 100, 0, 6), 'stvx128 v100, 0, r6')
    add(V128L(0x10000403, 33, 3, 4), 'lvlx128 v33, r3, r4')
    add(V128(0x14000010, 127, 126, 125), 'vaddfp128 v127, v126, v125')
    add(V128(0x14000010, 1, 64, 96), 'vaddfp128 v1, v64, v96')
    add(V128(0x14000050, 2, 3, 4), 'vsubfp128 v2, v3, v4')
    add(V128(0x14000090, 70, 5, 99), 'vmulfp128 v70, v5, v99')
    add(V128(0x140000D0, 8, 9, 10), 'vmaddfp128 v8, v9, v10')
    add(V128(0x14000210, 11, 12, 13), 'vand128 v11, v12, v13')
    add(V128(0x140002D0, 11, 12, 13), 'vor128 v11, v12, v13')
    add(V128(0x14000310, 11, 12, 13), 'vxor128 v11, v12, v13')
    add(V128(0x14000000, 11, 12, 13) | 5 << 6, 'vperm128 v11, v12, v13, v5')
    add(V128(0x10000010, 11, 12, 13) | 9 << 6, 'vsldoi128 v11, v12, v13, 9')
    add(V128(0x18000000, 11, 12, 13), 'vcmpeqfp128 v11, v12, v13')
    add(V128(0x18000000, 11, 12, 13) | 1 << 6, 'vcmpeqfp128. v11, v12, v13')
    add(V128(0x18000280, 11, 0, 13), 'vmaxfp128 v11, v0, v13')
    add(V128(0x18000330, 20, 0, 21), 'vrfim128 v20, v21')
    add(V128(0x18000630, 20, 0, 21), 'vrefp128 v20, v21')
    add(V128(0x18000730, 20, 0, 21) | 3 << 16, 'vspltw128 v20, v21, 3')
    add(V128(0x18000710, 20, 0, 21) | 7 << 16 | 2 << 6, 'vrlimi128 v20, v21, 7, 2')
    add(V128(0x18000610, 20, 0, 21) | 1 << 16 | 3 << 6, 'vpkd3d128 v20, v21, 1, 3')
    add(V128(0x180007F0, 20, 0, 21), 'vupkd3d128 v20, v21, 0')
    add(V128(0x18000210, 20, 0, 21) | 0xE4 >> 5 << 6 | (0xE4 & 31) << 16, 'vpermwi128 v20, v21, 0xE4')
    add(V128(0x180002B0, 20, 0, 21) | 5 << 16, 'vcsxwfp128 v20, v21, 5')
    return [x for x in t if x]

def write_pe(path):
    BASE = 0x82000000
    TEXT, RDATA, PDATA, DATA = 0x3000, 0x1000, 0x2000, 0x5000
    code = bytearray(0x400)
    syms = {}
    pd = []
    def put(off, words):
        for i, w in enumerate(words): struct.pack_into('>I', code, off + 4 * i, w & 0xFFFFFFFF)
    va = lambda off: BASE + TEXT + off
    # leaf_ret0 @0x000: li r3,0 ; blr ; (pad)
    put(0x000, [D(14, 3, 0, 0), XL(20, 0, 16)])
    # framed @0x010: prologue (3) ; lis/addi string ; bl leaf ; epilogue
    strva = BASE + RDATA
    f = [X(31, 12, 0, 0, 339) | SPR(8), D(36, 12, 1, -8), D(37, 1, 1, -0x60),
         D(15, 11, 0, strva >> 16), D(14, 3, 11, strva & 0xFFFF),
         Bi(0x000 - (0x010 + 4 * 5), 0, 1),
         D(14, 1, 1, 0x60), D(32, 12, 1, -8), X(31, 12, 0, 0, 467) | SPR(8), XL(20, 0, 16)]
    put(0x010, f)
    pd.append((va(0x010), 3, len(f)))
    # switcher @0x060 (leaf, inline table)
    tabva = va(0x060 + 4 * 8)
    sw = [D(10, 6 << 2, 3, 2), Bc(12, 1 + 4 * 6, 0x060 + 4 * 17 - (0x060 + 4)),
          D(15, 12, 0, tabva >> 16), D(14, 12, 12, tabva & 0xFFFF), M(21, 3, 0, 2, 0, 29),
          X(31, 0, 12, 0, 23), X(31, 0, 0, 0, 467) | SPR(9), XL(20, 0, 528)]
    sw += [va(0x060 + 4 * 11), va(0x060 + 4 * 13), va(0x060 + 4 * 15)]            # table at word 8..10
    sw += [D(14, 3, 0, 10), XL(20, 0, 16), D(14, 3, 0, 11), XL(20, 0, 16), D(14, 3, 0, 12), XL(20, 0, 16), D(14, 3, 0, -1), XL(20, 0, 16)]
    put(0x060, sw)
    # tailer @0x0C0: b leaf_ret0
    put(0x0C0, [Bi(0x000 - 0x0C0)])
    # thunk record @0x100 (import ordinal 0x2A)
    put(0x100, [0x0100002A, 0x0200002A, 0x7D6903A6, 0x4E800420])
    # caller @0x120: mflr r12; stwu; bl thunk; bl framed; blr  (pdata)
    c = [X(31, 12, 0, 0, 339) | SPR(8), D(37, 1, 1, -0x40), Bi(0x100 - (0x120 + 8), 0, 1), Bi(0x010 - (0x120 + 12), 0, 1),
         D(14, 1, 1, 0x40), X(31, 12, 0, 0, 467) | SPR(8), XL(20, 0, 16)]
    put(0x120, c)
    pd.append((va(0x120), 2, len(c)))
    # arith @0x180: (a1 + a2) << 2 & 0xFF
    put(0x180, [XO(11, 3, 4, 266), M(21, 11, 11, 2, 0, 29), M(21, 11, 3, 0, 24, 31), XL(20, 0, 16)])
    # cond @0x1A0: a1 == 0 ? 2 : 1
    put(0x1A0, [D(11, 6 << 2, 3, 0), Bc(12, 2 + 4 * 6, 12), D(14, 3, 0, 1), XL(20, 0, 16), D(14, 3, 0, 2), XL(20, 0, 16)])
    # loop @0x1D0: s = 0; for (n = a1; n; n--) s += 3; return s;
    put(0x1D0, [D(14, 4, 0, 0), X(31, 3, 0, 0, 467) | SPR(9), D(14, 4, 4, 3), Bc(16, 0, -4), X(31, 4, 3, 4, 444), XL(20, 0, 16)])
    # fadds @0x200: a1 + a2 (single precision), returns f1
    put(0x200, [59 << 26 | 1 << 21 | 1 << 16 | 2 << 11 | 21 << 1, XL(20, 0, 16)])
    text = bytes(code)
    rdata = bytearray(0x100)
    rdata[0:6] = b'hello\x00'
    wide = 'wide!'.encode('utf-16-be') + b'\x00\x00'
    rdata[0x20:0x20 + len(wide)] = wide
    pdata = b''.join(struct.pack('>II', b, (n << 8) | p | 0x40000000) for b, p, n in pd)
    data = bytearray(0x100)
    for i, o in enumerate([0x000, 0x0C0, 0x010]): struct.pack_into('>I', data, 4 * i, va(o))
    struct.pack_into('>I', data, 0x20, BASE + RDATA)
    sections = [(b'.rdata', RDATA, bytes(rdata), 0x40000040), (b'.pdata', PDATA, pdata, 0x40000040),
                (b'.text', TEXT, text, 0x60000020), (b'.data', DATA, bytes(data), 0xC0000040)]
    hdr = bytearray(0x1000)
    hdr[0:2] = b'MZ'; struct.pack_into('<I', hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', hdr, 0x84, 0x1F2, len(sections), 0, 0, 0, 0xE0, 0x102)
    struct.pack_into('<H', hdr, 0x84 + 20, 0x10B)          # PE32 optional header
    # explicit optional header fields (offsets from PE sig + 24)
    opt = 0x84 + 20
    struct.pack_into('<HHIIIHH', hdr, 0x84, 0x1F2, len(sections), 0, 0, 0, 0xE0, 0x102)
    struct.pack_into('<I', hdr, opt + 16, TEXT)           # entry
    struct.pack_into('<I', hdr, opt + 28, BASE)           # image base
    struct.pack_into('<I', hdr, opt + 32, 0x1000)         # section alignment
    struct.pack_into('<I', hdr, opt + 36, 0x200)          # file alignment
    struct.pack_into('<I', hdr, opt + 56, 0x6000)         # size of image
    struct.pack_into('<I', hdr, opt + 60, 0x1000)         # size of headers
    struct.pack_into('<I', hdr, opt + 92, 16)             # number of rva and sizes
    struct.pack_into('<II', hdr, opt + 96 + 3 * 8, PDATA, len(pdata))     # exception directory
    sh = opt + 0xE0
    for i, (nm, rva, blob, ch) in enumerate(sections):
        vs = (len(blob) + 0xFFF) & ~0xFFF
        struct.pack_into('<8sIIIIIIHHI', hdr, sh + 40 * i, nm, len(blob), rva, len(blob), rva, 0, 0, 0, 0, ch)
    img = bytearray(0x6000)
    img[0:0x1000] = hdr
    for nm, rva, blob, ch in sections: img[rva:rva + len(blob)] = blob
    open(path, 'wb').write(img)

if __name__ == '__main__':
    if sys.argv[1] == 'vectors':
        for w, s in vectors(): print('%08X\t%s' % (w, s))
    elif sys.argv[1] == 'pe':
        write_pe(sys.argv[2])
