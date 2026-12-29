#!/usr/bin/env python3
"""Generate src/ppc/PpcTable.inc (mask/match table of the Xenon ISA) from the opcode
tables of the BSD-licensed Xenia emulator (src/xenia/cpu/ppc/ppc_opcode_{table,lookup}_gen.cc).
The encodings are facts of the ISA; operand templates and semantics classes are authored here.
usage: gen_table.py <dir with the two xenia files> > src/ppc/PpcTable.inc"""
import re, sys, os
d = sys.argv[1]
tbl = open(os.path.join(d, 'ppc_opcode_table_gen.cc')).read()
look = open(os.path.join(d, 'ppc_opcode_lookup_gen.cc')).read()
forms = {m[1]: (int(m[0], 16), m[2]) for m in re.findall(r'INSTRUCTION\((0x[0-9a-f]+), "(\w+)"\s*, (k\w+)', tbl)
         } if False else {}
for m in re.finditer(r'INSTRUCTION\((0x[0-9a-f]+), "(\w+)"\s*, (k\w+)', tbl):
    forms[m.group(2)] = (int(m.group(1), 16), m.group(3)[1:])

def bit(i): return 1 << (31 - i)
def fmask(a, b): return sum(bit(i) for i in range(a, b + 1))

# walk the lookup function: ordered (name, mask, match)
ents = []
body = look[look.index('switch (ExtractBits(code, 0, 5))'):]
prim = None
pos = 0
for line in body.split('\n'):
    m = re.match(r'\s*case (\d+): PPC_DECODER_HIT\((\w+)\);', line)
    if m and not line.startswith('      '):
        ents.append((m.group(2), 0xFC000000, int(m.group(1)) << 26)); continue
    m = re.match(r'  case (\d+):\s*$', line)
    if m: prim = int(m.group(1)); continue
    m = re.match(r'\s*switch \((.*)\) \{', line)
    if m and prim is not None and not line.startswith('  switch'):
        fields = [(int(a), int(b), int(s)) for a, b, s in re.findall(r'ExtractBits\(code, (\d+), (\d+)\) << (\d+)', m.group(1))]
        continue
    m = re.match(r'\s*case 0b([01]+): PPC_DECODER_HIT\((\w+)\);', line)
    if m and prim is not None:
        v = int(m.group(1), 2); mask = 0xFC000000; match = prim << 26
        for a, b, s in fields:
            w = b - a + 1
            mask |= fmask(a, b); match |= ((v >> s) & ((1 << w) - 1)) << (31 - b)
        ents.append((m.group(2), mask, match))
# sanity: encoding in table must match
seen = set()
for n, mask, match in ents:
    assert n in forms, n
    assert (forms[n][0] & mask) == match or n == 'sc', (n, hex(forms[n][0]), hex(mask), hex(match))
    seen.add(n)
missing = set(forms) - seen
assert not missing, missing

REC_X = set('andc and cntlzd cntlzw eqv extsb extsh extsw fabs fcfid fctid fctidz fctiw fctiwz fmr fnabs fneg frsp mffs mtfsb0 mtfsb1 mtfsfi mtfsf nand nor orc or sld slw srad sraw srd srw xor sradi srawi'.split())
ALWAYS_DOT = {'andix': 'andi', 'andisx': 'andis', 'addicx': 'addic', 'stdcx': 'stdcx', 'stwcx': 'stwcx'}
def split(name, form):
    """-> (mnemonic base, rec kind) rec: '' none, 'rc' optional Rc, 'dot' always '.', 'lk' branch, 'oe' XO (rc+oe)"""
    if name == 'subficx': return 'subfic', ''
    if name in ALWAYS_DOT: return ALWAYS_DOT[name], 'dot'
    if name in ('bx', 'bcx', 'bclrx', 'bcctrx'): return name[:-1], 'lk'
    if form == 'XO': return name[:-1], 'oe'
    if form in ('A', 'M', 'MD', 'MDS', 'XS', 'XFL'): return name[:-1], 'rc'
    if form == 'X' and name.endswith('x') and name[:-1] in REC_X: return name[:-1], 'rc'
    if form == 'X' and name.endswith('x') and name[:-1].replace('mtfsb', 'mtfsb') in REC_X: return name[:-1], 'rc'
    if form == 'VX128_R' or name.startswith('vcmp') and form == 'VC': return name, 'vrc'
    return name, ''

# operand templates by base name
T = {}
def t(names, tpl):
    for n in names.split(): T[n] = tpl
t('addi addis', 'rt ra0 simm'); t('addic subfic mulli', 'rt ra simm')
t('ori oris xori xoris andi andis', 'ra rs uimm')
t('cmpi', 'bf l ra simm'); t('cmpli', 'bf l ra uimm'); t('cmp cmpl', 'bf l ra rb')
t('twi tdi', 'to ra simm'); t('tw td', 'to ra rb')
t('lbz lbzu lhz lhzu lha lhau lwz lwzu lmw', 'rt mem'); t('stb stbu sth sthu stw stwu stmw', 'rs mem')
t('lfs lfsu lfd lfdu', 'frt mem'); t('stfs stfsu stfd stfdu', 'frs mem')
t('ld ldu lwa', 'rt mems'); t('std stdu', 'rs mems')
t('lbzx lbzux lhzx lhzux lhax lhaux lwzx lwzux lwax lwaux ldx ldux lhbrx lwbrx ldbrx lwarx ldarx lswx', 'rt memx')
t('stbx stbux sthx sthux stwx stwux stdx stdux sthbrx stwbrx stdbrx stwcx stdcx stswx', 'rs memx')
t('lfsx lfsux lfdx lfdux', 'frt memx'); t('stfsx stfsux stfdx stfdux stfiwx', 'frs memx')
t('lswi', 'rt ra0 nb'); t('stswi', 'rs ra0 nb')
t('lvebx lvehx lvewx lvsl lvsr lvx lvxl lvlx lvlxl lvrx lvrxl', 'vd memx'); t('stvebx stvehx stvewx stvx stvxl stvlx stvlxl stvrx stvrxl', 'vd memx')
t('lvsl128 lvsr128 lvewx128 lvx128 lvxl128 lvlx128 lvlxl128 lvrx128 lvrxl128 stvewx128 stvx128 stvxl128 stvlx128 stvlxl128 stvrx128 stvrxl128', 'vd128 memx')
t('dcbf dcbi dcbst dcbz dcbz128 icbi', 'ra0 rb'); t('dcbt dcbtst', 'ra0 rb th')
t('add addc adde subf subfc subfe mullw mulld mulhw mulhwu mulhd mulhdu divw divwu divd divdu', 'rt ra rb')
t('neg addme addze subfme subfze', 'rt ra')
t('and andc or orc xor nor nand eqv slw srw sld srd sraw srad', 'ra rs rb')
t('extsb extsh extsw cntlzw cntlzd', 'ra rs'); t('srawi', 'ra rs sh5'); t('sradi', 'ra rs sh6x')
t('rlwinm rlwimi', 'ra rs sh5 mb5 me5'); t('rlwnm', 'ra rs rb mb5 me5')
t('rldicl rldic rldimi', 'ra rs sh6 mb6'); t('rldicr', 'ra rs sh6 me6'); t('rldcl', 'ra rs rb mb6'); t('rldcr', 'ra rs rb me6')
t('crand crandc creqv crnand crnor cror crorc crxor', 'crbt crba crbb'); t('mcrf', 'bf bfa')
t('b', 'target'); t('bc', 'bo bi target'); t('bclr bcctr', 'bo bi bh'); t('sc', 'lev')
t('mfocrf', 'rt fxm'); t('mtocrf', 'fxm rs'); t('mfspr', 'rt spr'); t('mtspr', 'spr rs'); t('mftb', 'rt tbr'); t('mfcr mfmsr mcrxr', 'rt'); t('mtcrf', 'fxm rs'); t('mtmsr mtmsrd', 'rs l1')
t('fadd fsub fdiv fadds fsubs fdivs', 'frt fra frb'); t('fmul fmuls', 'frt fra frc')
t('fmadd fmsub fnmadd fnmsub fmadds fmsubs fnmadds fnmsubs fsel', 'frt fra frc frb')
t('fsqrt fsqrts fres frsqrte fmr fneg fabs fnabs frsp fctiw fctiwz fctid fctidz fcfid', 'frt frb')
t('fcmpu fcmpo', 'bf fra frb'); t('mffs', 'frt'); t('mtfsf', 'flm frb'); t('mtfsfi', 'bf fimm')
t('mtfsb0 mtfsb1', 'crbt'); t('mcrfs', 'bf bfa'); t('sync eieio isync', '')
# VMX (VX/VC/VA)
t('vaddubm vadduhm vadduwm vaddfp vaddcuw vaddubs vadduhs vadduws vaddsbs vaddshs vaddsws vsububm vsubuhm vsubuwm vsubfp vsubcuw vsububs vsubuhs vsubuws vsubsbs vsubshs vsubsws '
  'vmaxub vmaxuh vmaxuw vmaxsb vmaxsh vmaxsw vmaxfp vminub vminuh vminuw vminsb vminsh vminsw vminfp vavgub vavguh vavguw vavgsb vavgsh vavgsw '
  'vmuloub vmulouh vmulosb vmulosh vmuleub vmuleuh vmulesb vmulesh vrlb vrlh vrlw vslb vslh vslw vsl vslo vsrb vsrh vsrw vsr vsro vsrab vsrah vsraw '
  'vand vandc vor vnor vxor vmrghb vmrghh vmrghw vmrglb vmrglh vmrglw vpkuhum vpkuwum vpkuhus vpkuwus vpkshus vpkswus vpkshss vpkswss vpkpx '
  'vsum4ubs vsum4sbs vsum4shs vsum2sws vsumsws vcmpequb vcmpequh vcmpequw vcmpeqfp vcmpgefp vcmpgtub vcmpgtuh vcmpgtuw vcmpgtsb vcmpgtsh vcmpgtsw vcmpgtfp vcmpbfp', 'vd va vb')
t('vupkhsb vupkhsh vupklsb vupklsh vupkhpx vupklpx vrefp vrsqrtefp vexptefp vlogefp vrfim vrfin vrfip vrfiz', 'vd vb')
t('vspltb vsplth vspltw', 'vd vb vuimm5'); t('vspltisb vspltish vspltisw', 'vd vsimm5'); t('vcfsx vcfux vctsxs vctuxs', 'vd vb vuimm5')
t('vmhaddshs vmhraddshs vmladduhm vmsumubm vmsummbm vmsumuhm vmsumuhs vmsumshm vmsumshs vsel vperm', 'vd va vb vc'); t('vmaddfp vnmsubfp', 'vd va vc vb'); t('vsldoi', 'vd va vb shb4')
t('mfvscr', 'vd'); t('mtvscr', 'vb')
# VMX128
t('vaddfp128 vsubfp128 vmulfp128 vmaddfp128 vmaddcfp128 vnmsubfp128 vmsum3fp128 vmsum4fp128 vpkshss128 vand128 vpkshus128 vandc128 vpkswss128 vnor128 vpkswus128 vor128 '
  'vpkuhum128 vxor128 vpkuhus128 vsel128 vpkuwum128 vslo128 vpkuwus128 vsro128 vrlw128 vslw128 vsraw128 vsrw128 vmaxfp128 vminfp128 vmrghw128 vmrglw128 '
  'vcmpeqfp128 vcmpgefp128 vcmpgtfp128 vcmpbfp128 vcmpequw128', 'vd128 va128 vb128')
t('vupkhsb128 vupklsb128 vrfim128 vrfin128 vrfip128 vrfiz128 vrefp128 vrsqrtefp128 vexptefp128 vlogefp128', 'vd128 vb128')
t('vcfpsxws128 vcfpuxws128 vcsxwfp128 vcuxwfp128 vspltw128 vupkd3d128', 'vd128 vb128 v128uimm'); t('vspltisw128', 'vd128 v128simm')
t('vperm128', 'vd128 va128 vb128 vc3'); t('vsldoi128', 'vd128 va128 vb128 sh4'); t('vpermwi128', 'vd128 vb128 perm8')
t('vpkd3d128 vrlimi128', 'vd128 vb128 v128imm z2')
# classes: L load S store B branch F float V vector C cr I int(default) Y system
def cls(n):
    if re.match(r'^(lvsl|lvsr)', n): return 'V'
    if re.match(r'^l(bz|ha?|hz|wz|wa|d|fs|fd|mw|sw|hbr|wbr|dbr|war|dar|v)', n): return 'L'
    if re.match(r'^st(b|h|w|d|fs|fd|fi|mw|sw|v)', n): return 'S'
    if n in ('b', 'bc', 'bclr', 'bcctr', 'sc'): return 'B'
    if n[0] == 'v': return 'V'
    if n[0] == 'f' or n.startswith('mtfs') or n in ('mffs', 'mcrfs'): return 'F'
    if n.startswith('cr') or n == 'mcrf': return 'C'
    return 'I'
out = ['// generated by tools/ppc/gen_table.py -- do not edit',
       '// X(id, mnemonic, form, mask, match, rec, cls, operand template)']
# mfocrf / mtocrf (single CR field forms) take precedence over mfcr / mtcrf
extra = [('mfocrf', 'XFX', 0xFC1007FE, 0x7C100026), ('mtocrf', 'XFX', 0xFC1007FE, 0x7C100120)]
for n, f, m, v in extra:
    forms[n] = (v, f)
    i = [k for k, e in enumerate(ents) if e[0] == ('mfcr' if n == 'mfocrf' else 'mtcrf')][0]
    ents.insert(i, (n, m, v))
for name, mask, match in ents:
    form = forms[name][1]
    base, rec = split(name, form)
    tn = base
    if tn not in T and rec == 'dot': tn = base
    tpl = T.get(base)
    if tpl is None: sys.exit('no template for ' + base)
    if rec == 'rc': mask &= ~1 & 0xFFFFFFFF
    if name == 'sc': mask, match = 0xFC000003, 0x44000002
    out.append('X(%s, "%s", %s, 0x%08X, 0x%08X, %s, %s, "%s")' % (
        name, base, form, mask, match,
        {'': 'REC_NONE', 'rc': 'REC_RC', 'dot': 'REC_DOT', 'lk': 'REC_LK', 'oe': 'REC_OE', 'vrc': 'REC_VRC'}[rec],
        "'" + cls(base) + "'", tpl))
print('\n'.join(out))
