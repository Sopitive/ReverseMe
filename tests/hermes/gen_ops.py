#!/usr/bin/env python3
"""Generate src/hermes/HbcOpsTable.inc (the Hermes bytecode v96 opcode table) from the public
BytecodeList.def of facebook/hermes (MIT).  Usage: gen_ops.py BytecodeList.def > HbcOpsTable.inc
Only names/operand types/operand kinds are emitted (facts of the format, not source)."""
import re, sys
T = {'Reg8':'R','Reg32':'r','UInt8':'b','UInt16':'h','UInt32':'w','Addr8':'a','Addr32':'A','Imm32':'i','Double':'d'}
src = open(sys.argv[1]).read()
src = re.sub(r'#ifdef HERMES_RUN_WASM.*?#endif', '', src, flags=re.S)
ops = []; kinds = {}
for line in src.splitlines():
    s = line.strip()
    m = re.match(r'DEFINE_OPCODE_(\d)\((\w+)((?:,\s*\w+)*)\)', s)
    if m and not s.startswith('#') and m.group(2) != 'name':
        ops.append((m.group(2), [T[x.strip()] for x in m.group(3).split(',') if x.strip()])); continue
    m = re.match(r'DEFINE_JUMP_(\d)\((\w+)\)', s) if not s.startswith('#') else None
    if m:
        n = int(m.group(1)); rest = ['R'] * (n - 1)
        ops.append((m.group(2), ['a'] + rest)); ops.append((m.group(2) + 'Long', ['A'] + rest)); continue
    m = re.match(r'OPERAND_(STRING|FUNCTION|BIGINT)_ID\((\w+),\s*(\d)\)', s)
    if m: kinds.setdefault(m.group(2), {})[int(m.group(3))] = {'STRING':'S','FUNCTION':'F','BIGINT':'G'}[m.group(1)]
extra = {'NewArrayWithBuffer':{4:'Y'},'NewArrayWithBufferLong':{4:'Y'},'NewObjectWithBuffer':{4:'K',5:'V'},
         'NewObjectWithBufferLong':{4:'K',5:'V'},'CreateRegExp':{4:'X'}}
for k, v in extra.items(): kinds.setdefault(k, {}).update(v)
for i, (n, t) in enumerate(ops):
    k = ''.join(kinds.get(n, {}).get(j + 1, '-') for j in range(len(t)))
    print('{ "%s", "%s", "%s" },  // %d' % (n, ''.join(t), k, i))
