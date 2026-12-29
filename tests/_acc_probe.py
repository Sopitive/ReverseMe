import capstone
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); md.detail = True
samples = {
 'test m,r':    bytes.fromhex('85 86 68 73 05 00'.replace(' ','')),
 'cmp m,i':     bytes.fromhex('833e05'),
 'bt m,i':      bytes.fromhex('480fba2005'),
 'bts m,i':     bytes.fromhex('480fba2805'),
 'btr m,r':     bytes.fromhex('480fb330'),
 'btc m,i':     bytes.fromhex('480fba3805'),
 'or m,i':      bytes.fromhex('83 0e 04'.replace(' ','')),
 'and m,i':     bytes.fromhex('83 26 fb'.replace(' ','')),
 'xor m,r':     bytes.fromhex('3130'),
 'add m,i':     bytes.fromhex('83 06 01'.replace(' ','')),
 'inc m':       bytes.fromhex('ff06'),
 'neg m':       bytes.fromhex('f71e'),
 'not m':       bytes.fromhex('f716'),
 'shl m,i':     bytes.fromhex('c1 26 02'.replace(' ','')),
 'xchg m,r':    bytes.fromhex('8730'),
 'xadd m,r':    bytes.fromhex('0fc130'),
 'cmpxchg m,r': bytes.fromhex('0fb130'),
 'mov m,r':     bytes.fromhex('89 81 68 73 05 00'.replace(' ','')),
 'mov r,m':     bytes.fromhex('8b 81 68 73 05 00'.replace(' ','')),
 'setne m':     bytes.fromhex('0f9506'),
 'pop m':       bytes.fromhex('8f06'),
 'push m':      bytes.fromhex('ff36'),
 'movss m,x':   bytes.fromhex('f30f1106'),
 'movups m,x':  bytes.fromhex('0f1106'),
 'vmovups m,y': bytes.fromhex('c5fc1106'),
 'lock or m,i': bytes.fromhex('f0830e04'),
 'movnti m,r':  bytes.fromhex('0fc306'),
 'sar m,cl':    bytes.fromhex('d33e'),
 'imul r,m,i':  bytes.fromhex('6b0605'),
 'lea r,m':     bytes.fromhex('8d0e'),
 'cmov r,m':    bytes.fromhex('0f4506'),
 'movzx r,m':   bytes.fromhex('0fb606'),
 'sbb m,i':     bytes.fromhex('831e01'),
 'adc m,i':     bytes.fromhex('831601'),
 'sub m,i':     bytes.fromhex('832e01'),
 'dec m':       bytes.fromhex('ff0e'),
 'rol m,i':     bytes.fromhex('c10602'),
 'shld m,r,i':  bytes.fromhex('0fa43602'),
 'div m':       bytes.fromhex('f736'),
 'fstp m':      bytes.fromhex('d91e'),
 'mov m,i':     bytes.fromhex('c70601000000'),
}
AC = {0:'NONE',1:'R',2:'W',3:'RW'}
for k, b in samples.items():
    got = list(md.disasm(b, 0x1000))
    if not got: print('%-14s UNDECODABLE' % k); continue
    i = got[0]
    ops = []
    for n, op in enumerate(i.operands):
        t = {capstone.x86.X86_OP_REG:'reg', capstone.x86.X86_OP_IMM:'imm', capstone.x86.X86_OP_MEM:'mem'}.get(op.type,'?')
        ops.append('%d:%s/%s/sz%d' % (n, t, AC.get(op.access,op.access), op.size))
    print('%-14s %-24s id=%-4d %s' % (k, i.mnemonic+' '+i.op_str, i.id, '  '.join(ops)))
