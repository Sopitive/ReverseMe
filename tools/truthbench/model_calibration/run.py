"""Build PE fixtures and exhaustively compare their original/rebuilt returns."""
import argparse
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
FAMILIES = {
    'bit_set': 'r = a | (1u << (b & 7));',
    'bit_clear': 'r = a & ~(1u << (b & 7));',
    'rotate8': 'unsigned n=b&7; r=((a<<n)|(a>>((8-n)&7))) & 255;',
    'sat_add': 'r = a+b; if(r>255) r=255;',
    'count8': 'r=0; for(unsigned t=a^b;t;t &= t-1) ++r;',
    'crc8': 'r=a^b; for(unsigned i=0;i<8;i++) r=((r<<1)^((r&128)?0x1du:0))&255;',
    'minmax': 'r = a<b ? a*3+b : b*3+a;',
    'parity8': 'r=a^b; r ^= r>>4; r ^= r>>2; r=(r^(r>>1))&1;',
}
# x86 byte arithmetic followed by an observed condition code. All instructions
# use defined flags. Inputs range over all byte pairs, including overflow.
FLAGS = [('addb','l'), ('addb','le'), ('addb','g'), ('subb','s'),
         ('negb','o'), ('addb','o'), ('subb','e'), ('addb','be')]


def run(cmd, cwd, env=None, log=None):
    with (cwd/(log or 'commands.log')).open('ab') as out:
        out.write(('\n'+' '.join(map(str,cmd))+'\n').encode())
        out.flush()
        subprocess.run(cmd,cwd=cwd,env=env,stdout=out,stderr=subprocess.STDOUT,check=True)


def generate(stage, dest):
    split = ['examples','calibration','test','challenge'].index(stage)
    records, c, asm = [], [], ['.text']
    for fam, core in FAMILIES.items():
        for variant in range(3):
            name=f'f{len(records):03d}'
            # Vary both the surroundings of the operation and code selection.
            k=3+split*12+variant*4
            a=['x','(x+y)&255','(x^y)&255'][variant]
            b=['y','y','(y+3)&255'][variant]
            prefix=['','a=(a+k)&255;', 'a=(a^k)&255;', 'b=(b^k)&255;'][split]
            tail=['return r;', 'return r+b+k;', 'return (r^k)+a;'][(variant+split)%3]
            c.append(f'__declspec(noinline) unsigned {name}(unsigned char x,unsigned char y) {{ unsigned k={k},a={a},b={b},r; {prefix} {core} {tail} }}')
            records.append(dict(name=name,family=fam))
    for op,cc in FLAGS:
        for variant in range(3):
            name=f'f{len(records):03d}'
            asm.extend([f'.globl {name}',name+':',f'.seh_proc {name}', '.seh_endprologue',
                        f'xorb ${split*19+variant*5},%cl', f'addb ${variant+split},%dl',
                        f'{op} %cl' if op=='negb' else f'{op} %dl,%cl',
                        f'set{cc} %al','movzbl %al,%eax'])
            if stage == 'challenge':
                asm.extend(['movzbl %dl,%edx', 'addl %edx,%eax'])
            if split or variant: asm.extend(['movzbl %cl,%ecx',f'leal {split+variant}(%rax,%rcx,2),%eax'])
            asm.extend(['ret','.seh_endproc'])
            records.append(dict(name=name,family=f'{op}_{cc}'))
    (dest/'fixture.c').write_text('\n'.join(c)+'\n')
    (dest/'flags.s').write_text('\n'.join(asm)+'\n')
    return records


def build(stage, dest, rm, cl):
    dest.mkdir(parents=True,exist_ok=True)
    rec=generate(stage,dest)
    env=dict(os.environ, REVERSEME_ROOT=str(dest), RM_MSVC_VER='14.16')
    flags=['clang','--target=x86_64-pc-windows-msvc']
    opt={'examples':'-O1','calibration':'-O2','test':'-Os','challenge':'-O3'}[stage]
    run(flags+[opt,'-ffunction-sections','-c','fixture.c','-o','fixture.obj'],dest)
    run(flags+['-c','flags.s','-o','flags.obj'],dest)
    exports=['/export:'+r['name'] for r in rec]
    link=['lld-link','/dll','/noentry','/nodefaultlib','/opt:noicf','/opt:noref']
    run(link+['/out:original.dll','fixture.obj','flags.obj']+exports,dest)
    desc=subprocess.check_output(['llvm-readobj','--coff-exports',dest/'original.dll'],text=True)
    rvas={}
    for line in desc.splitlines():
        if line.strip().startswith('Name:'): name=line.split()[-1]
        if line.strip().startswith('RVA:'): rvas[name]=int(line.split()[-1],16)
    assert set(rvas)=={r['name'] for r in rec}
    for r in rec:r['rva']=rvas[r['name']]
    (dest/'truth.json').write_text(json.dumps(rec,indent=2))
    (dest/'functions.txt').write_text(''.join(f'{v:#x}\n' for v in rvas.values()))
    (dest/'.reverseme').mkdir(exist_ok=True)
    (dest/'.reverseme/dllpaths.txt').write_text(f'original.dll\t{dest}/original.dll\n')
    run([rm,'decompile-all','original.dll','--list','functions.txt','--out','tree','--jobs','2'],dest,env)
    run([rm,'emit','original.dll','--out','tree','--target','msvc'],dest,env)
    run([rm,'msvcbuild','tree','build','--cl',cl,'--msvc-ver','14.16','--no-drop','--jobs','2'],dest,env)
    run([rm,'bytecmp','original.dll','tree','build/obj','--rows','rows.json'],dest,env)
    run(link+['/out:rebuilt.dll']+sorted((dest/'build/obj').glob('*.obj'))+exports,dest)
    run(['x86_64-w64-mingw32-gcc','-O2',HERE/'oracle.c','-o','oracle.exe'],dest)
    run(['wine','oracle.exe',str(len(rec))],dest,dict(env,WINEPREFIX=str(cl.parent/'prefix'),WINEDEBUG='-all'),log='oracle.log')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output',type=Path)
    parser.add_argument('--rm',type=Path,default=ROOT/'build/reverseme')
    parser.add_argument('--cl',type=Path,default=Path.home()/'tools/msvc/cl.sh')
    parser.add_argument('--stages', nargs='+', choices=('examples','calibration','test','challenge'),
                        default=('examples','calibration','test'))
    args=parser.parse_args()
    for stage in args.stages:
        build(stage,args.output.resolve()/stage,args.rm.resolve(),args.cl.resolve())
