"""Describe a Windows minidump or watch a folder. Uses ReverseMe locally."""
import argparse
import collections
import html
import math
import json
import mmap
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET


def snapshot(path):
    """Validate stream bounds before analyzing a file that may still be copying."""
    with path.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        def unpack(fmt, offset):
            return struct.unpack_from('<'+fmt, data, offset)
        def bounds(offset, size):
            if offset + size > len(data):
                raise ValueError('incomplete dump stream')
        if len(data) < 32 or data[:4] != b'MDMP':
            raise ValueError('missing minidump header')
        count, directory = unpack('II', 8)
        bounds(directory, 12*count)
        modules, fault = [], {}
        pid=None
        for i in range(count):
            kind, size, start = unpack('III', directory+12*i)
            bounds(start, size)
            if kind == 6:
                if size < 168:
                    raise ValueError('incomplete exception record')
                code, = unpack('I', start+8)
                addr, n = unpack('QI', start+24)
                if n > 15:
                    raise ValueError('invalid exception parameter count')
                fault = dict(code=code, addr=addr, params=unpack('Q'*n,start+40))
                length, off = unpack('II',start+160)
                bounds(off,length)
            elif kind == 15 and size>=12 and unpack('I',start+4)[0]&1:
                pid=unpack('I',start+8)[0]
            elif kind == 4:
                n, = unpack('I',start)
                if 4+n*108 > size:
                    raise ValueError('incomplete module table')
                for j in range(n):
                    base, length, _, stamp, name = unpack('QIIII',start+4+j*108)
                    chars, = unpack('I',name)
                    bounds(name+4,chars)
                    filename = data[name+4:name+4+chars].decode('utf-16-le','replace').replace('\\','/').split('/')[-1]
                    modules.append((base,length,stamp,filename))
            elif kind == 9:
                n, off = unpack('QQ',start)
                if 16+n*16 > size:
                    raise ValueError('incomplete memory table')
                bounds(off,sum(unpack('Q',start+24+j*16)[0] for j in range(n)))
            elif kind == 5:
                n, = unpack('I',start)
                if 4+n*16 > size:
                    raise ValueError('incomplete memory table')
                for j in range(n):
                    length, off = unpack('II',start+12+j*16)
                    bounds(off,length)
        if fault and pid is not None:
            fault['pid']=pid
        return fault, modules


def unreal_error_summary(message):
    """Translate explicit engine diagnostics while retaining the original in the report."""
    lower=message.casefold()
    if 'fmallocbinned2' in lower and 'realloc an unrecognized block' in lower:
        return 'Unreal stopped because its memory allocator was asked to resize a block it did not recognize.'
    if 'createpixelshader' in lower and 'failed' in lower:
        return 'Direct3D failed to create a pixel shader.'
    if 'resizebuffers' in lower and 'dxgi_error_invalid_call' in lower:
        return 'DXGI rejected the request to resize the swap-chain buffers used to display the frame.'
    if 'd3d device being lost' in lower:
        return 'Unreal stopped because it lost access to the Direct3D device.'
    return ''


def unreal_context(path, fault, modules, site):
    """Read attributed evidence from the companion generated for this crash folder."""
    if path.name.casefold()!='ue4minidump.dmp':
        return {}
    xml=path.parent/'CrashContext.runtime-xml'
    try:
        with xml.open('rb') as f:
            data=f.read(2**21+1)
        if len(data)>2**21:
            return {}
        props=ET.fromstring(data).find('RuntimeProperties')
    except (OSError,ET.ParseError,ValueError):
        return {}
    if props is None or props.findtext('CrashGUID')!=path.parent.name:
        return {}
    pid=props.findtext('ProcessId')
    if fault.get('pid') is not None and str(fault['pid'])!=pid:
        return {}
    context={}
    message=' '.join((props.findtext('ErrorMessage') or '').split())
    if message:
        context['engine_message']=message[:1200]
    names={Path(name).stem.casefold():(name,base,size) for base,size,_,name in modules}
    stack=[]
    for line in (props.findtext('PCallStack') or '').strip().splitlines()[:8]:
        frame=re.fullmatch(r'\s*(\S+)\s+0x([a-fA-F0-9]+)\s*\+\s*([a-fA-F0-9]+)\s*',line)
        if not frame or frame[1].casefold() not in names:
            break
        name,base,size=names[frame[1].casefold()]
        reported_base, offset=int(frame[2],16),int(frame[3],16)
        # Some UE4 builds record only the low 32 bits of the load address.
        if reported_base not in (base, base & 0xffffffff) or offset>=size:
            break
        stack.append(f'{name}+0x{offset:X}')
    if len(stack)>=2 and stack[0].casefold()==site.casefold():
        context['caller']=stack[1]
    return context


def pe(path):
    with path.open('rb') as f:
        if f.read(2) != b'MZ':
            raise ValueError('missing DOS header')
        f.seek(60)
        offset, = struct.unpack('<I', f.read(4))
        f.seek(offset)
        header = f.read(88)
        if header[:4] != b'PE\0\0':
            raise ValueError('missing PE header')
        stamp, = struct.unpack_from('<I',header,8)
        size, = struct.unpack_from('<I',header,80)
        if struct.unpack_from('<H',header,4)[0] != 0x8664:
            raise ValueError('decompilation requires an x64 PE')
        plus = struct.unpack_from('<H',header,24)[0] == 0x20b
        base, = struct.unpack_from('<Q' if plus else '<I',header,48 if plus else 52)
        return stamp,size,base


def invoke(args, **kwargs):
    p = subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,
                       errors='replace',timeout=120,**kwargs)
    if p.returncode:
        raise ValueError((p.stderr or p.stdout or 'ReverseMe analysis failed')[-600:].strip())
    return p.stdout


def matching_image(module, paths):
    _, size, stamp, name = module
    for path in paths:
        try:
            ts, length, base = pe(path)
        except (ValueError,OSError,struct.error):
            continue
        if (ts,length) != (stamp,size) or path.name.casefold() != name.casefold():
            continue
        return path.resolve(), base
    return None


def decompile(rm, module, offset, image, caller=False):
    if image:
        path, base = image
        name = module[3]
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, REVERSEME_ROOT=tmp)
            # Preserve the selected project's names and cache when isolating its module map.
            project = Path(os.environ.get('REVERSEME_ROOT') or Path.cwd())/'.reverseme'
            if not project.is_dir() and not os.environ.get('REVERSEME_ROOT'):
                project = next((parent/'.reverseme' for parent in Path(rm).parents
                                if (parent/'.reverseme').is_dir()), project)
            for key, subdir in [('REVERSEME_ANNOT_DIR','annotations'),('REVERSEME_CACHE_DIR','cache')]:
                directory = Path(os.environ[key]) if os.environ.get(key) else project/subdir
                if directory.is_dir():
                    env[key] = str(directory.resolve())
            # --dll writes a module mapping, so keep the invocation in a private project.
            rows = invoke([rm,'func',name,hex(offset),'--dll',str(path.resolve()),'--linemap'],
                          env=env,cwd=tmp)
        lines, mapped = [], []
        preceding = (-1, '')
        for line in rows.splitlines():
            if not line.startswith('{'):
                continue
            row=json.loads(line)
            if row.get('t') == 'line':
                lines.append(row['text'])
                addresses=[int(ins,16) for ins in row.get('insns',[])]
                if caller and row.get('kind') not in ('s','-'):
                    previous=max((va for va in addresses if va<=base+offset),default=-1)
                    if previous>preceding[0]:
                        preceding=(previous,row['text'].strip())
                if base+offset in addresses:
                    if row.get('kind') not in ('s','-'):
                        mapped.append(row['text'].strip())
        result=dict(module=str(path),function='\n'.join(lines),mapped=mapped)
        if caller and 0 <= base+offset-preceding[0] < 15 and preceding[0]>=0:
            result['caller_statement']=preceding[1]
        return result
    return dict(note='Select the matching executable or DLL folder under File → Crash dumps → Choose module folder, then reopen the dump.')


CAUSES = {0xc0000094:'an integer division by zero',0xc000008e:'a floating-point division by zero',
          0xc00000fd:'a stack overflow',0xc000001d:'an illegal instruction',
          0xc0000374:'detected heap corruption',0xc0000409:'a fail-fast exception',
          0xe06d7363:'a C++ exception',0xe0434352:'a managed exception',
          0x80000003:'a breakpoint exception',0xc0000420:'an assertion failure'}


# Small nearest-centroid text model. Each row describes ordinary function names
# for one activity. Use only names/lines on the fault path, never the module list.
ACTIVITIES = {
    'handling a connection response': ('SendConnectionResponse', 'BuildConnectReply', 'HandleConnectResponse'),
    'dispatching queued messages': ('DispatchQueuedMessage', 'MessageQueue Dispatch', 'ProcessEventQueue'),
    'forwarding a callback': ('DispatchSignal', 'InvokeCallback', 'SignalProxy NotifySubscriber'),
    'mixing or playing audio': ('MixAudioBuffer SubmitSourceBuffer', 'DecodeVorbisAudio RenderAudioSamples', 'XAudio2 PlaySoundVoice'),
    'submitting graphics work': ('PresentSwapChain RenderFrame', 'DrawIndexedInstanced SubmitDrawCall', 'ExecuteCommandLists RenderTarget'),
    'loading a game asset': ('DeserializeAsset LoadTextureResource', 'ReadAssetHeader ParseAssetStream', 'DecodeTextureMip LoadMeshAsset'),
    'processing network traffic': ('ReceiveNetworkPacket DispatchNetworkMessage', 'SendSocketPacket HandleDatagram', 'DecodeNetworkMessage RecvSocket'),
    'updating a physics simulation': ('IntegrateRigidBody StepPhysicsWorld', 'ResolveCollision ContactManifold', 'SimulatePhysics RigidBodyTransform'),
    'evaluating animation': ('SampleAnimationClip BlendAnimationPose', 'EvaluateSkeletonPose BoneTransform', 'UpdateAnimationTracks InterpolateBone'),
    'handling user input': ('DispatchInputEvent PollGamepadState', 'ReadKeyboardInput ProcessMouseButton', 'UpdateControllerInput HandleKeyEvent'),
    'saving game state': ('WriteSaveGame SerializeCheckpoint', 'SavePlayerProgress WriteCheckpoint', 'FlushSaveSlot SaveGameState'),
}


def tokens(text):
    words = {w.lower() for w in re.findall(r'[A-Z]+(?=[A-Z][a-z]|[^a-zA-Z]|$)|[A-Z]?[a-z]+', text)
            if len(w) > 2 and w.lower() not in ('return','fastcall','unsigned','int','sub','dll','exe')}

    # Protocol verbs and debug strings often omit separators (e.g. command words).
    for identifier in re.findall(r'\b[A-Z]{6,}\b', text):
        for first in TERM_VOCABULARY:
            suffix = identifier.lower()[len(first):]
            if identifier.lower().startswith(first) and suffix in TERM_VOCABULARY:
                words.update((first, suffix))
    return words


TERM_VOCABULARY = {w.lower() for samples in ACTIVITIES.values() for sample in samples
                   for w in re.findall(r'[A-Z][a-z]+', sample)}


def activity(evidence):
    centers = {label: collections.Counter(word for example in examples for word in tokens(example))
               for label, examples in ACTIVITIES.items()}
    observed = set().union(*(tokens(text) for text in evidence))
    ranked = []
    for label, counts in centers.items():
        shared = observed & counts.keys()
        if len(shared) < 2:
            continue
        similarity = sum(counts[t] for t in shared) / math.sqrt(len(observed)*sum(v*v for v in counts.values()))
        ranked.append((similarity,label,sorted(shared)))
    ranked.sort(reverse=True)
    if ranked and ranked[0][0] >= .18 and (len(ranked)==1 or ranked[0][0]-ranked[1][0]>=.08):
        _, label, terms = ranked[0]
        return dict(label=label, terms=terms)


def access_breakdown(code, params, site, asm, registers, context_at_fault):
    label = 'Access violation' if code == 0xc0000005 else 'In-page error'
    if len(params) < 2:
        return (f'{label} at {site}. The exception record omits the operation or target address.',
                'The available record cannot distinguish a failed read, write, or instruction fetch.', [])
    mode, target = params[:2]
    action = {0:'read from', 1:'write to', 8:'execute code at'}.get(mode,'access')
    headline = f'The thread at {site} tried to {action} {target:#x}.'
    evidence = [f'Access type: {mode}    Target address: {target:#x}']
    if code == 0xc0000006:
        why = 'Windows could not bring the requested memory page into the process.'
        if len(params) >= 3:
            evidence.append(f'Underlying I/O status: 0x{params[2] & 0xffffffff:08X}')
    elif target == 0:
        why = 'The access targeted the null address.'
    elif target < 65536:
        why = 'The low address is consistent with a field access through a null pointer. The address alone cannot establish how the pointer got its value.'
    elif mode == 8:
        why = 'Windows rejected the instruction fetch at this address. The dump alone does not establish how control reached it.'
    else:
        why = 'Windows rejected access to that memory address. An unmapped page or incompatible page permissions can produce this exception.'
    # Attribute a register only when its effective address agrees with the
    # exception record. Ignore indexed, segmented and RIP-relative operands.
    operand = re.search(r'(?<!:)\[\s*(r(?:ax|bx|cx|dx|si|di|bp|sp|[89]|1[0-5]))(?:\s*([+-])\s*(0x[0-9a-f]+|[0-9]+))?\s*\]', asm.lower())
    if context_at_fault and mode in (0,1) and operand:
        reg, sign, literal = operand.groups()
        base = registers.get(reg.upper())
        disp = int(literal or '0',0) * (-1 if sign == '-' else 1)
        if base is not None and (base+disp) % (1<<64) == target:
            evidence.append(f'{reg.upper()} = {base:#x}; {operand[0]} resolves to {target:#x}.')
            if base == 0 and code == 0xc0000005:
                why = (f'{reg.upper()} held a null pointer. The instruction applied an offset of {disp:#x}, producing the reported address.'
                       if disp else f'{reg.upper()} held a null pointer, which the instruction dereferenced directly.')
    return headline, why, evidence


def signature_name(body):
    header = body.partition('{')[0]
    matches = re.findall(r'([A-Za-z_$][\w:$~]*)\s*\(', header)
    return matches[-1] if matches else ''


def function_role(name, body):
    # A name describes intent; an exact short body can describe behavior even
    # in a stripped game. Calls elsewhere in a large routine are weaker clues.
    calls = re.findall(r'\b([A-Za-z_]\w*)\s*\(', body.partition('{')[2])
    if name in ('main','wmain','WinMain','wWinMain'):
        return 'the application entry function', name
    if 'crtstartup' in name.lower():
        return 'C runtime startup', name
    literals = list(dict.fromkeys(re.findall(r'"([^"\n]{2,160})"', body)))
    inferred = activity([name])
    # Classify a literal individually so unrelated fragments from different
    # branches cannot combine into spurious evidence. Ignore diagnostic paths.
    literal_hits = [(lit, hit) for lit in literals if '/' not in lit and chr(92) not in lit
                    and (hit := activity([lit]))]
    if inferred:
        supporting = [lit for lit, hit in literal_hits if hit['label']==inferred['label']]
        return 'a routine '+inferred['label'], ' · '.join([name,*supporting[:1]])
    if literal_hits and len({hit['label'] for _,hit in literal_hits})==1:
        lit, hit=literal_hits[0]
        return 'a routine apparently '+hit['label'], 'embedded string '+repr(lit)
    if re.search(r'return\s+\(\*.*__fastcall.*\)\(.*\ba\d+\s*\);', body):
        return 'a routine forwarding a call through an object', 'indirect return call forwarding an argument'
    inferred = activity(calls)
    if inferred:
        return 'a routine associated with '+inferred['label'], ', '.join(inferred['terms'])
    statements = body.partition('{')[2].rpartition('}')[0].strip()
    ret = re.fullmatch(r'return\s+([^;{}]+);', statements)
    if ret:
        expr = ret[1]
        if re.fullmatch(r'a\d+\s*[/]\s*a\d+',expr):
            return 'an arithmetic helper that divides its first argument by its second', statements
        if re.fullmatch(r'(?:\*a\d+|a\d+->\w+|a\d+\[[^\]]+\]|\*\([^;]+\)\s*\(a\d+\s*[+-]\s*(?:0x[0-9A-Fa-f]+|\d+)\))',expr):
            return 'an accessor that returns a value from memory', statements
        call = re.fullmatch(r'(\w+)\(([^()]*)\)',expr)
        if call:
            return 'a wrapper that returns the result of '+call[1], statements
    # A direct API call identifies an observed operation even without game symbols.
    api_roles = {
        'ReadFile':'a routine that reads file or device data', 'fread':'a stream-reading routine',
        'WriteFile':'a routine that writes file or device data', 'fwrite':'a stream-writing routine',
        'EnterCriticalSection':'a routine that acquires a critical section',
        'HeapAlloc':'a routine that allocates heap storage', 'HeapFree':'a routine that releases heap storage',
        'WaitForSingleObject':'a routine that waits on a synchronization object',
        'memcmp':'a routine that compares memory', 'strcmp':'a routine that compares strings',
    }
    for call in calls:
        if call in api_roles:
            return api_roles[call], call+'() in the recovered function'
    return '', ''


def resolve_frames(stack, modules, paths_for, fault_site, fault_body, rm):
    by_name = {m[3].casefold(): m for m in modules}
    frames = []
    batches = collections.defaultdict(list)
    images = {}
    for index, raw in enumerate(stack):
        parts = re.split(r'\s{2,}',raw,maxsplit=1)
        site = parts[0]
        item = dict(site=site, name='', role='', clue='')
        frames.append(item)
        if len(parts)>1 and not parts[1].startswith('('):
            item['name']=parts[1]
        match=re.fullmatch(r'(.+)\+0x([\da-fA-F]+)',site)
        if not match:
            continue
        module=by_name.get(match[1].casefold())
        if not module:
            continue
        if module not in images:
            images[module]=matching_image(module,paths_for(module))
        image=images[module]
        offset=int(match[2],16)
        if not image or offset >= module[1]:
            continue
        # An unwound caller PC points just past the call. Attribute it to the
        # containing function even when that return PC is on a function boundary.
        lookup=max(0,offset-1) if index else offset
        batches[image[0]].append((item,lookup))
        if index==0 and site.casefold()==fault_site.casefold():
            item['body']=fault_body
        elif 0<index<=3:
            try:
                recovered=decompile(rm,module,lookup,image,caller=True)
                item['body']=recovered.get('function','')
                if recovered.get('caller_statement'):
                    item['caller_statement']=recovered['caller_statement']
            except (ValueError,OSError,subprocess.TimeoutExpired):
                pass
    symbolizer=shutil.which('llvm-symbolizer')
    if symbolizer:
        for path, entries in batches.items():
            try:
                rows=json.loads(invoke([symbolizer,'--obj='+str(path),'--relative-address','--no-inlines',
                                        '--output-style=JSON',*(hex(off) for _,off in entries)]))
                for (frame,offset), row in zip(entries,rows):
                    if int(row['Address'],16)!=offset or not row.get('Symbol'):
                        continue
                    sym=row['Symbol'][0]
                    if sym.get('FunctionName') not in (None,'','??'):
                        frame['name']=sym['FunctionName']
                    if sym.get('FileName') and sym.get('Line'):
                        frame['source']=sym['FileName'].replace(chr(92),'/').split('/')[-1]+':'+str(sym['Line'])
            except (KeyError,TypeError,ValueError,OSError,subprocess.TimeoutExpired):
                pass
    for frame in frames:
        body=frame.pop('body','')
        name=frame['name'] or signature_name(body)
        frame['name']=name
        frame['role'],frame['clue']=function_role(name,body)
    for index, frame in enumerate(frames):
        if frame['role']=='a routine forwarding a call through an object':
            dispatcher=next((f for f in frames[index+1:index+4] if 'dispatching queued messages' in f['role']),None)
            if dispatcher:
                frame['role']='a routine forwarding a callback through an object'
                frame['clue']+='; dispatching caller: '+dispatcher['clue']
    return frames


def matching_case(sig,cases):
    ranked=[]
    for case in cases:
        old=case['signature']
        if not sig.get("build") or not all(old.get(k)==sig[k] for k in ('code','build','site','access')):
            continue
        minimum=case.get('min_caller_agreement',0)
        if minimum:
            current, previous=sig['callers'],old.get('callers',[])
            length=max(len(current),len(previous))
            if not length or sum(a==b for a,b in zip(current,previous))/length < minimum:
                continue
        calls=set(sig['callers']) & set(old.get('callers',[]))
        score=len(calls)+sum(bool(sig[k]) and sig[k]==old.get(k) for k in ('instruction','statement'))
        if score:
            ranked.append((score,case['cause']))
    if ranked:
        best=max(v for v,_ in ranked)
        causes={label for v,label in ranked if v==best}
        if len(causes)==1:
            return causes.pop()
    return None


def describe(path, rm, dirs, cases):
    fault, modules = snapshot(path)
    report = invoke([rm,'crash',str(path),'--frames','32',
                     *(v for d in dirs for v in ('--modules',str(d)))])
    result = dict(dump=str(path),summary='',stack=[],decompiled={},signature={})
    if not fault:
        result['summary']='This snapshot has no exception record. The cause of termination is unknown.'
        return result
    addr, code, params = fault['addr'], fault['code'], fault['params']
    mod=next((m for m in modules if m[0]<=addr<m[0]+m[1]),None)
    site=hex(addr)
    build=''
    disk = [Path(p) for p in re.findall(r'^\s+[^\n]*?\[disk: ([^\n]+)\]$',report,re.M)]
    # The loaded-module display is capped, but the unwinder also reports the
    # exact verified file used for each frame, including modules past that cap.
    disk.extend(Path(p) for p in re.findall(r'\.pdata from disk: ([^;\n]+)',report))
    def paths_for(module):
        return [d/module[3] for d in [path.parent,*dirs]] + disk
    if mod:
        offset=addr-mod[0]
        site=f'{mod[3]}+0x{offset:X}'
        build=f'{mod[3].lower()}:{mod[1]:x}:{mod[2]:x}'
        try:
            result['decompiled']=decompile(rm,mod,offset,matching_image(mod,paths_for(mod)))
        except (OSError,ValueError,subprocess.TimeoutExpired) as e:
            result['decompiled']=dict(note=str(e))
    stack_section=re.search(r'^Call stack[^\n]*\n((?:[ \t]+[^\n]*\n)*)',report,re.M|re.I)
    stack=re.findall(r'^\s*\d+\s+([^\n]+?)(?:   .*|$)',stack_section[1],re.M) if stack_section else []
    result['stack']=stack
    stopped = re.search(r'^  -- unwind stopped: (.+)$',report,re.M)
    if stopped:
        result['unwind_note']='Unwinding stopped: '+stopped[1]
    ins=re.search(r'^Faulting instruction @ [^\n]*:\n\s+([a-z][^\n]*)',report,re.M)
    asm=ins[1].strip() if ins else ''
    result['instruction']=asm
    reason=CAUSES.get(code,f'exception 0x{code:08X}')
    access=''
    if code in (0xc0000005,0xc0000006):
        if len(params)>=2:
            op={0:'reading',1:'writing',8:'executing'}.get(params[0],'accessing')
            access=op+(' low address' if params[1]<65536 else ' address')
    summary=f'{site} recorded {reason}.'
    evidence=[f'Exception: 0x{code:08X}    Fault location: {site}']
    if asm:
        evidence.append('Instruction: '+asm)
    registers={name:int(value,16) for name,value in re.findall(r'^   (R[A-Z0-9]+)\s+([0-9A-Fa-f]{16})\b',report,re.M)}
    if code in (0xc0000005,0xc0000006):
        summary, why, facts=access_breakdown(code,params,site,asm,registers,registers.get('RIP')==addr)
        result['interpretation']=why
        evidence.extend(facts)
    result['evidence']=evidence
    mapped=result['decompiled'].get('mapped',[])
    if code==0xc0000094 and asm.split(' ',1)[0] in ('div','idiv'):
        divisor=re.fullmatch(r'i?div (e(?:ax|bx|cx|dx|si|di|bp|sp)|r(?:ax|bx|cx|dx|si|di|bp|sp|[89]|1[0-5]))',asm)
        if divisor:
            reg=divisor[1]
            m=re.search(r'^\s+'+('R'+reg[1:] if reg[0]=='e' else reg.upper()).upper()+r'\s+([0-9A-Fa-f]{16})\b',report,re.M)
            if m and int(m[1],16) % (1<<(32 if reg[0]=='e' else 64))==0:
                summary+=f' The divisor in {reg.upper()} was zero.'
    if code==0xc00000fd and len(stack)>=6 and max(collections.Counter(stack).values())>=4:
        summary+=' Repeated frames suggest recursive calls exhausted the stack.'
    result['notification']=summary + (' '+result['interpretation'].split('. ')[0].rstrip('.')+'.' if 'interpretation' in result else '')
    if mapped and code not in (0xc0000005,0xc0000006) and len(mapped[0])<=95:
        summary+=' Decompiled statement: '+mapped[0]
    sig=dict(code=hex(code),build=build,site=site,access=access,instruction=asm,
             callers=stack[1:5],statement=mapped[0] if mapped else '')
    result.update(signature=sig,summary=summary)
    cause=matching_case(sig,cases)
    if cause:
        result['related_case']=cause
        result['notification']+=' Prior matching case: '+cause
    raw_frames = re.findall(r'^[ \t]*\d+[ \t]+([^\n]+)',stack_section[1],re.M) if stack_section else []
    # Exception location is authoritative. A fallback thread context can begin elsewhere.
    aligned = bool(stack and stack[0].casefold()==site.casefold())
    route = raw_frames if aligned else [site]
    frames=resolve_frames(route,modules,paths_for,site,result['decompiled'].get('function',''),rm)
    result['route']=frames
    fault_frame=frames[0]
    label=fault_frame['name'] or fault_frame['site']
    def action(frame):
        role=frame['role']
        return role.removeprefix('a routine ').removeprefix('apparently ')
    known=[action(f) for f in reversed(frames[:4]) if f['role']]
    words=[]
    if len(known)>1:
        words.append('The recovered call path includes '+' → '.join(known)+'.')
    words.append(f'The fault occurred in {label}'+(f", {fault_frame['role']}" if fault_frame['role'] else ', whose purpose is unresolved')+'.')
    companion=unreal_context(path,fault,modules,site)
    engine_caller=companion.get("caller") if aligned and len(stack)==1 else None
    if len(frames)==1 and not engine_caller:
        words.append('The dump did not establish an immediate caller.')
    elif len(frames)>1 and len(known)<2:
        words.append('Recovered path (caller to fault): '+' → '.join(f['name'] or f['site'] for f in reversed(frames[:4]))+'.')
    receiver_note=''
    if (code == 0xc0000005 and params[:2] == (0,0)
            and 'held a null pointer' in result.get('interpretation','')
            and re.fullmatch(r'mov \w+, qword ptr \[\w+\]',asm) and len(mapped)==1):
        receiver=re.search(r'\(\*(a\d+)\s*\+\s*0x[0-9a-fA-F]+\)\)\(\(__int64\)\1\b',mapped[0])
        if receiver and '__fastcall **' in mapped[0]:
            arg={'a1':'first argument','a2':'second argument','a3':'third argument'}.get(receiver[1],receiver[1])
            receiver_note=f'The handler tried to call a method on its {arg}. That object was null, so the method never ran.'
            words.append(receiver_note+' The dump does not establish why the object was missing.')
    if code==0x80000003 and asm.split()==['int3']:
        words.append('The captured instruction is an explicit software breakpoint. Its presence alone does not identify the condition that led here.')
    result['execution_context']=' '.join(words)
    if fault_frame['role'].startswith(('a routine ', 'a handler ')) and receiver_note:
        caller_actions=[action(f) for f in reversed(frames[1:4])
                        if f['role'].startswith('a routine ')]
        context='The stack suggests the thread was '+action(fault_frame)
        if caller_actions:
            context+=' after '+' and '.join(caller_actions)
        result['summary']=context+'. '+receiver_note
        chain=' → '.join(f['name'] or f['site'] for f in reversed(frames[:4]))
        result['execution_context']='Recovered frames (caller to fault): '+chain+'. The dump does not establish why the object was missing.'
    if fault_frame['name']:
        topic=fault_frame['role'] or label
        result['notification']=topic.removeprefix('a routine ').capitalize()+': '+(receiver_note or result['notification'])
    if engine_caller:
        result['execution_context']+=' Unreal’s companion crash report lists ' +engine_caller+' as the immediate caller.'
        result['engine_caller']=engine_caller
    if companion.get('engine_message'):
        message=companion['engine_message']
        result['engine_message']=message
        plain=unreal_error_summary(message)
        result['summary']=(plain+'\n' if plain else '')+'Unreal Engine reported: '+message+'\n'+result['summary']
        result['notification']=plain or 'Unreal Engine reported: '+message[:220]
    return result


def watch(folder, handle, interval=1.0):
    def files():
        result={}
        for p in folder.iterdir():
            if p.suffix.lower() in ('.dmp','.mdmp') and p.is_file():
                try:
                    s=p.stat()
                    result[p]=(s.st_ino,s.st_size,s.st_mtime_ns)
                except FileNotFoundError:
                    pass
        return result
    done=files()
    pending={}
    while True:
        time.sleep(interval)
        current=files()
        for p in list(done):
            if p not in current:
                del done[p]
        for p in list(pending):
            if p not in current:
                del pending[p]
        for p, stamp in current.items():
            if done.get(p)==stamp:
                continue
            old, ticks, attempts=pending.get(p,(None,0,0))
            if old!=stamp:
                pending[p]=(stamp,0,0)
            elif ticks<1:
                pending[p]=(stamp,ticks+1,attempts)
            else:
                try:
                    item=handle(p)
                    now=p.stat()
                    if (now.st_ino,now.st_size,now.st_mtime_ns)!=stamp:
                        continue
                except (ValueError, OSError,struct.error,subprocess.TimeoutExpired) as error:
                    if attempts<3:
                        pending[p]=(stamp,0,attempts+1)
                        continue
                    item=dict(dump=str(p),error=str(error))
                done[p]=stamp
                del pending[p]
                yield item


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--watch',type=Path)
    group.add_argument('--dump',type=Path)
    parser.add_argument('--rm',default='reverseme',help='path to the ReverseMe executable')
    parser.add_argument('--modules',action='append',default=[],type=Path)
    parser.add_argument('--cases',type=Path,help='JSONL of previously diagnosed dumps')
    parser.add_argument('--label',help='emit a labeled case for this single dump')
    parser.add_argument('--notify',action='store_true',help='also send a Linux desktop notification')
    args=parser.parse_args()
    if args.notify and not args.watch:
        parser.error('--notify requires --watch')
    if args.label and not args.dump:
        parser.error('--label requires --dump')
    binary=shutil.which(args.rm)
    if not binary:
        parser.error('pass --rm /path/to/reverseme or install reverseme on PATH')
    rm=str(Path(binary).resolve())
    cases=[]
    if args.cases:
        for line in args.cases.read_text().splitlines():
            item=json.loads(line)
            if not isinstance(item.get('signature'),dict) or not isinstance(item.get('cause'),str):
                parser.error('case records require signature and cause')
            minimum=item.get('min_caller_agreement',0)
            if type(minimum) not in (float,int) or not 0<=minimum<=1:
                parser.error('min_caller_agreement must be a number between 0 and 1')
            cases.append(item)
    def handle(p):
        return describe(p.resolve(),rm,args.modules,cases)
    stream=watch(args.watch,handle) if args.watch else [handle(args.dump)]
    for result in stream:
        if args.label:
            if not result['signature'].get('build'):
                parser.error('a labeled case requires an exception in an identified module')
            print(json.dumps(dict(signature=result['signature'],cause=args.label)),flush=True)
        else:
            print(json.dumps(result),flush=True)
            if args.notify and 'summary' in result and shutil.which('notify-send'):
                try:
                    subprocess.run(['notify-send','--app-name=ReverseMe','--',Path(result['dump']).name,
                                    html.escape(result.get('notification',result['summary'])[:320])],timeout=4, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                except (OSError,subprocess.TimeoutExpired):
                    pass


if __name__=='__main__':
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (OSError,ValueError,struct.error,subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))
