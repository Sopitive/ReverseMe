"""Builds a fake offline Windows install (Contoso.* names only) for tests/winapp.sh: python3 -I fx_tree.py <outdir>."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fx_hive
import fx_pe
import fx_winmd


def sid(auth, *subs):
    return struct.pack('<BB', 1, len(subs)) + struct.pack('>Q', auth)[2:] + b''.join(struct.pack('<I', s) for s in subs)


def sd(aces):
    acl = b''.join(struct.pack('<BBHI', 0, 0, 8 + len(s), m) + s for m, s in aces)
    owner, dacl_off = sid(5, 18), 20 + 12
    return struct.pack('<BBHIIII', 1, 0, 0x8004, 20, 0, 0, dacl_off) + owner + struct.pack('<BBHHH', 2, 0, 8 + len(acl), len(aces), 0) + acl


def S(v): return ('sz', v)
def X(v): return ('expand', v)
def D(v): return ('dword', v)


def system_hive():
    svc = lambda vals, params=None: {'values': vals, **({'keys': {'Parameters': {'values': params}}} if params else {})}
    return {'keys': {
        'Select': {'values': {'Current': D(1)}},
        'Many': {'keys': {'Key%02d' % i: {'values': {'v': D(i)}} for i in range(30)}},          # > 24 sub-keys: exercises the name index
        'ControlSet001': {'keys': {'Services': {'keys': {
            'ContosoAuth': svc({'Type': D(0x20), 'Start': D(3), 'ObjectName': S('LocalSystem'), 'DisplayName': S('Contoso Auth'), 'Description': S('Contoso token service'),
                                'ImagePath': X('%SystemRoot%\\system32\\svchost.exe -k contosogrp -p'), 'DependOnService': ('multi', ['RpcSs', 'Contoso Dep']),
                                'RequiredPrivileges': ('multi', ['SeTcbPrivilege', 'SeImpersonatePrivilege'])},
                               {'ServiceDll': X('%SystemRoot%\\System32\\contosoauth.dll'), 'ServiceMain': S('ServiceMain')}),
            'ContosoOwn': svc({'Type': D(0x10), 'Start': D(2), 'DelayedAutostart': D(1), 'ObjectName': S('NT AUTHORITY\\LocalService'), 'ImagePath': X('C:\\Windows\\System32\\contosoown.exe /x')}),
            'ContosoDrv': svc({'Type': D(1), 'Start': D(0), 'ImagePath': X('System32\\drivers\\contoso.sys')}),
            'ContosoOther': svc({'Type': D(0x20), 'Start': D(4), 'ImagePath': X('%SystemRoot%\\system32\\svchost.exe -k contosogrp')}, {'ServiceDll': X('%SystemRoot%\\System32\\missing.dll')}),
        }}}}}}


def software_hive():
    A, B, C, Dd, E, F = ['{%s-1111-2222-3333-444444444444}' % c * 1 for c in ('AAAAAAAA', 'BBBBBBBB', 'CCCCCCCC', 'DDDDDDDD', 'EEEEEEEE', 'FFFFFFFF')]
    inproc = lambda p, tm: {'keys': {'InprocServer32': {'values': {'': S(p), **({'ThreadingModel': S(tm)} if tm else {})}}}}
    cls = lambda name, extra, srv: {'values': {'': S(name), **extra}, **srv}
    ace_all = sd([(0x1F, sid(5, 18)), (0x0B, sid(1, 0))])
    return {'keys': {
        'Microsoft': {'keys': {
            'Windows NT': {'keys': {'CurrentVersion': {'keys': {'Svchost': {'values': {'contosogrp': ('multi', ['ContosoAuth', 'ContosoOther'])}}}}}},
            'WindowsRuntime': {'keys': {
                'ActivatableClassId': {'keys': {
                    'Contoso.Auth.ContosoToken': {'values': {'ActivationType': D(0), 'DllPath': S('C:\\Windows\\System32\\contosoauth.dll'), 'CLSID': S('{11112222-3333-4444-5555-666677778888}'), 'Threading': D(0), 'TrustLevel': D(0)}},
                    'Contoso.Auth.RemoteThing': {'values': {'ActivationType': D(1), 'Server': S('ContosoSrv'), 'Threading': D(1), 'TrustLevel': D(2)}}}},
                'Server': {'keys': {'ContosoSrv': {'values': {'ServiceName': S('ContosoAuth'), 'ServerType': D(2), 'Identity': S('nt authority\\system')}}}}}}}},
        'Classes': {'keys': {
            'CLSID': {'keys': {
                A: cls('Contoso Auth Class', {'AppID': S(B)}, {'keys': {**inproc('C:\\Windows\\System32\\contosoauth.dll', 'Both')['keys'], 'ProgID': {'values': {'': S('Contoso.Auth.1')}}, 'VersionIndependentProgID': {'values': {'': S('Contoso.Auth')}}}}),
                C: cls('Contoso Service Class', {'AppID': S(Dd)}, {}),
                F: cls('ContosoProxyStub', {}, inproc('C:\\Windows\\System32\\contosoauth.dll', 'Both'))}},
            'AppID': {'keys': {B: {'values': {'': S('Contoso Auth App'), 'RunAs': S('Interactive User')}},
                               Dd: {'values': {'': S('Contoso Service App'), 'LocalService': S('ContosoAuth'), 'LaunchPermission': ('bin', ace_all), 'AccessPermission': ('bin', ace_all)}}}},
            'Contoso.Auth.1': {'values': {'': S('Contoso Auth ProgID')}, 'keys': {'CLSID': {'values': {'': S(A)}}}},
            'Interface': {'keys': {E: {'values': {'': S('IContosoAuth')}, 'keys': {'ProxyStubClsid32': {'values': {'': S(F)}}, 'NumMethods': {'values': {'': S('9')}}}}}},
            'TypeLib': {'keys': {'{99999999-1111-2222-3333-444444444444}': {'keys': {'1.0': {'values': {'': S('Contoso Library')}, 'keys': {'0': {'keys': {'win64': {'values': {'': S('C:\\Windows\\System32\\contosoauth.dll')}}}}}}}}}},
            'WOW6432Node': {'keys': {'CLSID': {'keys': {A: cls('Contoso Auth Class', {}, inproc('C:\\Windows\\SysWOW64\\contosoauth.dll', 'Both'))}}}}}}}}


MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
         xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities">
  <Identity Name="Contoso.Example" Publisher="CN=Contoso Ltd, O=Contoso Ltd, C=US" Version="1.0.0.0" ProcessorArchitecture="x64"/>
  <Properties><DisplayName>Contoso Example</DisplayName><PublisherDisplayName>Contoso</PublisherDisplayName></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.22621.0"/></Dependencies>
  <Applications><Application Id="App" Executable="contosoapp.exe" EntryPoint="Windows.FullTrustApplication"/></Applications>
  <Capabilities><rescap:Capability Name="runFullTrust"/></Capabilities>
  <Extensions><Extension Category="windows.activatableClass.inProcessServer"><InProcessServer><Path>contosopkg.dll</Path>
    <ActivatableClass ActivatableClassId="Contoso.Pkg.Widget" ThreadingModel="both"/></InProcessServer></Extension></Extensions>
</Package>
"""


def main(out):
    w = os.path.join(out, 'root', 'Windows'); s32 = os.path.join(w, 'System32')
    for d in (s32 + '/drivers', s32 + '/WinMetadata', s32 + '/config', out + '/root/Program Files/WindowsApps/Contoso.Example_1.0.0.0_x64__abcdefghij'):
        os.makedirs(d, exist_ok=True)
    ver = lambda d, f: {'maj': 10, 'min': 0, 'bld': 22621, 'rev': 1, 'CompanyName': 'Contoso Ltd', 'FileDescription': d, 'FileVersion': '10.0.22621.1 (fixture)', 'ProductName': 'Contoso Fixture OS', 'OriginalFilename': f}
    wr = lambda p, b: open(p, 'wb').write(b)
    wr(s32 + '/contosoauth.dll', fx_pe.build('dll', exports=['ServiceMain', 'DllGetActivationFactory', 'DllGetClassObject'], imports={'rpcrt4.dll': ['RpcServerRegisterIf3', 'NdrServerCall2'], 'kernel32.dll': ['Sleep']}, version=ver('Contoso Auth Service', 'contosoauth.dll')))
    wr(s32 + '/contosoown.exe', fx_pe.build('exe', imports={'winhttp.dll': ['WinHttpOpen'], 'advapi32.dll': ['StartServiceCtrlDispatcherW']}, version=ver('Contoso Own Service', 'contosoown.exe')))
    wr(s32 + '/drivers/contoso.sys', fx_pe.build('sys', imports={'ntoskrnl.exe': ['IoCreateDevice']}, version=ver('Contoso Driver', 'contoso.sys')))
    wr(s32 + '/WinMetadata/Contoso.Auth.winmd', fx_winmd.build_winmd())
    wr(s32 + '/notpe.dll', b'this is not a PE file\n')
    wr(s32 + '/config/SYSTEM', fx_hive.build(system_hive(), 'CMI-CreateHive{FIXTURE}'))
    wr(s32 + '/config/SOFTWARE', fx_hive.build(software_hive()))
    pk = out + '/root/Program Files/WindowsApps/Contoso.Example_1.0.0.0_x64__abcdefghij'
    open(pk + '/AppxManifest.xml', 'w').write(MANIFEST)
    wr(pk + '/contosopkg.dll', fx_pe.build('dll', exports=['DllGetActivationFactory'], version=ver('Contoso Package Component', 'contosopkg.dll')))


if __name__ == '__main__':
    main(sys.argv[1])
