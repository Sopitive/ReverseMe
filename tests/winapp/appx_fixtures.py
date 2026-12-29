# Builds the synthetic appx fixtures (invented names, no real data) under argv[1]. Run with python3 -I.
import os, struct, sys, zipfile
d = sys.argv[1]
os.makedirs(d, exist_ok=True)
PUB = "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
classes = "".join('<ActivatableClass ActivatableClassId="Contoso.Example.Widget%d" ThreadingModel="both" />' % i for i in range(120))
MANIFEST = f'''<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
  xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
  xmlns:desktop6="http://schemas.microsoft.com/appx/manifest/desktop/windows10/6" xmlns:com="http://schemas.microsoft.com/appx/manifest/com/windows10">
  <Identity Name="Contoso.Example" Publisher="{PUB}" Version="1.2.3.4" ProcessorArchitecture="x64" />
  <Properties><DisplayName>Contoso Example &amp; Co</DisplayName><PublisherDisplayName>Contoso</PublisherDisplayName><Logo>a.png</Logo></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.18362.0" MaxVersionTested="10.0.22000.0"/>
    <PackageDependency Name="Contoso.Framework" MinVersion="2.0.0.0" Publisher="CN=Contoso"/></Dependencies>
  <Applications>
    <Application Id="App" Executable="example.exe" EntryPoint="Windows.FullTrustApplication">
      <uap:VisualElements DisplayName="Example App"/>
      <Extensions>
        <uap:Extension Category="windows.protocol"><uap:Protocol Name="contoso-example"/></uap:Extension>
        <uap:Extension Category="windows.fileTypeAssociation"><uap:FileTypeAssociation Name="exfile"><uap:SupportedFileTypes><uap:FileType>.exf</uap:FileType></uap:SupportedFileTypes></uap:FileTypeAssociation></uap:Extension>
        <desktop6:Extension Category="windows.service" Executable="exsvc.exe" EntryPoint="ServiceEntry"><desktop6:Service Name="ContosoSvc" StartupType="auto" StartAccount="localSystem"/></desktop6:Extension>
      </Extensions>
    </Application>
  </Applications>
  <Capabilities><Capability Name="internetClient"/><rescap:Capability Name="runFullTrust"/><DeviceCapability Name="microphone"/></Capabilities>
  <Extensions>
    <Extension Category="windows.activatableClass.inProcessServer"><InProcessServer><Path>example.dll</Path>{classes}</InProcessServer></Extension>
    <Extension Category="windows.activatableClass.outOfProcessServer"><OutOfProcessServer ServerName="ExServer"><Path>exserver.exe</Path><Instancing>singleInstance</Instancing>
      <ActivatableClass ActivatableClassId="Contoso.Example.RemoteThing" ThreadingModel="sta"/></OutOfProcessServer></Extension>
    <com:Extension Category="windows.comServer"><com:ComServer><com:ExeServer Executable="comexe.exe" DisplayName="X"><com:Class Id="11111111-2222-3333-4444-555555555555" DisplayName="C" /></com:ExeServer></com:ComServer></com:Extension>
  </Extensions>
</Package>'''
BLOCKMAP = '<?xml version="1.0"?><BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" HashMethod="http://www.w3.org/2001/04/xmlenc#sha256"><File Name="example.exe" Size="10" LfhSize="30"><Block Hash="AAAA"/><Block Hash="BBBB"/></File><File Name="example.dll" Size="1" LfhSize="30"><Block Hash="CCCC"/></File></BlockMap>'
def msix(path, manifest=MANIFEST, method=zipfile.ZIP_DEFLATED, name="AppxManifest.xml", sig=True):
    with zipfile.ZipFile(path, "w", method) as z:
        if name: z.writestr(name, b"\xef\xbb\xbf" + manifest.encode())
        z.writestr("AppxBlockMap.xml", BLOCKMAP); z.writestr("[Content_Types].xml", "<Types/>")
        if sig: z.writestr("AppxSignature.p7x", b"PKCX" + b"\x00" * 60)
        z.writestr("example.exe", b"MZ" + b"\x90" * 5000)
msix(f"{d}/Contoso.Example.msix"); msix(f"{d}/stored.appx", method=zipfile.ZIP_STORED)
msix(f"{d}/nomanifest.msix", name=None)
raw = open(f"{d}/Contoso.Example.msix", "rb").read(); open(f"{d}/truncated.msix", "wb").write(raw[: len(raw) // 2])
open(f"{d}/garbage.bin", "wb").write(os.urandom(4096))
def folder(name, manifest=MANIFEST, enc="utf-8-sig"):
    p = f"{d}/wa/{name}"; os.makedirs(p, exist_ok=True)
    open(f"{p}/AppxManifest.xml", "wb").write(manifest.encode(enc)); open(f"{p}/AppxBlockMap.xml", "w").write(BLOCKMAP)
    open(f"{p}/AppxSignature.p7x", "wb").write(b"PKCX" + b"\0" * 8); return p
folder("Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe")
folder("Contoso.Utf16_1.2.3.4_x64__8wekyb3d8bbwe", manifest=MANIFEST.replace("Contoso.Example", "Contoso.Utf16", 1), enc="utf-16")
os.makedirs(f"{d}/wa/NoManifestHere", exist_ok=True)
os.makedirs(f"{d}/badxml", exist_ok=True); open(f"{d}/badxml/AppxManifest.xml", "w").write("<Package><Identity Name='x'></Package>")
os.makedirs(f"{d}/empty", exist_ok=True)
BUNDLE = f'<Bundle xmlns="http://schemas.microsoft.com/appx/2013/bundle"><Identity Name="Contoso.Example" Publisher="CN=Contoso" Version="1.0.0.0"/><Packages><Package Type="application" Version="1.0.0.0" Architecture="x64" FileName="Contoso.Example_x64.msix"/><Package Type="resource" Version="1.0.0.0" FileName="Contoso.Example_res.msix"/></Packages></Bundle>'
with zipfile.ZipFile(f"{d}/Contoso.Example.msixbundle", "w", zipfile.ZIP_DEFLATED) as z: z.writestr("AppxMetadata/AppxBundleManifest.xml", BUNDLE); z.writestr("AppxSignature.p7x", b"PKCX")
open(f"{d}/MicrosoftGame.config", "w").write('''<?xml version="1.0" encoding="utf-8"?>
<Game configVersion="1"><Identity Name="Contoso.Game" Publisher="CN=Contoso" Version="1.0.0.0"/><TitleId>12345678</TitleId><StoreId>9ABCDEFGHIJK</StoreId><MSAAppId>00000000-0000-0000-0000-000000000000</MSAAppId>
<ShellVisuals DefaultDisplayName="Contoso Game" PublisherDisplayName="Contoso"/><ExecutableList><Executable Name="game.exe" Id="Game" TargetDeviceFamily="PC"/></ExecutableList>
<Resolution>2160p</Resolution><DesktopRegistration><DependencyList><KnownDependency Name="VC14"/></DependencyList></DesktopRegistration></Game>''')
h = bytearray(0x1000); h[0x200:0x208] = b"msft-xvd"; struct.pack_into("<IIQQ", h, 0x208, 1, 3, 133000000000000000, 123456789)
h[0x220:0x230] = bytes(range(16)); struct.pack_into("<II", h, 0x280, 1, 5); struct.pack_into("<IIII", h, 0x288, 11, 22, 33, 44); struct.pack_into("<I", h, 0x298, 65536)
open(f"{d}/fake.xvc", "wb").write(bytes(h))
