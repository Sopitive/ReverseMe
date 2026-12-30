//! Windows: puts each program's icon into its .exe. A .res file is written here (link.exe takes it as it is; MinGW's
//! linker needs windres to turn it into an object). Without windres the programs are built without a file icon.
use std::{env, fs, path::Path, process::Command};

fn resource(out: &mut Vec<u8>, kind: u16, id: u16, data: &[u8]) {
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(32u32.to_le_bytes());
    for v in [0xFFFF, kind, 0xFFFF, id] { out.extend(v.to_le_bytes()); }
    out.extend(0u32.to_le_bytes());
    out.extend(if kind == 0 { [0u8; 4] } else { [0x30, 0x10, 0x09, 0x04] });   // moveable, pure, discardable; en-US
    out.extend([0; 8]);
    out.extend(data);
    while out.len() % 4 != 0 { out.push(0); }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/icons");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") { return; }
    let dir = env::var("OUT_DIR").unwrap();
    for bin in ["reverseme-gui", "reverseme-live"] {
        let ico = fs::read(format!("assets/icons/{bin}.ico")).unwrap();
        let n = u16::from_le_bytes([ico[4], ico[5]]);
        let (mut res, mut group) = (vec![], ico[..6].to_vec());
        resource(&mut res, 0, 0, &[]);
        for i in 0..n {
            let e = &ico[6 + 16 * i as usize..][..16];
            let at = |k: usize| u32::from_le_bytes(e[k..k + 4].try_into().unwrap()) as usize;
            resource(&mut res, 3, i + 1, &ico[at(12)..at(12) + at(8)]);
            group.extend(&e[..12]);
            group.extend((i + 1).to_le_bytes());
        }
        resource(&mut res, 14, 1, &group);
        let file = Path::new(&dir).join(format!("{bin}.res"));
        fs::write(&file, res).unwrap();
        let mut link = file.clone();
        if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
            link.set_extension("o");
            let ok = ["x86_64-w64-mingw32-windres", "windres"].iter().any(|w| Command::new(w).args(["-J", "res", "-O", "coff"]).arg(&file).arg(&link).status().is_ok_and(|s| s.success()));
            if !ok { println!("cargo:warning=no windres: {bin}.exe is built without its icon"); continue; }
        }
        println!("cargo:rustc-link-arg-bin={bin}={}", link.display());
    }
}
