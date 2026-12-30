// Built against the release GUI library by tests/arm_integration.sh --gui.
use reverseme_gui::{
    app::modules::open_job,
    model::{disasm, loaders},
    rm::{Backend, Cancel, Env},
};

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let backend = Backend::new(Env {
        exe: args[1].clone().into(),
        root: args[2].clone().into(),
        annot: None,
        timeout_secs: 60,
        extra: vec![],
    });
    let cancel = Cancel::new();
    let md = open_job(&backend, &args[3], &cancel).unwrap();
    assert_eq!(md.image_base, 0x100000000);
    let function = |name: &str| md.funcs.iter().find(|f| f.name == name).unwrap();
    let sum = function("_sum");
    assert_eq!(sum.fan_in, 1);
    let (c, map) = loaders::decompile_mapped(
        &backend,
        &md.name,
        sum.rva,
        &Default::default(),
        md.image_base,
        &cancel,
    )
    .unwrap();
    assert!(c.contains("return") && map.is_some());
    let main = function("_main");
    let asm = loaders::disassemble(&backend, &md.name, main.rva, &cancel).unwrap();
    let parsed = disasm::parse(&asm, main.rva, main.size as u64, md.image_base);
    let bytes = loaders::insns(&backend, &md.name, main.rva, &cancel).unwrap();
    assert_eq!(parsed.insns().count(), bytes.insns.len());
    assert!(parsed
        .insns()
        .any(|i| i.is_call && i.target_va == Some(md.image_base + sum.rva)));
    assert!(bytes.insns.iter().all(|i| i.bytes.len() == 4));
    let text =
        loaders::decompile(&backend, &md.name, main.rva, &Default::default(), &cancel).unwrap();
    assert!(text.contains("assembly_fallback") && !text.contains("FAILED"));
    println!("Headless GUI module, C, line map, assembly and fallback passed");
}
