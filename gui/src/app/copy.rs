//! Copy and Copy special: what each menu entry puts on the clipboard.
use crate::model::copy_bytes::{ByteFmt, PatFmt, WildMode};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AddrKind {
    Rva,
    Va,
    ModRva,
    File,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CopyKind {
    /// The selected text as it is painted.
    Text,
    /// The selected text, including lines folded away (code view).
    TextWithFolded,
    // ---- disassembly
    Bytes(ByteFmt),
    Addresses(AddrKind),
    InsnsOnly,
    Listing,
    Assembler,
    Pattern(PatFmt, WildMode),
    Yara(WildMode),
    // ---- decompiled C
    PlainC,
    WithLineNumbers,
    Signature,
    FnName,
    FnAddr(AddrKind),
    WholeFunction,
    Markdown,
    InsnsBehind,
}

impl CopyKind {
    pub fn label(&self) -> String {
        use CopyKind::*;
        match self {
            Text => "Copy".into(),
            TextWithFolded => "Copy including folded lines".into(),
            Bytes(ByteFmt::Spaced) => "Copy bytes (hex, spaced: 48 89 5C 24 08)".into(),
            Bytes(ByteFmt::Compact) => "Copy bytes (hex, compact: 48895C2408)".into(),
            Bytes(ByteFmt::CArray) => "Copy bytes as C array {0x48,0x89,...}".into(),
            Bytes(ByteFmt::Python) => "Copy bytes as Python bytes b\"\\x48\\x89...\"".into(),
            Bytes(ByteFmt::CString) => "Copy bytes as escaped C string".into(),
            Addresses(AddrKind::Rva) => "Copy addresses (RVA)".into(),
            Addresses(AddrKind::Va) => "Copy addresses (VA)".into(),
            Addresses(AddrKind::ModRva) => "Copy addresses (module+rva)".into(),
            Addresses(AddrKind::File) => "Copy addresses (file offset)".into(),
            InsnsOnly => "Copy instructions only (no addresses or bytes)".into(),
            Listing => "Copy with addresses and bytes (full listing)".into(),
            Assembler => "Copy as assembler text (labels, no bytes)".into(),
            Pattern(f, m) => format!("Copy byte pattern: {} - {}", pat_name(*f), wild_name(*m)),
            Yara(m) => format!("Copy as YARA rule skeleton - {}", wild_name(*m)),
            PlainC => "Copy as plain C (no comments or notes)".into(),
            WithLineNumbers => "Copy with line numbers".into(),
            Signature => "Copy function signature".into(),
            FnName => "Copy function name".into(),
            FnAddr(AddrKind::Rva) => "Copy function address (RVA)".into(),
            FnAddr(AddrKind::Va) => "Copy function address (VA)".into(),
            FnAddr(AddrKind::ModRva) => "Copy function address (module+rva)".into(),
            FnAddr(AddrKind::File) => "Copy function address (file offset)".into(),
            WholeFunction => "Copy whole function".into(),
            Markdown => "Copy as Markdown code block".into(),
            InsnsBehind => "Copy the instructions behind the selection".into(),
        }
    }

    /// Stable name for the settings file.
    pub fn key(&self) -> String {
        use CopyKind::*;
        match self {
            Text => "text".into(),
            TextWithFolded => "text-folded".into(),
            Bytes(f) => format!("bytes-{}", match f { ByteFmt::Spaced => "spaced", ByteFmt::Compact => "compact", ByteFmt::CArray => "carray", ByteFmt::Python => "python", ByteFmt::CString => "cstring" }),
            Addresses(a) => format!("addr-{}", addr_key(*a)),
            InsnsOnly => "insns".into(),
            Listing => "listing".into(),
            Assembler => "asm".into(),
            Pattern(f, m) => format!("pattern-{}-{}", match f { PatFmt::Ida => "ida", PatFmt::Braced => "braced", PatFmt::CMask => "cmask" }, if *m == WildMode::Disp { "disp" } else { "dispimm" }),
            Yara(m) => format!("yara-{}", if *m == WildMode::Disp { "disp" } else { "dispimm" }),
            PlainC => "plain-c".into(),
            WithLineNumbers => "numbered".into(),
            Signature => "signature".into(),
            FnName => "fn-name".into(),
            FnAddr(a) => format!("fn-addr-{}", addr_key(*a)),
            WholeFunction => "whole".into(),
            Markdown => "markdown".into(),
            InsnsBehind => "insns-behind".into(),
        }
    }

    pub fn from_key(k: &str) -> Option<CopyKind> {
        ASM.iter().chain(CODE.iter()).copied().find(|c| c.key() == k)
    }

    /// Needs the instruction table (`func --raw --json`).
    pub fn needs_insns(&self) -> bool {
        use CopyKind::*;
        matches!(self, Bytes(_) | Addresses(_) | InsnsOnly | Listing | Assembler | Pattern(..) | Yara(_) | InsnsBehind)
    }
}

fn addr_key(a: AddrKind) -> &'static str {
    match a { AddrKind::Rva => "rva", AddrKind::Va => "va", AddrKind::ModRva => "modrva", AddrKind::File => "file" }
}
pub fn pat_name(f: PatFmt) -> &'static str {
    match f { PatFmt::Ida => "IDA / x64dbg (48 8B ?? ??)", PatFmt::Braced => "braced for YARA / Ghidra { 48 8B ?? ?? }", PatFmt::CMask => "C bytes + mask" }
}
pub fn wild_name(m: WildMode) -> &'static str {
    match m { WildMode::Disp => "displacements only", WildMode::DispImm => "displacements + immediates" }
}

use AddrKind::*;
use ByteFmt::*;
pub const ASM: &[CopyKind] = &[
    CopyKind::Text,
    CopyKind::Bytes(Spaced), CopyKind::Bytes(Compact), CopyKind::Bytes(CArray), CopyKind::Bytes(Python), CopyKind::Bytes(CString),
    CopyKind::Addresses(Rva), CopyKind::Addresses(Va), CopyKind::Addresses(ModRva), CopyKind::Addresses(File),
    CopyKind::InsnsOnly, CopyKind::Listing, CopyKind::Assembler,
    CopyKind::Pattern(PatFmt::Ida, WildMode::Disp), CopyKind::Pattern(PatFmt::Ida, WildMode::DispImm),
    CopyKind::Pattern(PatFmt::Braced, WildMode::Disp), CopyKind::Pattern(PatFmt::Braced, WildMode::DispImm),
    CopyKind::Pattern(PatFmt::CMask, WildMode::Disp), CopyKind::Pattern(PatFmt::CMask, WildMode::DispImm),
    CopyKind::Yara(WildMode::Disp), CopyKind::Yara(WildMode::DispImm),
];
pub const CODE: &[CopyKind] = &[
    CopyKind::Text, CopyKind::TextWithFolded, CopyKind::PlainC, CopyKind::WithLineNumbers, CopyKind::Signature, CopyKind::FnName,
    CopyKind::FnAddr(Rva), CopyKind::FnAddr(Va), CopyKind::FnAddr(ModRva), CopyKind::WholeFunction, CopyKind::Markdown, CopyKind::InsnsBehind,
];

/// Copy entries that act on a single token / address under the pointer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TokenCopy {
    Rva,
    Va,
    ModRva,
    FileOffset,
    Name,
    Compact,
    StringValue,
}

impl TokenCopy {
    pub fn label(&self) -> &'static str {
        match self {
            TokenCopy::Rva => "Copy RVA",
            TokenCopy::Va => "Copy VA",
            TokenCopy::ModRva => "Copy module+rva",
            TokenCopy::FileOffset => "Copy file offset",
            TokenCopy::Name => "Copy name",
            TokenCopy::Compact => "Copy demangled / compact name",
            TokenCopy::StringValue => "Copy string literal value",
        }
    }
}
