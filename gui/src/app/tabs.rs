//! What can be open in the centre area.
use crate::model::tables::Table;
use crate::app::slot::Slot;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum TableId {
    Strings,
    Imports,
    Exports,
    Classes,
    Types,
    Segments,
    Names,
    Inlines,
    Devirt,
    Templates,
    Etw,
    Driver,
    Rpc,
    Resources,
    Hermes,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum TabKind {
    Overview,
    Function(u64),
    CallGraph(u64),
    Table(TableId),
    Hex,
    Sql,
    Sdk,
    /// `triage`: hashes, signature, entropy, packer / compiler, anomalies.
    Triage,
    /// AI: explain, chat (ui/ai.rs)
    Ai,
    Bookmarks,
    Search,
    Help,
    Recompile,
    /// Fault discovery for one function (docs/PROBE.md).
    Probe(u64),
    /// Fault discovery across a whole module (batch, docs/PROBE.md).
    ProbeBatch,
}

impl TableId {
    pub const ALL: [TableId; 15] = [
        TableId::Strings, TableId::Imports, TableId::Exports, TableId::Classes, TableId::Types, TableId::Segments,
        TableId::Names, TableId::Inlines, TableId::Devirt, TableId::Templates, TableId::Etw, TableId::Driver,
        TableId::Rpc, TableId::Resources, TableId::Hermes,
    ];
    pub fn title(self) -> &'static str {
        match self {
            TableId::Strings => "Strings",
            TableId::Imports => "Imports",
            TableId::Exports => "Exports",
            TableId::Classes => "Classes",
            TableId::Types => "Types",
            TableId::Segments => "Segments",
            TableId::Names => "Names",
            TableId::Inlines => "Inlines",
            TableId::Devirt => "Devirt",
            TableId::Templates => "Templates",
            TableId::Etw => "ETW",
            TableId::Driver => "Driver",
            TableId::Rpc => "RPC",
            TableId::Resources => "Resources",
            TableId::Hermes => "Hermes",
        }
    }
    pub fn help(self) -> &'static str {
        match self {
            TableId::Strings => "Text found in the file. Click Used in to open the code that uses it, or Xrefs to list every place.",
            TableId::Imports => "Functions this program borrows from other DLLs.",
            TableId::Exports => "Functions this file offers to other programs.",
            TableId::Classes => "C++ classes recovered from run-time type information (RTTI).",
            TableId::Types => "Every type: the ones the analysis inferred and the ones you imported (IDA / PDB) -- structs, unions, enums, typedefs. Select one to see its members.",
            TableId::Segments => "The file's sections: where code and data live in memory.",
            TableId::Names => "Every name in effect, and who gave it (export, store, project).",
            TableId::Inlines => "Places where the compiler pasted a small function's body inline.",
            TableId::Devirt => "Virtual calls and how far the decompiler could resolve them.",
            TableId::Templates => "C++ template families and how many instantiations each has.",
            TableId::Etw => "ETW logging providers and events this binary registers (Windows).",
            TableId::Driver => "Kernel driver facts: entry, dispatch table, IOCTLs (if this is a driver).",
            TableId::Rpc => "RPC / COM interfaces found in MIDL tables.",
            TableId::Resources => "Embedded resources: version info, manifest, icons.",
            TableId::Hermes => "React Native Hermes bytecode bundles (only when the CLI supports them).",
        }
    }
}

#[derive(Default)]
pub struct TableState {
    pub data: Slot<Table>,
    pub filter: String,
    pub sort_col: Option<usize>,
    pub sort_desc: bool,
    pub selected: Option<usize>,
    /// Row indices after filter + sort.
    pub view: Vec<u32>,
    pub view_key: (String, Option<usize>, bool, usize),
    pub note: String,
}
