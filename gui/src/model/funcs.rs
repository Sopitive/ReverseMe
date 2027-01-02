//! The function table of a module and its filtering / sorting.
use crate::util::hex;

#[derive(Clone, Debug, Default)]
pub struct Func {
    pub rva: u64,
    pub size: u32,
    pub name: String,
    pub named: bool,
    pub fan_in: u32,
    /// 0 = game code, otherwise 1 + index into `ModuleData::libs`.
    pub lib: u8,
}

impl Func {
    pub fn is_lib(&self) -> bool {
        self.lib != 0
    }
}

#[derive(Clone, Debug, Default)]
pub struct ModuleData {
    pub name: String,
    pub path: String,              // the binary the backend actually read (for a .xex: the materialized .xexpe cache)
    pub open_path: String,         // the path the user opened (the real .xex/.exe on disk); for sibling-symbol + reopen
    /// The file's sha256 (its name store is called after it) and how much of that store the names here come from.
    pub sha: String,
    pub names_at: u64,
    pub image_base: u64,
    pub image_size: u64,
    pub funcs: Vec<Func>,
    pub libs: Vec<String>,
    pub attribution_ready: bool,
    /// Address comments (yours + imported), by rva: `comments <m> --json`, loaded after open (model/comments.rs).
    pub comments: crate::model::comments::Comments,
    /// Number display formats (rva, canon value) -> format: `numfmts <m> --json` (model/numfmt.rs).
    pub numfmt: crate::model::numfmt::Formats,
    /// Recorded byte patches by start rva: `patches <m> --json` (app/patches.rs).
    pub patches: crate::app::patches::Patches,
}

impl ModuleData {
    pub fn find(&self, rva: u64) -> Option<&Func> {
        self.index_of(rva).map(|i| &self.funcs[i])
    }
    pub fn index_of(&self, rva: u64) -> Option<usize> {
        self.funcs.binary_search_by_key(&rva, |f| f.rva).ok()
    }
    /// The function that contains `rva` (any address inside it).
    pub fn containing(&self, rva: u64) -> Option<&Func> {
        let i = match self.funcs.binary_search_by_key(&rva, |f| f.rva) {
            Ok(i) => i,
            Err(0) => return None,
            Err(i) => i - 1,
        };
        let f = &self.funcs[i];
        (rva < f.rva + f.size.max(1) as u64).then_some(f)
    }
    pub fn name_of(&self, rva: u64) -> String {
        self.find(rva).map(|f| f.name.clone()).unwrap_or_else(|| format!("sub_{:X}", self.image_base + rva))
    }
    pub fn va(&self, rva: u64) -> String {
        hex(self.image_base + rva)
    }
    pub fn lib_name(&self, f: &Func) -> &str {
        if f.lib == 0 { "" } else { self.libs.get(f.lib as usize - 1).map(|s| s.as_str()).unwrap_or("library") }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sort {
    Address,
    Size,
    Name,
    FanIn,
    /// Cluster into collapsible sections per library (game code first, then libraries
    /// alphabetically); see `crate::model::filter::group_by_library`.
    Library,
    /// Cluster into collapsible sections per class / namespace (the enclosing `C::` of each name);
    /// see `crate::model::filter::group_by_namespace`.
    Namespace,
}

/// One item of the main function list's "Group by library" view: a collapsible section
/// header, or a row (an index into `ModuleData::funcs`, same meaning as `FuncListState::visible`).
#[derive(Clone, Debug, PartialEq)]
pub enum GroupRow {
    Header {
        /// 0 = game code, else `Func::lib`.
        lib: u8,
        name: String,
        count: u32,
    },
    Row(u32),
}

#[derive(Clone, Debug, Default)]
pub struct Chips {
    pub named: bool,
    pub unnamed: bool,
    pub library: bool,
    pub game: bool,
    pub has_xrefs: bool,
    pub big: bool,
    /// Only functions of this library: 1 + index into `ModuleData::libs`, 0 = any.
    pub lib_only: u8,
}

pub const BIG_FUNCTION: u32 = 512;
