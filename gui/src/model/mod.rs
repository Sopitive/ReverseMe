//! Plain data the views render. Loaders run on worker threads.

pub mod asmrow;
pub mod comments;
pub mod numfmt;
pub mod structedit;
pub mod copy_asm;
pub mod copy_bytes;
pub mod copy_code;
pub mod detail;
pub mod diff;
pub mod disasm;
pub mod filter;
pub mod findtext;
pub mod funcs;
pub mod graph;
pub mod hexdoc;
pub mod hexlayout;
pub mod history;
pub mod insnjson;
pub mod lex;
pub mod search;
pub mod settype;
pub mod xrefs;
pub mod linemap;
pub mod listing;
pub mod nearby;
pub mod versions;
pub mod recomp;
pub mod probe;
pub mod classes;
pub mod libs;
pub mod loaders;
pub mod tables;
pub mod textsel;
pub mod textsel_nav;
pub mod textsel_text;

pub use funcs::{Func, GroupRow, ModuleData};
