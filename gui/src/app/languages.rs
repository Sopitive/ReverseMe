//! Read-only language outline. Never load a class or import the opened module.
use crate::rm::{Cancel, Env};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
    sync::mpsc,
    time::Duration,
};

pub const EXTENSIONS: &[&str] = &[
    "class", "jar", "py", "pyi", "pyc", "js", "mjs", "cjs", "jsx", "ts", "tsx", "java", "cs", "c",
    "h", "cc", "cpp", "cxx", "hpp", "go", "rs",
];
const ENTRY_LIMIT: u64 = 8 << 20;
const ROW_LIMIT: usize = 25000;
type Result<T> = std::result::Result<T, String>;

pub struct Report {
    pub title: String,
    pub rows: Vec<String>,
    pub source: Option<String>,
    /// Source line and byte offset at the start of that line.
    pub positions: Vec<(usize, usize)>,
}
impl Report {
    fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            rows: vec![],
            source: None,
            positions: vec![],
        }
    }
    fn add(&mut self, row: String) {
        if self.rows.len() < ROW_LIMIT {
            self.rows.push(row.chars().take(512).collect());
        } else if self.rows.len() == ROW_LIMIT {
            self.title.push_str(" · first 25,000 entries");
            self.rows.push("…".into());
        }
    }
}

pub struct Outline {
    pub path: String,
    pub managed: bool,
    pub query: String,
    pub method: String,
    pub preview: Option<(String, String)>,
    pending: Option<mpsc::Receiver<(String, String)>>,
    pub matches: Vec<usize>,
    pub selected: usize,
    pub focus: bool,
    pub result: Option<Result<Report>>,
    rx: mpsc::Receiver<Result<Report>>,
    cancel: Cancel,
}
impl Drop for Outline {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

// Check the CLI directory, preserving normal handling for native PE files.
fn managed(path: &Path) -> Option<bool> {
    let mut f = File::open(path).ok()?;
    let mut dos = [0; 64];
    f.read_exact(&mut dos).ok()?;
    if &dos[..2] != b"MZ" {
        return Some(false);
    }
    let pe = u32::from_le_bytes(dos[60..64].try_into().ok()?);
    f.seek(SeekFrom::Start(pe.into())).ok()?;
    let mut header = [0; 24];
    f.read_exact(&mut header).ok()?;
    if &header[..4] != b"PE\0\0" {
        return Some(false);
    }
    let len = u16::from_le_bytes([header[20], header[21]]) as usize;
    let mut opt = [0; 232];
    let n = len.min(opt.len());
    f.read_exact(&mut opt[..n]).ok()?;
    let start = match u16::from_le_bytes([opt[0], opt[1]]) {
        0x10b => 96,
        0x20b => 112,
        _ => return Some(false),
    };
    let word = |i: usize| u32::from_le_bytes(opt[i..i + 4].try_into().unwrap());
    Some(
        n >= start + 120
            && word(start - 4) >= 15
            && word(start + 112) != 0
            && word(start + 116) >= 72,
    )
}

impl Outline {
    pub fn open(path: &str, env: Option<Env>, ctx: &egui::Context) -> Option<Self> {
        let p = Path::new(path);
        let ext = p.extension()?.to_str()?.to_ascii_lowercase();
        if !p.is_file() {
            return None;
        }
        let managed =
            matches!(ext.as_str(), "dll" | "exe") && env.is_some() && managed(p) == Some(true);
        if !managed && !EXTENSIONS.contains(&ext.as_str()) {
            return None;
        }
        let (tx, rx) = mpsc::channel();
        let out = Self {
            path: path.into(),
            managed,
            rx,
            query: String::new(),
            method: String::new(),
            preview: None,
            pending: None,
            matches: vec![],
            selected: 0,
            focus: true,
            result: None,
            cancel: Cancel::new(),
        };
        let path = p.to_owned();
        let ctx = ctx.clone();
        let cancel = out.cancel.clone();
        std::thread::spawn(move || {
            let result = inspect(&path, &ext, env.as_ref(), &cancel);
            let _ = tx.send(result);
            ctx.request_repaint();
        });
        Some(out)
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    pub fn decompile(&mut self, method: String, env: Env, ctx: &egui::Context) {
        if self.busy()
            || method.is_empty()
            || !method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.pending = Some(rx);
        self.preview = None;
        let ctx = ctx.clone();
        let path = self.path.clone();
        let cancel = self.cancel.clone();
        std::thread::spawn(move || {
            let result = std::path::absolute(&path)
                .map_err(|e| e.to_string())
                .and_then(|file| {
                    crate::rm::proc::run(
                        &env,
                        &[
                            "func".into(),
                            file.to_string_lossy().into_owned(),
                            method.clone(),
                        ],
                        &cancel,
                        Duration::from_secs(30),
                    )
                    .map(|o| o.stdout)
                    .map_err(|e| e.message)
                });
            let _ = tx.send((
                method,
                result.unwrap_or_else(|err| format!("Cannot reconstruct method. {err}")),
            ));
            ctx.request_repaint();
        });
    }
    pub fn poll(&mut self) {
        if let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(value) => {
                    self.preview = Some(value);
                    self.pending = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.preview = Some((String::new(), "Reader stopped".into()));
                    self.pending = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if self.result.is_some() {
            return;
        }
        self.result = Some(match self.rx.try_recv() {
            Ok(r) => r,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(_) => Err("The file reader stopped unexpectedly.".into()),
        });
        self.filter()
    }
    pub fn filter(&mut self) {
        self.selected = 0;
        self.matches.clear();
        let Some(Ok(r)) = &self.result else { return };
        let q = self.query.to_lowercase();
        self.matches.extend(
            (0..r.rows.len()).filter(|&i| q.is_empty() || r.rows[i].to_lowercase().contains(&q)),
        );
    }
}

fn inspect(path: &Path, ext: &str, env: Option<&Env>, cancel: &Cancel) -> Result<Report> {
    if matches!(ext, "dll" | "exe") {
        let env = env.ok_or("Locate the ReverseMe CLI to list .NET methods.")?;
        let full = std::path::absolute(path).map_err(|e| e.to_string())?;
        let output = crate::rm::proc::run(
            env,
            &[
                "cil".into(),
                full.to_string_lossy().into_owned(),
                "--list".into(),
            ],
            cancel,
            Duration::from_secs(30),
        )
        .map_err(|e| e.message)?;
        let mut r = Report::new(".NET · method signatures");
        for line in output.stdout.lines().take(ROW_LIMIT + 1) {
            r.add(line.into());
        }
        return Ok(r);
    }
    let f = File::open(path).map_err(|e| e.to_string())?;
    if ext == "jar" {
        let mut archive = zip::ZipArchive::new(f).map_err(|e| e.to_string())?;
        let mut r = Report::new("JVM archive");
        let mut count = 0;
        let mut skipped = 0;
        let mut budget = 64 << 20;
        for i in 0..archive.len() {
            if cancel.is_cancelled() {
                return Err("Closed".into());
            }
            if budget == 0 || r.rows.len() > ROW_LIMIT {
                r.title.push_str(" · partial archive");
                break;
            }
            let mut file = archive.by_index(i).map_err(|e| e.to_string())?;
            match file.name() {
                Ok(n) if n.ends_with(".class") => {}
                Ok(_) => continue,
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            }
            let mut bytes = vec![];
            let max = ENTRY_LIMIT.min(budget);
            let read = file.by_ref().take(max + 1).read_to_end(&mut bytes);
            budget = budget.saturating_sub(bytes.len() as u64);
            if read.is_err() || bytes.len() as u64 > max || class(&bytes, &mut r).is_err() {
                skipped += 1;
            } else {
                count += 1;
            }
        }
        r.title.push_str(&format!(
            " · {count} classes · {skipped} unreadable or oversized"
        ));
        return Ok(r);
    }
    let mut bytes = vec![];
    f.take(if ext == "pyc" { 16 } else { ENTRY_LIMIT + 1 })
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > ENTRY_LIMIT {
        return Err("The outline supports individual files up to 8 MiB.".into());
    }
    match ext {
        "class" => {
            let mut r = Report::new("JVM · class members");
            class(&bytes, &mut r)?;
            Ok(r)
        }
        "pyc" => pyc(&bytes),
        _ => source(
            ext,
            String::from_utf8(bytes).map_err(|_| "Source must be UTF-8.")?,
            cancel,
        ),
    }
}

fn class(bytes: &[u8], r: &mut Report) -> Result<()> {
    let c = cafebabe::parse_class_with_options(
        bytes,
        cafebabe::ParseOptions::default().parse_bytecode(false),
    )
    .map_err(|e| e.to_string())?;
    let name = c.this_class.to_string().replace('/', ".");
    r.add(format!(
        "class {name} · version {}.{}",
        c.major_version, c.minor_version
    ));
    for f in c.fields.iter().take(ROW_LIMIT + 1) {
        r.add(format!("{name}.{} : {}", f.name, f.descriptor));
    }
    for m in c.methods.iter().take(ROW_LIMIT + 1) {
        r.add(format!("{name}.{}{}", m.name, m.descriptor));
    }
    Ok(())
}

fn pyc(b: &[u8]) -> Result<Report> {
    if b.len() != 16 || b[2..4] != [13, 10] {
        return Err("Invalid or incomplete CPython header.".into());
    }
    let magic = u16::from_le_bytes([b[0], b[1]]);
    let mut r = Report::new(if magic == 3627 {
        "CPython · enter a function name to decompile"
    } else {
        "CPython · header only"
    });
    r.add(format!("Magic number {magic}"));
    let version = match magic {
        3394 => "3.7",
        3413 => "3.8",
        3425 => "3.9",
        3439 => "3.10",
        3495 => "3.11",
        3531 => "3.12",
        3571 => "3.13",
        3627 => "3.14",
        3666 => "3.15",
        _ => {
            r.add("Unknown version · remaining header not interpreted".into());
            return Ok(r);
        }
    };
    r.add(format!("CPython {version}"));
    let word = |i| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let flags = word(4);
    if flags > 3 {
        return Err("Invalid CPython flags.".into());
    }
    if flags & 1 == 0 {
        r.add(format!("Source timestamp (Unix) {}", word(8)));
        r.add(format!("Source size {} bytes", word(12)))
    } else {
        r.add(format!(
            "Hash-based cache · check source {}",
            flags & 2 != 0
        ))
    }
    Ok(r)
}

fn source(ext: &str, text: String, cancel: &Cancel) -> Result<Report> {
    let (label, grammar) = match ext {
        "py" | "pyi" => ("Python", tree_sitter_python::LANGUAGE),
        "js" | "jsx" | "mjs" | "cjs" => ("JavaScript", tree_sitter_javascript::LANGUAGE),
        "ts" => ("TypeScript", tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
        "tsx" => ("TSX", tree_sitter_typescript::LANGUAGE_TSX),
        "cs" => ("C#", tree_sitter_c_sharp::LANGUAGE),
        "java" => ("Java", tree_sitter_java::LANGUAGE),
        "c" => ("C", tree_sitter_c::LANGUAGE),
        "h" | "cc" | "cpp" | "hpp" | "cxx" => ("C/C++", tree_sitter_cpp::LANGUAGE),
        "rs" => ("Rust", tree_sitter_rust::LANGUAGE),
        "go" => ("Go", tree_sitter_go::LANGUAGE),
        _ => return Err("Unsupported extension".into()),
    };
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&grammar.into())
        .map_err(|e| e.to_string())?;
    let tree = parser.parse(&text, None).ok_or("Unable to parse source.")?;
    let mut r = Report::new(format!("{label} · source outline"));
    if tree.root_node().has_error() {
        r.title.push_str(" · syntax errors, partial results")
    }
    let mut cursor = tree.walk();
    // Iterative traversal bounds stack usage even for deeply nested declarations.
    'walk: loop {
        let n = cursor.node();
        if cancel.is_cancelled() {
            return Err("Closed".into());
        }
        let kind = match n.kind() {
            "function_definition"
            | "function_declaration"
            | "function_item"
            | "generator_function_declaration"
            | "local_function_statement" => "function",
            "class_declaration" | "class_definition" | "class_specifier" => "class",
            "struct_item" | "struct_specifier" | "struct_declaration" => "struct",
            "method_definition" | "method_declaration" | "constructor_declaration" => "method",
            "interface_declaration"
            | "type_spec"
            | "type_alias_declaration"
            | "record_declaration"
            | "trait_item"
            | "enum_item"
            | "enum_declaration" => "type",
            "variable_declarator"
                if n.child_by_field_name("value").is_some_and(|v| {
                    matches!(v.kind(), "arrow_function" | "function_expression")
                }) =>
            {
                "function"
            }
            _ => "",
        };
        if !kind.is_empty() {
            let mut name = n
                .child_by_field_name("name")
                .or_else(|| n.child_by_field_name("declarator"));
            while let Some(next) = name.and_then(|m| m.child_by_field_name("declarator")) {
                name = Some(next)
            }
            if let Some(name) = name {
                let ident = &text[name.byte_range()];
                let pos = n.start_position();
                r.positions.push((pos.row + 1, n.start_byte() - pos.column));
                r.add(format!(
                    "{}   {kind}   {}",
                    n.start_position().row + 1,
                    ident.chars().take(256).collect::<String>()
                ));
                if r.rows.len() > ROW_LIMIT {
                    break;
                }
            }
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break 'walk;
            }
        }
    }
    r.source = Some(text);
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn common_sources() {
        for (ext, code) in [
            ("py", "async def sample():\n    pass"),
            ("js", "const sample = () => 1;"),
            ("tsx", "function sample(){return <p/>}"),
            ("ts", "interface sample {}"),
            ("cs", "class A { void sample() {} }"),
            ("java", "class A { void sample() {} }"),
            ("cpp", "int sample(){return 1;}"),
            ("c", "int *sample(){return 0;}"),
            ("rs", "fn sample() {}"),
            ("go", "package main\nfunc sample() {}\n"),
        ] {
            let r = source(ext, code.into(), &Cancel::new()).unwrap();
            assert!(
                r.rows.iter().any(|s| s.ends_with("sample")),
                "{ext} {:?}",
                r.rows
            );
        }
    }
    #[test]
    fn cache_header() {
        let mut h = [0u8; 16];
        h[..4].copy_from_slice(&[167, 13, 13, 10]);
        assert!(pyc(&h).unwrap().rows[1].contains("3.11"));
        assert!(pyc(&h[..15]).is_err());
        h[4] = 4;
        assert!(pyc(&h).is_err());
        assert!(class(&h, &mut Report::new("")).is_err());
    }
}

#[test]
fn a_jar_lists_its_classes_and_counts_the_broken_ones() {
    use std::io::Write;
    // abstract class A { abstract void run(); }
    let mut class: Vec<u8> = vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52, 0, 7];
    let utf = |c: &mut Vec<u8>, s: &str| { c.extend([1, 0, s.len() as u8]); c.extend(s.as_bytes()); };
    utf(&mut class, "A");
    class.extend([7, 0, 1]);
    utf(&mut class, "java/lang/Object");
    class.extend([7, 0, 3]);
    utf(&mut class, "run");
    utf(&mut class, "()V");
    class.extend([4, 0x20, 0, 2, 0, 4, 0, 0, 0, 0, 0, 1, 4, 0, 0, 5, 0, 6, 0, 0, 0, 0]);
    let path = std::env::temp_dir().join(format!("rm-jar-{}.jar", std::process::id()));
    let mut z = zip::ZipWriter::new(File::create(&path).unwrap());
    for (name, data) in [("A.class", &class[..]), ("Broken.class", b"no class"), ("notes.txt", b"skipped quietly")] {
        z.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(data).unwrap();
    }
    z.finish().unwrap();
    let r = inspect(&path, "jar", None, &Cancel::new());
    let _ = std::fs::remove_file(&path);
    let r = r.unwrap();
    assert!(r.rows.iter().any(|s| s.contains("A.run")), "{:?}", r.rows);
    assert!(r.title.contains("1 classes · 1 unreadable"), "{}", r.title);
}

#[test]
#[ignore = "Requires RM_JAVA_FIXTURES containing Greeting.class and greeting.jar plus the local CLI and CLR fixture"]
fn compiled_language_fixtures() {
    let dir = std::path::PathBuf::from(std::env::var_os("RM_JAVA_FIXTURES").unwrap());
    for (name, ext) in [("Greeting.class", "class"), ("greeting.jar", "jar")] {
        let r = inspect(&dir.join(name), ext, None, &Cancel::new()).unwrap();
        assert!(
            r.rows.iter().any(|s| s.contains("Greeting.welcome")),
            "{:?}",
            r.rows
        );
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let env = Env {
        exe: root.join("build/reverseme"),
        root: root.into(),
        annot: None,
        extra: vec![],
        timeout_secs: 30,
    };
    let dll = root.join("tests/clr_deadlock/bin/Release/net8.0/win-x64/clr_deadlock.dll");
    assert_eq!(managed(&dll), Some(true));
    assert_eq!(managed(&dll.with_extension("exe")), Some(false));
    let r = inspect(&dll, "dll", Some(&env), &Cancel::new()).unwrap();
    assert!(r.rows.iter().any(|s| s.contains("Program::Main")));
}

#[test]
#[ignore = "Set RM_ROUNDTRIP to the artifacts directory from tests/language_roundtrip/run.py"]
fn language_preview_decompiles() {
    let dir = std::path::PathBuf::from(std::env::var_os("RM_ROUNDTRIP").unwrap());
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let env = Env {
        exe: root.join("build/reverseme"),
        root: root.into(),
        annot: None,
        extra: vec![],
        timeout_secs: 30,
    };
    let ctx = egui::Context::default();
    for name in ["Sample.class", "sample.pyc", "managed/Sample.dll"] {
        let mut outline =
            Outline::open(dir.join(name).to_str().unwrap(), Some(env.clone()), &ctx).unwrap();
        outline.decompile("discount".into(), env.clone(), &ctx);
        for _ in 0..500 {
            outline.poll();
            if outline.result.is_some() && !outline.busy() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let report = outline.result.as_ref().unwrap().as_ref().unwrap();
        if name != "sample.pyc" {
            assert!(report.rows.iter().any(|line| line.contains("discount(")))
        }
        let (_, text) = outline.preview.as_ref().unwrap();
        assert!(
            text.contains("return ") && text.contains("a0 - 7"),
            "{name}: {text}"
        );
    }
}
