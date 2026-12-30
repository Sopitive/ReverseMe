// TbExport.java -- Ghidra 12 export for the truthbench: each function's C plus Ghidra's own declaration
// of every global and function it references, and the data types they use (types=<header>).
//   script args: out=<jsonl> rvas=<file, one hex rva per line> types=<header> timeout=<s>
// One JSON line per rva: rva name native proto pseudocode decls[{name, ea, kind, decl}] error.
// A listed rva with no function is disassembled and made a function (native=false).
// @category ReverseMe
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;

public class TbExport extends GhidraScript {
	private static String q(String s) {
		if (s == null) return "null";
		StringBuilder b = new StringBuilder("\"");
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			if (c == '"') b.append("\\\"");
			else if (c == '\\') b.append("\\\\");
			else if (c == '\n') b.append("\\n");
			else if (c == '\r') b.append("\\r");
			else if (c == '\t') b.append("\\t");
			else if (c < 0x20 || (c >= 0xD800 && c <= 0xDFFF)) b.append(String.format("\\u%04x", (int) c));
			else b.append(c);
		}
		return b.append('"').toString();
	}

	private Set<DataType> used = new LinkedHashSet<>();

	private String declOf(DataType dt, String name) {
		if (dt == null) return "undefined8 " + name;
		used.add(dt);
		if (dt instanceof Array) {
			Array a = (Array) dt;
			return declOf(a.getDataType(), name + "[" + a.getNumElements() + "]");
		}
		if (dt instanceof Pointer) {
			DataType p = ((Pointer) dt).getDataType();
			if (p == null) return "void *" + name;
			if (p instanceof FunctionDefinition) {
				FunctionDefinition fd = (FunctionDefinition) p;
				used.add(fd.getReturnType());
				StringBuilder b = new StringBuilder(fd.getReturnType().getDisplayName() + " (*" + name + ")(");
				ParameterDefinition[] ps = fd.getArguments();
				for (int i = 0; i < ps.length; i++) {
					used.add(ps[i].getDataType());
					b.append(i > 0 ? ", " : "").append(ps[i].getDataType().getDisplayName());
				}
				if (fd.hasVarArgs()) b.append(ps.length > 0 ? ", ..." : "...");
				else if (ps.length == 0) b.append("void");
				return b.append(")").toString();
			}
			return declOf(p, "*" + name);
		}
		return dt.getDisplayName() + " " + name;
	}

	@Override
	public void run() throws Exception {
		Map<String, String> args = new HashMap<>();
		for (String a : getScriptArgs()) {
			int k = a.indexOf('=');
			if (k > 0) args.put(a.substring(0, k), a.substring(k + 1));
		}
		int timeout = Integer.parseInt(args.getOrDefault("timeout", "120"));
		long base = currentProgram.getImageBase().getOffset();
		List<Long> rvas = new ArrayList<>();
		for (String l : Files.readAllLines(Paths.get(args.get("rvas")))) {
			l = l.trim();
			if (!l.isEmpty() && !l.startsWith("#")) rvas.add(Long.parseLong(l.split("\\s+")[0].replace("0x", ""), 16));
		}
		FunctionManager fm = currentProgram.getFunctionManager();
		Map<Long, Boolean> nativeStart = new HashMap<>();
		for (long r : rvas) {
			Address ea = toAddr(base + r);
			Function f = fm.getFunctionAt(ea);
			nativeStart.put(r, f != null);
			if (f != null) continue;
			if (getInstructionAt(ea) == null) {
				DisassembleCommand dc = new DisassembleCommand(ea, null, true);
				dc.applyTo(currentProgram, monitor);
			}
			Function g = fm.getFunctionContaining(ea);
			if (g != null && !g.getEntryPoint().equals(ea)) {
				AddressSet body = new AddressSet(g.getBody());
				body.delete(new AddressSet(ea, g.getBody().getMaxAddress()));
				if (!body.isEmpty() && body.contains(g.getEntryPoint())) g.setBody(body);
			}
			createFunction(ea, null);
		}
		DecompInterface di = new DecompInterface();
		DecompileOptions opt = new DecompileOptions();
		opt.grabFromProgram(currentProgram);
		di.setOptions(opt);
		di.toggleCCode(true);
		di.toggleSyntaxTree(true);
		di.setSimplificationStyle("decompile");
		di.openProgram(currentProgram);
		SymbolTable st = currentProgram.getSymbolTable();
		Pattern ident = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*(?:::~?[A-Za-z_][A-Za-z0-9_]*)*");
		int nerr = 0;
		try (PrintWriter out = new PrintWriter(new OutputStreamWriter(new FileOutputStream(args.get("out")), "UTF-8"))) {
			for (long r : rvas) {
				Address ea = toAddr(base + r);
				Function f = fm.getFunctionAt(ea);
				StringBuilder b = new StringBuilder("{\"rva\": " + r + ", \"native\": " + nativeStart.get(r));
				String err = null;
				if (f == null) {
					err = "no function at the rva";
				} else {
					b.append(", \"name\": ").append(q(f.getName()));
					DecompileResults res = di.decompileFunction(f, timeout, monitor);
					if (res == null || !res.decompileCompleted() || res.getDecompiledFunction() == null) {
						err = "decompile failed: " + (res == null ? "null" : res.getErrorMessage());
					} else {
						String c = res.getDecompiledFunction().getC();
						b.append(", \"proto\": ").append(q(res.getDecompiledFunction().getSignature()));
						b.append(", \"pseudocode\": ").append(q(c));
						b.append(", \"decls\": [").append(decls(res, f, c, st, fm, ident)).append("]");
					}
				}
				if (err != null) nerr++;
				b.append(", \"error\": ").append(q(err)).append("}");
				out.println(b);
			}
		}
		di.dispose();
		try (Writer w = new OutputStreamWriter(new FileOutputStream(args.get("types")), "UTF-8")) {
			w.write("/* Ghidra data types (DataTypeWriter) */\n");
			List<DataType> list = new ArrayList<>();
			for (DataType dt : used) if (dt != null) list.add(dt);
			new DataTypeWriter(currentProgram.getDataTypeManager(), w).write(list, monitor);
		}
		println("TbExport: " + rvas.size() + " functions (" + nerr + " errors)");
	}

	private String fdecl(Function g, String name) {
		used.add(g.getReturnType());
		for (Parameter p : g.getParameters()) used.add(p.getDataType());
		String s = g.getPrototypeString(false, false);
		return s;
	}

	private String decls(DecompileResults res, Function f, String c, SymbolTable st, FunctionManager fm,
			Pattern ident) {
		StringBuilder b = new StringBuilder();
		Set<String> done = new HashSet<>();
		done.add(f.getName());
		ClangTokenGroup markup = res.getCCodeMarkup();
		if (markup != null) {
			List<ClangNode> toks = new ArrayList<>();
			markup.flatten(toks);
			for (ClangNode t : toks)
				if (t instanceof ClangTypeToken) used.add(((ClangTypeToken) t).getDataType());
		}
		HighFunction hf = res.getHighFunction();
		if (hf != null) {
			for (Iterator<HighSymbol> it = hf.getLocalSymbolMap().getSymbols(); it.hasNext();) {
				HighSymbol hs = it.next();
				used.add(hs.getDataType());
				done.add(hs.getName());
			}
			for (Iterator<HighSymbol> it = hf.getGlobalSymbolMap().getSymbols(); it.hasNext();) {
				HighSymbol hs = it.next();
				String name = hs.getName();
				if (done.contains(name)) continue;
				Address a = hs.getStorage().isMemoryStorage() ? hs.getStorage().getMinAddress() : null;
				Function g = a != null ? fm.getFunctionAt(a) : null;
				String kind = g != null ? "func" : "data";
				String d = g != null ? fdecl(g, name) : declOf(hs.getDataType(), name);
				entry(b, name, a, kind, d);
				done.add(name);
			}
		}
		Matcher m = ident.matcher(c);
		while (m.find()) {
			String name = m.group();
			if (done.contains(name)) continue;
			done.add(name);
			List<Symbol> found = new ArrayList<>(st.getGlobalSymbols(name));
			if (found.isEmpty() && name.contains("::")) {
				List<Symbol> q = ghidra.app.util.NamespaceUtils.getSymbols(name, currentProgram);
				if (q != null) found.addAll(q);
			}
			for (Symbol s : found) {
				Object o = s.getObject();
				if (o instanceof Function) {
					Function g = (Function) o;
					entry(b, name, g.isExternal() ? null : g.getEntryPoint(), g.isExternal() ? "import" : "func", fdecl(g, name));
					break;
				}
				if (s.getAddress().isMemoryAddress()) {
					Data dd = getDataAt(s.getAddress());
					entry(b, name, s.getAddress(), "data", declOf(dd != null ? dd.getDataType() : null, name));
					break;
				}
			}
		}
		return b.toString();
	}

	private void entry(StringBuilder b, String name, Address a, String kind, String decl) {
		if (b.length() > 0) b.append(", ");
		b.append("{\"name\": ").append(q(name)).append(", \"ea\": ").append(a == null ? "null" : Long.toString(a.getOffset()));
		b.append(", \"kind\": ").append(q(kind)).append(", \"decl\": ").append(q(decl)).append("}");
	}
}
