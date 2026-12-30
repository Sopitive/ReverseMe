// RefDecomp.java -- Ghidra REFERENCE exporter for the ReverseMe decompiler benchmark.
//
// Run through tools/ref_ghidra.sh (it owns the project / import / lock handling):
//   bash tools/ref_ghidra.sh --exe bins/reach_tag_test.exe --out ref.ghidra.jsonl \
//        --rvas 0x678780,0x3D1F20 [--rva-file list.txt] [--skip-existing]
//
// Script args (key=value):  out=<jsonl>  rvas=<file, one hex rva per line>  skip=0|1  append=0|1
//                           prep=auto|0|1  timeout=<s per function, default 60>
//
// Emits one JSON object per function, same shape as tools/ref_ida.py, with "tool":"ghidra":
//   rva va name size proto ret_type nparams params pseudocode callees import_calls call_sites
//   strings constants fconstants names ctrl nlvars error [req_rva] [mode]
// Field sources: everything except callees/import_calls/size comes from the decompiler output
// (ClangToken markup + HighFunction pcode), not from regexes over the text:
//   call_sites  = CALL/CALLIND pcode ops of the HighFunction (nargs = inputs-1)
//   strings     = string-literal tokens (resolved through the data at the referenced address)
//   constants   = CONST tokens whose varnode is a constant (signed when printed negative),
//                 minus values that are addresses inside the image; floats -> fconstants
//   names       = FUNCTION/GLOBAL tokens -> address
//   ctrl        = KEYWORD tokens (while count excludes the `while` of do/while)
//
// MODES  (the wrapper decides; "mode" field in each record records which one produced it)
//  analyzed : the program was fully auto-analysed once (persistent project); functions,
//             strings and callee prototypes come from Ghidra's analysis.
//  bare     : the exe was imported with -noanalysis (12 s).  For each requested rva the script
//             recovers the function itself: body = the .pdata RUNTIME_FUNCTION range when the
//             function has one (else flow-following disassembly), direct call / tail-jump
//             targets are created as functions (FUN_xxxxxxxx) with their own .pdata ranges,
//             and C strings / UTF-16 strings referenced from the body are defined so that the
//             decompiler prints literals.  Callee prototypes are NOT known (decompiler infers
//             call-site arguments), globals are DAT_/PTR_, no data types beyond what the
//             decompiler infers.  Created functions/strings are saved into the project, so
//             later runs reuse them.
//  See tools/ref_ghidra.sh for measured timings.
//
// @category ReverseMe

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;

public class RefDecomp extends GhidraScript {

	private long base;
	private Address lo, hi;
	private TreeMap<Long, AddressSet> pdata; // root RUNTIME_FUNCTION begin rva -> body (incl. chained chunks)
	private boolean prep;
	private String version;
	private String mode;

	// ------------------------------------------------------------------ helpers
	private static String q(String s) {
		if (s == null) return "null";
		StringBuilder b = new StringBuilder(s.length() + 2);
		b.append('"');
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			switch (c) {
				case '"': b.append("\\\""); break;
				case '\\': b.append("\\\\"); break;
				case '\n': b.append("\\n"); break;
				case '\r': b.append("\\r"); break;
				case '\t': b.append("\\t"); break;
				default:
					if (c < 0x20 || (c >= 0xD800 && c <= 0xDFFF && !validSurrogate(s, i))) {
						b.append(String.format("\\u%04x", (int) c));
					}
					else {
						b.append(c);
					}
			}
		}
		b.append('"');
		return b.toString();
	}

	private static boolean validSurrogate(String s, int i) {
		char c = s.charAt(i);
		if (Character.isHighSurrogate(c)) return i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1));
		return i > 0 && Character.isHighSurrogate(s.charAt(i - 1));
	}

	private long rva(Address a) {
		return a.getOffset() - base;
	}

	private Address va(long rva) {
		return toAddr(base + rva);
	}

	private boolean inImage(long v) {
		return v >= lo.getOffset() && v <= hi.getOffset();
	}

	private Map<String, String> parseArgs() {
		Map<String, String> m = new HashMap<>();
		for (String a : getScriptArgs()) {
			int e = a.indexOf('=');
			if (e > 0) m.put(a.substring(0, e), a.substring(e + 1));
		}
		return m;
	}

	private static List<Long> readRvas(String path) throws IOException {
		List<Long> out = new ArrayList<>();
		LinkedHashSet<Long> seen = new LinkedHashSet<>();
		for (String line : Files.readAllLines(Paths.get(path))) {
			int h = line.indexOf('#');
			if (h >= 0) line = line.substring(0, h);
			for (String t : line.trim().split("[,\\s]+")) {
				if (t.isEmpty()) continue;
				String x = t.toLowerCase().startsWith("0x") ? t.substring(2) : t;
				seen.add(Long.parseUnsignedLong(x, 16));
			}
		}
		out.addAll(seen);
		return out;
	}

	private static Set<Long> existing(String out) throws IOException {
		Set<Long> have = new HashSet<>();
		Path p = Paths.get(out);
		if (!Files.exists(p)) return have;
		for (String line : Files.readAllLines(p, StandardCharsets.UTF_8)) {
			for (String key : new String[] { "\"rva\": ", "\"req_rva\": " }) {
				int i = line.indexOf(key);
				if (i < 0) continue;
				int j = i + key.length(), k = j;
				while (k < line.length() && Character.isDigit(line.charAt(k))) k++;
				if (k > j) have.add(Long.parseLong(line.substring(j, k)));
			}
		}
		return have;
	}

	// ------------------------------------------------------------------ bare-mode recovery
	private void loadPdata() throws Exception {
		pdata = new TreeMap<>();
		MemoryBlock b = currentProgram.getMemory().getBlock(".pdata");
		if (b == null) return;
		Memory mem = currentProgram.getMemory();
		Address s = b.getStart();
		long n = b.getSize() / 12;
		Map<Long, long[]> ent = new HashMap<>(); // begin -> {end, unwind}
		for (long i = 0; i < n; i++) {
			Address e = s.add(i * 12);
			long beg = mem.getInt(e) & 0xffffffffL;
			long end = mem.getInt(e.add(4)) & 0xffffffffL;
			long uw = mem.getInt(e.add(8)) & 0xffffffffL;
			if (beg == 0 || end <= beg) continue;
			ent.putIfAbsent(beg, new long[] { end, uw });
		}
		for (Map.Entry<Long, long[]> e : ent.entrySet()) {
			long beg = e.getKey(), root = beg, uw = e.getValue()[1];
			for (int depth = 0; depth < 32 && uw != 0; depth++) {
				int fl;
				int cnt;
				try {
					fl = (mem.getByte(va(uw)) & 0xff) >> 3;
					cnt = mem.getByte(va(uw + 2)) & 0xff;
				}
				catch (Exception ex) {
					break;
				}
				if ((fl & 4) == 0) break; // not UNW_FLAG_CHAININFO
				Address pr = va(uw + 4 + 2 * ((cnt + 1) & ~1));
				root = mem.getInt(pr) & 0xffffffffL;
				long[] pe = ent.get(root);
				uw = pe != null ? pe[1] : 0;
			}
			pdata.computeIfAbsent(root, k -> new AddressSet()).add(va(beg), va(e.getValue()[0] - 1));
		}
	}

	private AddressSet pdataBody(long rva) {
		AddressSet s = pdata.get(rva);
		return s == null ? null : new AddressSet(s);
	}

	private void dis(Address a, AddressSetView restrict) {
		if (getInstructionAt(a) != null) return;
		if (restrict != null) {
			DisassembleCommand dc = new DisassembleCommand(new AddressSet(a), restrict, true);
			dc.applyTo(currentProgram, monitor);
		}
		if (getInstructionAt(a) == null) disassemble(a);
	}

	private Function ensureFunction(long rva, boolean withCallees) throws Exception {
		Address a = va(rva);
		Function f = getFunctionAt(a);
		if (f != null && !withCallees) return f;
		AddressSet body = pdataBody(rva);
		dis(a, body); // the PE loader creates .pdata functions WITHOUT instructions
		if (withCallees) {
			// callee + tail-jump targets first, so the body stops at them and calls get FUN_ names
			AddressSetView scan = body != null ? body : null;
			Set<Address> targets = new LinkedHashSet<>();
			if (scan == null && f == null) {
				Function tmp = createFunction(a, null);
				if (tmp != null) scan = tmp.getBody();
			}
			if (scan == null && f != null) scan = f.getBody();
			if (scan != null) {
				InstructionIterator it = currentProgram.getListing().getInstructions(scan, true);
				while (it.hasNext()) {
					Instruction ins = it.next();
					FlowType ft = ins.getFlowType();
					if (!(ft.isCall() || ft.isJump())) continue;
					for (Address t : ins.getFlows()) {
						if (scan.contains(t)) continue;
						if (ft.isJump() && !pdata.containsKey(rva(t))) continue; // jumps: only to real function starts
						targets.add(t);
					}
				}
			}
			for (Address t : targets) {
				if (getFunctionAt(t) != null) continue;
				if (currentProgram.getMemory().getBlock(t) == null) continue;
				AddressSet tb = pdataBody(rva(t));
				if (getInstructionAt(t) == null) {
					dis(t, tb);
				}
				if (tb != null) {
					new CreateFunctionCmd(null, t, tb, SourceType.DEFAULT).applyTo(currentProgram, monitor);
				}
				else {
					createFunction(t, null);
				}
			}
			for (Address t : targets) {
				Function g = getFunctionAt(t);
				zeroPurge(g);
				fixupByPattern(g);
			}
			// tail jumps: make the decompiler emit a call+return instead of inlining the target
			if (scan != null) {
				InstructionIterator it2 = currentProgram.getListing().getInstructions(scan, true);
				while (it2.hasNext()) {
					Instruction ins = it2.next();
					FlowType ft = ins.getFlowType();
					if (!ft.isJump() || ft.isConditional() || ft.isComputed()) continue;
					for (Address t : ins.getFlows()) {
						if (!scan.contains(t) && getFunctionAt(t) != null && ins.getFlowOverride() == FlowOverride.NONE) {
							ins.setFlowOverride(FlowOverride.CALL_RETURN);
						}
					}
				}
			}
			f = getFunctionAt(a);
		}
		if (f == null) {
			if (body != null) {
				new CreateFunctionCmd(null, a, body, SourceType.DEFAULT).applyTo(currentProgram, monitor);
				f = getFunctionAt(a);
			}
			if (f == null) f = createFunction(a, null);
		}
		else if (body != null && !f.getBody().equals(body) && withCallees && f.getSymbol().getSource() == SourceType.DEFAULT) {
			// a tmp flow-created body may have swallowed tail-jump targets: reset to .pdata range
			try {
				f.setBody(body);
			}
			catch (Exception ignored) {
			}
		}
		zeroPurge(f);
		return f;
	}

	/** x64 callees never pop their args; without analysis the purge is "unknown" and the
	 *  decompiler then leaves return-address stores (uStack_28 = 0x14...) in the output. */
	private void zeroPurge(Function g) {
		if (g == null) return;
		try {
			if (!g.isStackPurgeSizeValid() || g.getStackPurgeSize() != 0) g.setStackPurgeSize(0);
		}
		catch (Exception ignored) {
		}
	}

	private static final int[] CHKSTK = { 0x48, 0x83, 0xEC, 0x10, 0x4C, 0x89, 0x14, 0x24, 0x4C, 0x89, 0x5C, 0x24, 0x08, 0x4D, 0x33, 0xDB };

	/** Without analysis nothing is named, so the cspec call-fixups (which match by name) never
	 *  fire; __chkstk then breaks stack tracking of every large-frame function.  Recognise the
	 *  two MSVC helpers that matter by their bytes and install the fixup. */
	private void fixupByPattern(Function g) {
		if (g == null || g.getSymbol().getSource() != SourceType.DEFAULT) return;
		try {
			Memory mem = currentProgram.getMemory();
			Address a = g.getEntryPoint();
			byte[] b = new byte[24];
			if (mem.getBytes(a, b) != b.length) return;
			boolean chk = true;
			for (int i = 0; i < CHKSTK.length; i++) if ((b[i] & 0xff) != CHKSTK[i]) chk = false;
			if (chk) {
				g.setName("__chkstk", SourceType.ANALYSIS);
				g.setCallFixup("alloca_probe");
				return;
			}
			// __security_check_cookie: cmp rcx,[rip+x]; jnz; rol rcx,10h
			// (optionally `bnd jnz`, F2 75)
			int j = (b[7] & 0xff) == 0xF2 ? 8 : 7;
			if ((b[0] & 0xff) == 0x48 && (b[1] & 0xff) == 0x3B && (b[2] & 0xff) == 0x0D && (b[j] & 0xff) == 0x75 &&
				(b[j + 2] & 0xff) == 0x48 && (b[j + 3] & 0xff) == 0xC1 && (b[j + 4] & 0xff) == 0xC1 && (b[j + 5] & 0xff) == 0x10) {
				g.setName("__security_check_cookie", SourceType.ANALYSIS);
				g.setCallFixup("security_check_cookie");
			}
		}
		catch (Exception ignored) {
		}
	}

	/** .pdata root whose body contains rva (rva itself when it is a root). */
	private long pdataRoot(long rva) {
		if (pdata.containsKey(rva)) return rva;
		Address a = va(rva);
		Map.Entry<Long, AddressSet> e = pdata.floorEntry(rva);
		for (int i = 0; e != null && i < 64; i++, e = pdata.lowerEntry(e.getKey())) {
			if (e.getValue().contains(a)) return e.getKey();
		}
		return rva;
	}

	private void defineStrings(Function f) {
		Memory mem = currentProgram.getMemory();
		Listing L = currentProgram.getListing();
		ReferenceManager rm = currentProgram.getReferenceManager();
		InstructionIterator it = L.getInstructions(f.getBody(), true);
		while (it.hasNext()) {
			Instruction ins = it.next();
			List<Address> tos = new ArrayList<>();
			for (Reference r : rm.getReferencesFrom(ins.getAddress())) tos.add(r.getToAddress());
			// rip-relative operands are not always given references without analysis
			for (int i = 0; i < ins.getNumOperands(); i++) {
				for (Object o : ins.getOpObjects(i)) {
					if (o instanceof Address) tos.add((Address) o);
					else if (o instanceof Scalar) {
						long v = ((Scalar) o).getUnsignedValue();
						if (inImage(v)) tos.add(toAddr(v));
					}
				}
			}
			for (Address t : tos) {
				MemoryBlock b = mem.getBlock(t);
				if (b == null || b.isExecute() || !b.isInitialized()) continue;
				Data d = L.getDataAt(t);
				if (d != null && d.isDefined()) continue;
				if (L.getInstructionAt(t) != null) continue;
				try {
					int asc = asciiLen(mem, t), wide = wideLen(mem, t);
					if (asc >= 2) {
						clearListing(t, t.add(asc));
						createAsciiString(t);
					}
					else if (wide >= 2) {
						clearListing(t, t.add(2 * wide + 1));
						createUnicodeString(t);
					}
				}
				catch (Exception ignored) {
				}
			}
		}
	}

	private static boolean printable(int c) {
		return (c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t';
	}

	private int asciiLen(Memory mem, Address a) throws MemoryAccessException {
		for (int i = 0; i < 4096; i++) {
			int c = mem.getByte(a.add(i)) & 0xff;
			if (c == 0) return i;
			if (!printable(c)) return -1;
		}
		return -1;
	}

	private int wideLen(Memory mem, Address a) throws MemoryAccessException {
		for (int i = 0; i < 4096; i++) {
			int c = mem.getShort(a.add(2L * i)) & 0xffff;
			if (c == 0) return i;
			if (!printable(c)) return -1;
		}
		return -1;
	}

	// ------------------------------------------------------------------ export one function
	private String one(DecompInterface di, long req, int timeout) {
		StringBuilder r = new StringBuilder(4096);
		Function f = null;
		String err = null;
		try {
			Address a = va(req);
			if (prep) {
				f = ensureFunction(pdataRoot(req), true);
			}
			else {
				f = getFunctionContaining(a);
				if (f == null) f = ensureFunction(req, false);
			}
			if (f != null && prep) defineStrings(f);
		}
		catch (Exception e) {
			err = "function recovery failed: " + e;
		}
		long frva = f != null ? rva(f.getEntryPoint()) : req;
		r.append("{\"tool\": \"ghidra\", \"tool_version\": ").append(q(version));
		r.append(", \"mode\": ").append(q(mode));
		r.append(", \"rva\": ").append(frva);
		if (frva != req) r.append(", \"req_rva\": ").append(req);
		r.append(", \"va\": ").append(base + frva);
		r.append(", \"name\": ").append(q(f != null ? f.getName() : ""));
		if (f == null) {
			r.append(", \"error\": ").append(q(err != null ? err : "no function at rva")).append("}");
			return r.toString();
		}
		r.append(", \"size\": ").append(f.getBody().getNumAddresses());

		// ---- callees / import calls from the instructions
		TreeSet<Long> callees = new TreeSet<>(), imports = new TreeSet<>();
		ReferenceManager rm = currentProgram.getReferenceManager();
		InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
		while (it.hasNext()) {
			Instruction ins = it.next();
			FlowType ft = ins.getFlowType();
			if (ft.isCall()) {
				for (Address t : ins.getFlows()) callees.add(rva(t));
			}
			else if (ft.isJump()) {
				for (Address t : ins.getFlows()) {
					if (f.getBody().contains(t)) continue;
					Function g = getFunctionAt(t);
					if (g != null) callees.add(rva(t));
				}
			}
			if (ft.isCall() || ft.isJump()) {
				if (ft.isComputed()) {
					for (Reference ref : rm.getReferencesFrom(ins.getAddress())) {
						Address t = ref.getToAddress();
						if (!t.isMemoryAddress()) continue;
						boolean ext = false;
						for (Reference r2 : rm.getReferencesFrom(t)) if (r2.isExternalReference()) ext = true;
						Symbol s = getSymbolAt(t);
						if (s != null && s.isExternal()) ext = true;
						if (ext) imports.add(rva(t));
					}
				}
			}
		}
		r.append(", \"callees\": ").append(longs(callees));
		r.append(", \"import_calls\": ").append(longs(imports));

		DecompileResults res = di.decompileFunction(f, timeout, monitor);
		if (res == null || !res.decompileCompleted() || res.getDecompiledFunction() == null) {
			String m = res == null ? "null result" : res.getErrorMessage();
			r.append(", \"error\": ").append(q("decompile failed: " + (m == null ? "" : m.trim()))).append("}");
			return r.toString();
		}
		DecompiledFunction df = res.getDecompiledFunction();
		HighFunction hf = res.getHighFunction();
		r.append(", \"proto\": ").append(q(df.getSignature().replaceAll(";\\s*$", "")));
		FunctionPrototype fp = hf.getFunctionPrototype();
		r.append(", \"ret_type\": ").append(q(fp.getReturnType() != null ? fp.getReturnType().getDisplayName() : ""));
		int np = fp.getNumParams();
		r.append(", \"nparams\": ").append(np).append(", \"params\": [");
		for (int i = 0; i < np; i++) {
			HighSymbol p = fp.getParam(i);
			if (i > 0) r.append(", ");
			r.append("{\"name\": ").append(q(p.getName())).append(", \"type\": ")
					.append(q(p.getDataType() != null ? p.getDataType().getDisplayName() : "")).append("}");
		}
		r.append("]");
		r.append(", \"pseudocode\": ").append(q(df.getC()));

		// ---- call sites from pcode
		List<long[]> sites = new ArrayList<>();
		Iterator<PcodeOpAST> ops = hf.getPcodeOps();
		while (ops.hasNext()) {
			PcodeOpAST op = ops.next();
			int oc = op.getOpcode();
			if (oc != PcodeOp.CALL && oc != PcodeOp.CALLIND) continue;
			long tgt = Long.MIN_VALUE;
			if (oc == PcodeOp.CALL) {
				Address t = op.getInput(0).getAddress();
				if (t.isMemoryAddress()) tgt = rva(t);
			}
			Address sa = op.getSeqnum().getTarget();
			sites.add(new long[] { sa != null ? rva(sa) : Long.MIN_VALUE, tgt, op.getNumInputs() - 1, op.getSeqnum().getTime() });
		}
		sites.sort((x, y) -> x[0] != y[0] ? Long.compare(x[0], y[0]) : Long.compare(x[3], y[3]));
		r.append(", \"call_sites\": [");
		for (int i = 0; i < sites.size(); i++) {
			long[] s = sites.get(i);
			if (i > 0) r.append(", ");
			r.append("{\"site_rva\": ").append(s[0] == Long.MIN_VALUE ? "null" : Long.toString(s[0]))
					.append(", \"target_rva\": ").append(s[1] == Long.MIN_VALUE ? "null" : Long.toString(s[1]))
					.append(", \"nargs\": ").append(s[2]).append("}");
		}
		r.append("]");

		// ---- token walk: strings, constants, names, control keywords
		List<ClangNode> toks = new ArrayList<>();
		res.getCCodeMarkup().flatten(toks);
		LinkedHashSet<String> strings = new LinkedHashSet<>();
		TreeSet<Long> consts = new TreeSet<>();
		TreeSet<Double> fconsts = new TreeSet<>();
		LinkedHashMap<String, Long> names = new LinkedHashMap<>();
		Map<String, Integer> ctrl = new LinkedHashMap<>();
		for (String k : new String[] { "if", "while", "do", "for", "switch", "goto", "return", "break", "continue" }) ctrl.put(k, 0);
		Listing L = currentProgram.getListing();
		boolean inBody = false;
		for (ClangNode n : toks) {
			if (!(n instanceof ClangToken)) continue;
			ClangToken t = (ClangToken) n;
			String txt = t.getText();
			if (txt == null || txt.isEmpty()) continue;
			if (!inBody) {
				if (txt.equals("{")) inBody = true; // skip the signature
				continue;
			}
			int st = t.getSyntaxType();
			if (st == ClangToken.KEYWORD_COLOR && ctrl.containsKey(txt)) {
				ctrl.put(txt, ctrl.get(txt) + 1);
			}
			else if (st == ClangToken.CONST_COLOR) {
				Varnode v = t.getVarnode();
				boolean isStr = txt.startsWith("\"") || txt.startsWith("u\"") || txt.startsWith("L\"") || txt.startsWith("u8\"") || txt.startsWith("U\"");
				if (isStr) {
					String val = null;
					if (v != null && v.isConstant() && inImage(v.getOffset())) {
						Data d = L.getDataContaining(toAddr(v.getOffset()));
						if (d != null && d.getValue() instanceof String) val = (String) d.getValue();
					}
					if (val == null) val = unquote(txt);
					strings.add(val);
					continue;
				}
				if (txt.startsWith("'")) {
					if (v != null && v.isConstant()) consts.add(v.getOffset());
					continue;
				}
				Double fl = floatLit(txt);
				if (fl != null) {
					fconsts.add(fl);
					continue;
				}
				Long val = intLit(txt);
				if (val == null && v != null && v.isConstant()) val = v.getOffset();
				if (val != null && !(val >= 0 && inImage(val))) consts.add(val);
			}
			else if (st == ClangToken.FUNCTION_COLOR) {
				Address ad = null;
				PcodeOp op = t.getPcodeOp();
				if (op != null && op.getOpcode() == PcodeOp.CALL) ad = op.getInput(0).getAddress();
				if (ad == null || !ad.isMemoryAddress()) {
					List<Function> fs = getGlobalFunctions(txt);
					if (fs != null && fs.size() == 1) ad = fs.get(0).getEntryPoint();
				}
				if (ad != null && ad.isMemoryAddress()) names.put(txt, rva(ad));
			}
			else if (st == ClangToken.GLOBAL_COLOR) {
				Address ad = null;
				HighVariable hv = t.getHighVariable();
				if (hv instanceof HighGlobal && hv.getSymbol() != null) {
					ad = hv.getSymbol().getStorage().getMinAddress();
				}
				if (ad == null) {
					Varnode v = t.getVarnode();
					if (v != null && v.getAddress().isMemoryAddress()) ad = v.getAddress();
					else if (v != null && v.isConstant() && inImage(v.getOffset())) ad = toAddr(v.getOffset());
				}
				if (ad == null) {
					List<Symbol> ss = currentProgram.getSymbolTable().getGlobalSymbols(txt);
					if (ss.size() == 1) ad = ss.get(0).getAddress();
				}
				if (ad != null && ad.isMemoryAddress()) names.put(txt, rva(ad));
			}
		}
		ctrl.put("while", Math.max(0, ctrl.get("while") - ctrl.get("do")));
		r.append(", \"strings\": [");
		int i = 0;
		for (String s : strings) r.append(i++ > 0 ? ", " : "").append(q(s));
		r.append("], \"constants\": ").append(longsSigned(consts));
		r.append(", \"fconstants\": [");
		i = 0;
		for (Double d : fconsts) r.append(i++ > 0 ? ", " : "").append(d.isNaN() || d.isInfinite() ? "null" : d.toString());
		r.append("], \"names\": {");
		i = 0;
		for (Map.Entry<String, Long> e : names.entrySet()) r.append(i++ > 0 ? ", " : "").append(q(e.getKey())).append(": ").append(e.getValue());
		r.append("}, \"ctrl\": {");
		i = 0;
		for (Map.Entry<String, Integer> e : ctrl.entrySet()) r.append(i++ > 0 ? ", " : "").append(q(e.getKey())).append(": ").append(e.getValue());
		r.append("}");
		int nl = 0;
		Iterator<HighSymbol> syms = hf.getLocalSymbolMap().getSymbols();
		while (syms.hasNext()) {
			syms.next();
			nl++;
		}
		r.append(", \"nlvars\": ").append(nl);
		r.append(", \"error\": ").append(err == null ? "null" : q(err)).append("}");
		return r.toString();
	}

	private static String unquote(String s) {
		int a = s.indexOf('"'), b = s.lastIndexOf('"');
		if (a < 0 || b <= a) return s;
		String x = s.substring(a + 1, b);
		StringBuilder o = new StringBuilder();
		for (int i = 0; i < x.length(); i++) {
			char c = x.charAt(i);
			if (c == '\\' && i + 1 < x.length()) {
				char d = x.charAt(++i);
				switch (d) {
					case 'n': o.append('\n'); break;
					case 'r': o.append('\r'); break;
					case 't': o.append('\t'); break;
					case '0': o.append('\0'); break;
					default: o.append(d);
				}
			}
			else o.append(c);
		}
		return o.toString();
	}

	private static Long intLit(String s) {
		String x = s.replaceAll("[uUlL]+$", "");
		boolean neg = x.startsWith("-");
		if (neg) x = x.substring(1);
		try {
			long v = x.toLowerCase().startsWith("0x") ? Long.parseUnsignedLong(x.substring(2), 16) : Long.parseUnsignedLong(x);
			return neg ? -v : v;
		}
		catch (NumberFormatException e) {
			return null;
		}
	}

	private static Double floatLit(String s) {
		if (s.toLowerCase().startsWith("0x")) return null;
		if (!(s.contains(".") || s.contains("e") || s.contains("E"))) return null;
		try {
			return Double.parseDouble(s.replaceAll("[fF]$", ""));
		}
		catch (NumberFormatException e) {
			return null;
		}
	}

	private static String longs(Collection<Long> c) {
		StringBuilder b = new StringBuilder("[");
		int i = 0;
		for (Long l : c) b.append(i++ > 0 ? ", " : "").append(l);
		return b.append("]").toString();
	}

	private static String longsSigned(TreeSet<Long> c) {
		return longs(c);
	}

	// ------------------------------------------------------------------ main
	@Override
	protected void run() throws Exception {
		Map<String, String> a = parseArgs();
		String out = a.get("out");
		String rvaFile = a.get("rvas");
		if (out == null || rvaFile == null) {
			printerr("RefDecomp: need out=<jsonl> rvas=<file>");
			return;
		}
		boolean skip = "1".equals(a.get("skip"));
		boolean append = skip || "1".equals(a.get("append"));
		int timeout = Integer.parseInt(a.getOrDefault("timeout", "60"));
		base = currentProgram.getImageBase().getOffset();
		lo = currentProgram.getMinAddress();
		hi = currentProgram.getMaxAddress();
		String p = a.getOrDefault("prep", "auto");
		boolean analyzed = currentProgram.getFunctionManager().getFunctionCount() > 1000;
		prep = p.equals("1") || (p.equals("auto") && !analyzed);
		mode = prep ? "bare" : "analyzed";
		version = "Ghidra " + Application.getApplicationVersion();
		loadPdata();

		List<Long> rvas = readRvas(rvaFile);
		if (skip) {
			Set<Long> have = existing(out);
			rvas.removeIf(have::contains);
		}
		println("RefDecomp: " + rvas.size() + " functions, mode=" + mode + ", pdata=" + pdata.size());
		if (rvas.isEmpty()) return;

		DecompInterface di = new DecompInterface();
		DecompileOptions opts = new DecompileOptions();
		opts.grabFromProgram(currentProgram);
		di.setOptions(opts);
		di.toggleCCode(true);
		di.toggleSyntaxTree(true);
		di.setSimplificationStyle("decompile");
		if (!di.openProgram(currentProgram)) {
			printerr("RefDecomp: decompiler failed to open program: " + di.getLastMessage());
			return;
		}
		long t0 = System.nanoTime();
		int n = 0, fails = 0;
		try (FileOutputStream fos = new FileOutputStream(out, append);
				Writer w = new BufferedWriter(new OutputStreamWriter(fos, StandardCharsets.UTF_8))) {
			for (long r : rvas) {
				if (monitor.isCancelled()) break;
				String line;
				try {
					line = one(di, r, timeout);
				}
				catch (Exception e) {
					line = "{\"tool\": \"ghidra\", \"tool_version\": " + q(version) + ", \"mode\": " + q(mode) +
						", \"rva\": " + r + ", \"va\": " + (base + r) + ", \"name\": \"\", \"error\": " +
						q("exporter exception: " + e) + "}";
				}
				if (!line.contains("\"error\": null")) fails++;
				w.write(line);
				w.write("\n");
				w.flush();
				n++;
			}
		}
		finally {
			di.dispose();
		}
		double dt = (System.nanoTime() - t0) / 1e9;
		println(String.format("RefDecomp: %d functions (%d errors) in %.1fs (%.2f fn/s) -> %s", n, fails, dt, n / Math.max(dt, 1e-9), out));
	}
}
