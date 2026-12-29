// ReverseMe exporter for Ghidra: everything in the program, as one `rm-import-v1` JSON file.
//
//   GUI:       Window > Script Manager > (new script directory pointing at the folder with this file)
//              > ghidra_export.java > Run.  It asks where to write the JSON.
//   headless:  analyzeHeadless <projDir> <project> -process <program> -noanalysis -readOnly \
//                  -scriptPath <dir with this file> -postScript ghidra_export.java <out.json> [names,types,protos,locals,comments,funcs,bookmarks]
//              (what `reverseme import <module> --from ghidra <project> <program>` runs)
//
// Then:  reverseme import <module> --from file <out.json>
// Written against Ghidra 12.x. Format: `reverseme docs import` (docs/IMPORT.md in a release).
//@category ReverseMe
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;

public class ghidra_export extends GhidraScript {
    private Writer w;
    private long base;
    private final List<String> notes = new ArrayList<>();

    private static String esc(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        return b.toString();
    }
    private static String q(String s) { return "\"" + esc(s) + "\""; }
    private String rva(Address a) { return String.format("\"0x%X\"", a.getOffset() - base); }
    private static String num(long v) { return Long.toString(v); }
    private static String bool(boolean b) { return b ? "true" : "false"; }
    private boolean inImage(Address a) { return a.isMemoryAddress() && a.getOffset() >= base; }

    private boolean want(Set<String> only, String... words) {
        if (only.isEmpty()) return true;
        for (String s : words) if (only.contains(s)) return true;
        return false;
    }

    // ---- names --------------------------------------------------------------
    private int names() throws Exception {
        int n = 0;
        w.write(",\"names\":[\n");
        SymbolIterator it = currentProgram.getSymbolTable().getAllSymbols(true);
        Listing l = currentProgram.getListing();
        while (it.hasNext() && !monitor.isCancelled()) {
            Symbol s = it.next();
            if (s.isExternal() || !s.isPrimary() || s.getSource() == SourceType.DEFAULT) continue;
            SymbolType t = s.getSymbolType();
            boolean fn = t == SymbolType.FUNCTION;
            if (!fn && t != SymbolType.LABEL) continue;
            Address a = s.getAddress();
            if (!inImage(a)) continue;
            String kind = fn ? "function" : (l.getDefinedDataAt(a) != null ? "data" : "label");
            w.write((n++ == 0 ? "" : ",\n") + "{\"rva\":" + rva(a) + ",\"name\":" + q(s.getName(true)) + ",\"kind\":\"" + kind
                    + "\",\"user\":" + bool(s.getSource() == SourceType.USER_DEFINED) + ",\"source\":\"" + s.getSource() + "\"}");
        }
        w.write("\n]");
        return n;
    }

    // ---- type strings -------------------------------------------------------
    private String typeName(DataType dt) { return dt == null ? "" : dt.getDisplayName(); }

    private String dimsOf(DataType dt, List<Integer> dims, DataType[] elem) {
        while (dt instanceof Array) { Array a = (Array) dt; dims.add(a.getNumElements()); dt = a.getDataType(); }
        elem[0] = dt;
        return typeName(dt);
    }

    private String dimsJson(List<Integer> dims) {
        if (dims.isEmpty()) return "";
        StringBuilder b = new StringBuilder(",\"dims\":[");
        for (int i = 0; i < dims.size(); i++) b.append(i == 0 ? "" : ",").append(dims.get(i));
        return b.append("]").toString();
    }

    // ---- functions ----------------------------------------------------------
    private String loc(VariableStorage st) {
        if (st == null || st.isUnassignedStorage()) return "";
        if (st.isStackStorage()) return ",\"location\":{\"kind\":\"stack\",\"offset\":" + st.getStackOffset() + "}";
        if (st.isRegisterStorage()) return ",\"location\":{\"kind\":\"reg\",\"reg\":" + q(st.getRegister().getName()) + "}";
        return ",\"location\":{\"kind\":\"other\"}";
    }

    private int functions(boolean protos, boolean locals) throws Exception {
        int n = 0;
        w.write(",\"functions\":[\n");
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Function f = it.next();
            if (f.isExternal() || !inImage(f.getEntryPoint())) continue;
            StringBuilder r = new StringBuilder();
            Address e = f.getBody().getMaxAddress();
            r.append("{\"start\":").append(rva(f.getEntryPoint())).append(",\"end\":").append(String.format("\"0x%X\"", e.getOffset() + 1 - base));
            Symbol s = f.getSymbol();
            if (s != null && s.getSource() != SourceType.DEFAULT) {
                r.append(",\"name\":").append(q(s.getName(true))).append(",\"user_name\":").append(bool(s.getSource() == SourceType.USER_DEFINED));
            }
            if (f.isThunk()) r.append(",\"thunk\":true");
            if (f.hasNoReturn()) r.append(",\"noreturn\":true");
            String plate = f.getComment();
            if (plate != null && !plate.isEmpty()) r.append(",\"comment\":").append(q(plate));
            if (protos && f.getSignatureSource() != SourceType.DEFAULT) {
                r.append(",\"user_proto\":").append(bool(f.getSignatureSource() == SourceType.USER_DEFINED));
                r.append(",\"prototype\":").append(q(f.getPrototypeString(false, false)));
                String cc = f.getCallingConventionName();
                if (cc != null && !cc.startsWith("unknown")) r.append(",\"cc\":").append(q(cc));
                r.append(",\"ret\":").append(q(typeName(f.getReturnType())));
                if (f.hasVarArgs()) r.append(",\"variadic\":true");
                if (f.hasCustomVariableStorage()) r.append(",\"usercall\":true");
                r.append(",\"params\":[");
                Parameter[] ps = f.getParameters();
                for (int i = 0; i < ps.length; i++) {
                    r.append(i == 0 ? "" : ",").append("{\"name\":").append(q(ps[i].getSource() == SourceType.DEFAULT ? "" : ps[i].getName()))
                     .append(",\"type\":").append(q(typeName(ps[i].getDataType()))).append(loc(ps[i].getVariableStorage())).append("}");
                }
                r.append("]");
            }
            if (locals) {
                StringBuilder lv = new StringBuilder(); int k = 0;
                for (Variable v : f.getLocalVariables()) {
                    if (v.getSource() == SourceType.DEFAULT) continue;
                    lv.append(k++ == 0 ? "" : ",").append("{\"name\":").append(q(v.getName())).append(",\"type\":").append(q(typeName(v.getDataType())))
                      .append(loc(v.getVariableStorage())).append(",\"source\":\"").append(v.getSource()).append("\"");
                    if (v.getComment() != null && !v.getComment().isEmpty()) lv.append(",\"comment\":").append(q(v.getComment()));
                    lv.append("}");
                }
                if (k > 0) r.append(",\"locals\":[").append(lv).append("]");
            }
            r.append("}");
            w.write((n++ == 0 ? "" : ",\n") + r);
        }
        w.write("\n]");
        return n;
    }

    // ---- types --------------------------------------------------------------
    private int types() throws Exception {
        StringBuilder st = new StringBuilder(), td = new StringBuilder(), en = new StringBuilder(), fp = new StringBuilder();
        int ns = 0, nt = 0, ne = 0, nf = 0;
        Iterator<DataType> it = currentProgram.getDataTypeManager().getAllDataTypes();
        while (it.hasNext() && !monitor.isCancelled()) {
            DataType dt = it.next();
            if (dt instanceof BuiltInDataType || dt instanceof Pointer || dt instanceof Array || dt instanceof BitFieldDataType) continue;
            SourceArchive sa = dt.getSourceArchive();
            if (sa != null && sa.getArchiveType() == ArchiveType.BUILT_IN) continue;
            String name = dt.getName();
            if (dt instanceof Structure || dt instanceof Union) {
                Composite c = (Composite) dt;
                if (c.isNotYetDefined()) continue;
                StringBuilder m = new StringBuilder(); int k = 0;
                for (DataTypeComponent dc : c.getDefinedComponents()) {
                    DataType mt = dc.getDataType();
                    String fname = dc.getFieldName() == null ? "" : dc.getFieldName();
                    m.append(k++ == 0 ? "" : ",").append("{\"name\":").append(q(fname)).append(",\"offset\":").append(dc.getOffset());
                    if (mt instanceof BitFieldDataType) {
                        BitFieldDataType bf = (BitFieldDataType) mt;
                        m.append(",\"type\":").append(q(typeName(bf.getBaseDataType()))).append(",\"size\":").append(bf.getBaseTypeSize())
                         .append(",\"bitfield\":{\"bit_offset\":").append(bf.getBitOffset()).append(",\"bit_size\":").append(bf.getBitSize()).append("}");
                    } else {
                        List<Integer> dims = new ArrayList<>(); DataType[] el = new DataType[1];
                        String ts = dimsOf(mt, dims, el);
                        m.append(",\"type\":").append(q(ts)).append(",\"size\":").append(dc.getLength()).append(dimsJson(dims));
                    }
                    if (dc.getComment() != null && !dc.getComment().isEmpty()) m.append(",\"comment\":").append(q(dc.getComment()));
                    m.append("}");
                }
                st.append(ns++ == 0 ? "" : ",\n").append("{\"name\":").append(q(name)).append(",\"union\":").append(bool(dt instanceof Union))
                  .append(",\"size\":").append(c.getLength()).append(",\"members\":[").append(m).append("]");
                if (dt.getDescription() != null && !dt.getDescription().isEmpty()) st.append(",\"comment\":").append(q(dt.getDescription()));
                st.append("}");
            } else if (dt instanceof ghidra.program.model.data.Enum) {
                ghidra.program.model.data.Enum e = (ghidra.program.model.data.Enum) dt;
                StringBuilder m = new StringBuilder(); int k = 0;
                for (String vn : e.getNames()) m.append(k++ == 0 ? "" : ",").append("{\"name\":").append(q(vn)).append(",\"value\":").append(e.getValue(vn)).append("}");
                en.append(ne++ == 0 ? "" : ",\n").append("{\"name\":").append(q(name)).append(",\"width\":").append(e.getLength()).append(",\"members\":[").append(m).append("]}");
            } else if (dt instanceof TypeDef) {
                DataType base2 = ((TypeDef) dt).getBaseDataType();
                List<Integer> dims = new ArrayList<>(); DataType[] el = new DataType[1];
                String ts = typeName(((TypeDef) dt).getDataType());
                boolean fpt = base2 instanceof Pointer && ((Pointer) base2).getDataType() instanceof FunctionDefinition;
                td.append(nt++ == 0 ? "" : ",\n").append("{\"name\":").append(q(name)).append(",\"type\":").append(q(ts)).append(",\"size\":").append(dt.getLength())
                  .append(fpt ? ",\"funcptr\":true" : "").append("}");
            } else if (dt instanceof FunctionDefinition) {
                FunctionDefinition fd = (FunctionDefinition) dt;
                StringBuilder ps = new StringBuilder(); int k = 0;
                for (ParameterDefinition p : fd.getArguments()) ps.append(k++ == 0 ? "" : ",").append("{\"name\":").append(q(p.getName())).append(",\"type\":").append(q(typeName(p.getDataType()))).append("}");
                fp.append(nf++ == 0 ? "" : ",\n").append("{\"name\":").append(q(name)).append(",\"type\":").append(q(fd.getPrototypeString())).append(",\"ret\":").append(q(typeName(fd.getReturnType())))
                  .append(",\"params\":[").append(ps).append("]}");
            }
        }
        w.write(",\"types\":{\"structs\":[\n" + st + "\n],\"typedefs\":[\n" + td + "\n],\"enums\":[\n" + en + "\n],\"funcptrs\":[\n" + fp + "\n],\"forward\":[]}");
        return ns;
    }

    // ---- typed data ---------------------------------------------------------
    private int globals() throws Exception {
        int n = 0;
        w.write(",\"globals\":[\n");
        DataIterator it = currentProgram.getListing().getDefinedData(true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Data d = it.next();
            DataType dt = d.getDataType();
            DataType core = dt;
            while (core instanceof Array) core = ((Array) core).getDataType();
            if (core instanceof TypeDef) core = ((TypeDef) core).getBaseDataType();
            boolean interesting = core instanceof Composite || core instanceof ghidra.program.model.data.Enum
                    || (core instanceof Pointer && ((Pointer) core).getDataType() != null && !(((Pointer) core).getDataType() instanceof BuiltInDataType));
            if (!interesting || !inImage(d.getAddress())) continue;
            // Ghidra does not say who applied a data type: keep data the user labelled (analysis applies
            // thousands of pointer / RTTI types to unlabelled data)
            Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(d.getAddress());
            if (s == null || s.getSource() != SourceType.USER_DEFINED) continue;
            List<Integer> dims = new ArrayList<>(); DataType[] el = new DataType[1];
            String ts = dimsOf(dt, dims, el);
            w.write((n++ == 0 ? "" : ",\n") + "{\"rva\":" + rva(d.getAddress()) + ",\"type\":" + q(ts) + ",\"size\":" + d.getLength() + dimsJson(dims)
                    + (s != null && s.getSource() != SourceType.DEFAULT ? ",\"name\":" + q(s.getName(true)) : "") + "}");
        }
        w.write("\n]");
        return n;
    }

    // ---- comments -----------------------------------------------------------
    @SuppressWarnings("removal")   // the int comment types: present from Ghidra 9 to 12 (CommentType enum arrives in 12)
    private int comments() throws Exception {
        int n = 0;
        w.write(",\"comments\":[\n");
        Listing l = currentProgram.getListing();
        AddressIterator it = l.getCommentAddressIterator(currentProgram.getMemory(), true);
        int[] types = { CodeUnit.EOL_COMMENT, CodeUnit.PRE_COMMENT, CodeUnit.POST_COMMENT, CodeUnit.PLATE_COMMENT, CodeUnit.REPEATABLE_COMMENT };
        String[] kinds = { "eol", "anterior", "posterior", "plate", "repeatable" };
        while (it.hasNext() && !monitor.isCancelled()) {
            Address a = it.next();
            if (!inImage(a)) continue;
            for (int i = 0; i < types.length; i++) {
                String c = l.getComment(types[i], a);
                if (c == null || c.isEmpty()) continue;
                w.write((n++ == 0 ? "" : ",\n") + "{\"rva\":" + rva(a) + ",\"text\":" + q(c) + ",\"kind\":\"" + kinds[i] + "\"}");
            }
        }
        w.write("\n]");
        return n;
    }

    private int bookmarks() throws Exception {
        int n = 0;
        w.write(",\"bookmarks\":[\n");
        Iterator<Bookmark> it = currentProgram.getBookmarkManager().getBookmarksIterator();
        while (it.hasNext() && !monitor.isCancelled()) {
            Bookmark b = it.next();
            if (!BookmarkType.NOTE.equals(b.getTypeString())) continue;   // Analysis / Info / Warning / Error are tool-generated
            if (!inImage(b.getAddress())) continue;
            w.write((n++ == 0 ? "" : ",\n") + "{\"rva\":" + rva(b.getAddress()) + ",\"description\":" + q(b.getComment()) + ",\"category\":" + q(b.getCategory()) + "}");
        }
        w.write("\n]");
        return n;
    }

    private void segments() throws Exception {
        w.write(",\"segments\":[\n");
        int n = 0;
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            if (!b.getStart().isMemoryAddress()) continue;
            w.write((n++ == 0 ? "" : ",\n") + "{\"name\":" + q(b.getName()) + ",\"start\":" + rva(b.getStart()) + ",\"end\":" + String.format("\"0x%X\"", b.getEnd().getOffset() + 1 - base)
                    + ",\"perm\":\"" + (b.isRead() ? "r" : "-") + (b.isWrite() ? "w" : "-") + (b.isExecute() ? "x" : "-") + "\"}");
        }
        w.write("\n]");
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File out = (args != null && args.length > 0) ? new File(args[0]) : askFile("ReverseMe: write the rm-import-v1 JSON", "Save");
        Set<String> only = new HashSet<>();
        if (args != null && args.length > 1) for (String s : args[1].split(",")) if (!s.trim().isEmpty()) only.add(s.trim());
        base = currentProgram.getImageBase().getOffset();
        String sha = currentProgram.getExecutableSHA256();
        String md5 = currentProgram.getExecutableMD5();
        long t0 = System.currentTimeMillis();
        int nn = 0, nf = 0, nt = 0, ng = 0, nc = 0, nb = 0;
        List<String> parts = new ArrayList<>();
        try (Writer ww = new OutputStreamWriter(new FileOutputStream(out), StandardCharsets.UTF_8)) {
            w = ww;
            w.write("{\"format\":\"rm-import-v1\",\"tool\":\"ghidra\",\"tool_version\":" + q(getGhidraVersion()));
            w.write(",\"database\":" + q(currentProgram.getName()) + ",\"module\":" + q(new File(currentProgram.getExecutablePath() == null ? currentProgram.getName() : currentProgram.getExecutablePath()).getName()));
            w.write(",\"input_file\":" + q(currentProgram.getExecutablePath()));
            w.write(String.format(",\"image_base\":\"0x%X\"", base));
            w.write(",\"input_sha256\":" + q(sha == null ? "" : sha.toLowerCase()) + ",\"input_md5\":" + q(md5 == null ? "" : md5.toLowerCase()));
            StringBuilder pj = new StringBuilder();
            boolean fnPart = want(only, "funcs", "protos", "locals");
            if (want(only, "names")) { nn = names(); pj.append("\"names\","); }
            if (fnPart) { nf = functions(want(only, "protos"), want(only, "locals")); pj.append("\"funcs\",").append(want(only, "protos") ? "\"protos\"," : "").append(want(only, "locals") ? "\"locals\"," : ""); }
            if (want(only, "types")) { nt = types(); pj.append("\"types\","); }
            if (want(only, "protos", "globals")) { ng = globals(); pj.append("\"globals\","); }
            if (want(only, "comments")) { nc = comments(); pj.append("\"comments\","); }
            if (want(only, "bookmarks")) { nb = bookmarks(); pj.append("\"bookmarks\","); }
            segments(); pj.append("\"segments\"");
            w.write(",\"parts\":[" + pj + "]");
            StringBuilder nt2 = new StringBuilder();
            for (int i = 0; i < notes.size(); i++) nt2.append(i == 0 ? "" : ",").append(q(notes.get(i)));
            w.write(",\"notes\":[" + nt2 + "],\"export_seconds\":" + (System.currentTimeMillis() - t0) / 1000.0 + "}\n");
        }
        println(String.format("ghidra_export: %d name(s), %d function(s), %d struct(s), %d typed global(s), %d comment(s), %d bookmark(s) -> %s (base 0x%X, sha256 %s)",
                nn, nf, nt, ng, nc, nb, out.getPath(), base, sha == null ? "?" : sha.substring(0, Math.min(16, sha.length()))));
    }
}
