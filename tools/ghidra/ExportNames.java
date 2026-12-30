// Dump the non-default function/label names of the current program to JSON, for
//   reverseme names <mod> import --from ghidra <project> <program>
// Headless (what the verb runs; -readOnly so the project is never modified):
//   analyzeHeadless <projLocation> <projName> -process <program> -noanalysis -readOnly \
//       -scriptPath <repo>/tools/ghidra -postScript ExportNames.java <out.json>
// Also runnable from the GUI Script Manager (asks for the output file).
//
// Emitted: every primary FUNCTION / LABEL symbol whose source is not DEFAULT
// (DEFAULT = Ghidra's own FUN_/LAB_/DAT_ placeholders). External (import) symbols
// are skipped -- they have no address in the image.
//@category ReverseMe
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolType;

public class ExportNames extends GhidraScript {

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

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File out = (args != null && args.length > 0) ? new File(args[0])
                                                    : askFile("ReverseMe: write names JSON", "Save");
        long base = currentProgram.getImageBase().getOffset();
        String sha = currentProgram.getExecutableSHA256();
        String md5 = currentProgram.getExecutableMD5();
        int n = 0;
        try (Writer w = new OutputStreamWriter(new FileOutputStream(out), StandardCharsets.UTF_8)) {
            w.write("{\"tool\":\"ghidra\",\"ghidra_version\":\"" + esc(getGhidraVersion()) + "\"");
            w.write(",\"program\":\"" + esc(currentProgram.getName()) + "\"");
            w.write(",\"input_file\":\"" + esc(currentProgram.getExecutablePath()) + "\"");
            w.write(String.format(",\"image_base\":\"0x%X\"", base));
            w.write(",\"input_sha256\":\"" + esc(sha == null ? "" : sha.toLowerCase()) + "\"");
            w.write(",\"input_md5\":\"" + esc(md5 == null ? "" : md5.toLowerCase()) + "\"");
            w.write(",\"names\":[\n");
            SymbolIterator it = currentProgram.getSymbolTable().getAllSymbols(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Symbol s = it.next();
                if (s.isExternal() || !s.isPrimary()) continue;
                if (s.getSource() == SourceType.DEFAULT) continue;
                SymbolType t = s.getSymbolType();
                boolean isFn = (t == SymbolType.FUNCTION);
                if (!isFn && t != SymbolType.LABEL) continue;
                if (!s.getAddress().isMemoryAddress()) continue;
                String name = s.getName(true);              // Namespace::name when not global
                StringBuilder r = new StringBuilder();
                r.append(String.format("{\"va\":\"0x%X\"", s.getAddress().getOffset()));
                r.append(",\"name\":\"").append(esc(name)).append("\"");
                r.append(",\"kind\":\"").append(isFn ? "func" : "label").append("\"");
                r.append(",\"user\":").append(s.getSource() == SourceType.USER_DEFINED ? "true" : "false");
                r.append(",\"source\":\"").append(s.getSource().toString()).append("\"");
                if (isFn) {
                    Function f = currentProgram.getFunctionManager().getFunctionAt(s.getAddress());
                    if (f != null) {
                        if (f.getComment() != null && !f.getComment().isEmpty())
                            r.append(",\"comment\":\"").append(esc(f.getComment())).append("\"");
                        if (f.getSignatureSource() != SourceType.DEFAULT)
                            r.append(",\"prototype\":\"").append(esc(f.getPrototypeString(false, false))).append("\"");
                    }
                }
                r.append("}");
                w.write((n++ == 0 ? "" : ",\n") + r);
            }
            w.write("\n]}\n");
        }
        println(String.format("ExportNames: %d name(s) -> %s (base 0x%X, sha256 %s)", n, out.getPath(), base,
                sha == null ? "?" : sha.substring(0, Math.min(16, sha.length()))));
    }
}
