// TbNoPdb.java -- truthbench pre-script: turn Ghidra's PDB analyzers off (the benchmark input has no
// debug directory and its PDB is elsewhere; this makes sure no PDB is ever loaded).
// @category ReverseMe
import ghidra.app.script.GhidraScript;
import java.util.Map;

public class TbNoPdb extends GhidraScript {
	@Override
	public void run() throws Exception {
		Map<String, String> opts = getCurrentAnalysisOptionsAndValues(currentProgram);
		for (String k : opts.keySet()) {
			if (k.startsWith("PDB") && !k.contains(".")) {
				setAnalysisOption(currentProgram, k, "false");
				println("TbNoPdb: " + k + " = false");
			}
		}
	}
}
