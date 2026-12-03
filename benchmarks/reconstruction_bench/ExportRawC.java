// Export the raw C and header produced by Ghidra's C/C++ exporter.
import java.io.File;

import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.exporter.CppExporter;

public class ExportRawC extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("Expected the output C path");
        }
        DecompileOptions options = new DecompileOptions();
        options.grabFromProgram(currentProgram);
        CppExporter exporter = new CppExporter(options, true, true, true, true, false, "");
        if (!exporter.export(new File(args[0]), currentProgram, null, monitor)) {
            throw new IllegalStateException("Ghidra's C/C++ exporter failed");
        }
    }
}
