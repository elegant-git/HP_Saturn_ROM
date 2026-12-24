// SPDX-License-Identifier: MIT
// Writes data/typeinfo/saturn_rpl.gdt: the RPL object structures that HP48SetupROM.java adds to a program,
// as a data type archive to open in the Data Type Manager.  Needs the Saturn types (lib/Saturn.jar) installed.
// Headless: analyzeHeadless <proj> <name> -process <any program> -readOnly -scriptPath dev -postScript MakeRplArchive.java <out.gdt>
import java.io.File;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;

public class MakeRplArchive extends GhidraScript {
	DataType st(String n) { return BuiltInDataTypeManager.getDataTypeManager().getDataType(CategoryPath.ROOT, n); }
	@Override
	public void run() throws Exception {
		File f = new File(getScriptArgs()[0]);
		if (f.exists()) f.delete();
		FileDataTypeManager dtm = FileDataTypeManager.createFileArchive(f);
		int tx = dtm.startTransaction("RPL types");
		CategoryPath cp = new CategoryPath("/HP48 RPL");
		Object[][] defs = {
			{ "RPL_bint", "binary integer", new Object[] { "hex5", "value" } },
			{ "RPL_real", "real number", new Object[] { "sreal", "value" } },
			{ "RPL_ereal", "extended real", new Object[] { "sereal", "value" } },
			{ "RPL_complex", "complex number", new Object[] { "sreal", "re", "sreal", "im" } },
			{ "RPL_ecomplex", "extended complex", new Object[] { "sereal", "re", "sereal", "im" } },
			{ "RPL_char", "character", new Object[] { "satchar", "value" } },
			{ "RPL_romptr", "XLIB name: library number and command number", new Object[] { "hex3", "lib", "hex3", "cmd" } },
			{ "RPL_code", "code object header; the machine code follows", new Object[] { "hex5", "length" } },
			{ "RPL_lenhdr", "object with a length field: string, hex string, grob, array, library...", new Object[] { "hex5", "length" } },
			{ "RPL_namehdr", "identifier, local name or tag: name length in characters; the name follows", new Object[] { "hex2", "chars" } },
			{ "RPL_grobhdr", "graphics object header; the bits follow, rows padded to whole bytes", new Object[] { "hex5", "length", "hex5", "height", "hex5", "width" } },
		};
		for (Object[] d : defs) {
			StructureDataType sd = new StructureDataType(cp, (String) d[0], 0, dtm);
			sd.setDescription("RPL " + d[1]);
			sd.add(st("saddr"), 5, "prolog", null);
			Object[] fl = (Object[]) d[2];
			for (int i = 0; i < fl.length; i += 2) sd.add(st((String) fl[i]), (String) fl[i + 1], null);
			dtm.addDataType(sd, DataTypeConflictHandler.REPLACE_HANDLER);
		}
		dtm.endTransaction(tx, true);
		dtm.save();
		dtm.close();
		println("wrote " + f);
	}
}
