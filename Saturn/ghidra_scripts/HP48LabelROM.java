// Adds more names for HP48GX ROM entry points and tags the ones HP supported.
//
// Names: from HP's entry list as shipped with Jazz (hpentr.a), Mika Heiskanen's entry list and Jim
// Donnelly's SysRPL book, where decomp48 had nothing or another name.  The addresses are for ROM
// revision R; the entry list's revision M addresses were converted.
//
// Tag "supported": HP promised these addresses would not move between ROM revisions.  Taken from the
// "=" entries of decomp48's symbols.gx plus those that only HP's list in Jazz marks as supported.
//
// Can be run again at any time.  Argument (optional): folder to use instead of the included data
//
// SPDX-License-Identifier: MIT (name sources: see THIRD_PARTY.md)
//
//@category HP48
//@menupath Tools.HP48.Label more ROM entries

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.*;

import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import generic.jar.ResourceFile;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

public class HP48LabelROM extends GhidraScript {

	static final String[] NAMES = {
		"04544 GETWARN#", "04575 #>WARN$", "04D87 JstGETTHEMESG", "077E4 CRDIR#",
		"078E9 @LAM1", "078F5 @LAMN", "07C18 ID>CMD", "08081 ROMPARTADDR",
		"081E3 PTR>ID", "0AB22 PORTEND", "0B40C MERGE",
		"0C147 restoreiram", "0C501 GETEL", "179E8 addrTEMPTOP", "234C1 RPN->",
		"268D6 ?PARSE#", "26917 ?PARSE", "26B04 ?FUNCTION", "26B2E ?AKA",
		"26BED ?DISP", "26C8B ?DISPARGS", "26E61 DISPEXAM", "26F18 ?DER",
		"26F26 ?RINV", "26F34 ?COLCT", "26F42 ?EXPAN", "26F50 ?RULES",
		"26F5E ?INTG", "26F6C ?WHERE", "26F7A ?VUNS", "2708E ?EQWR",
		"2708E ?PROMPT", "2C6F2 STATGETXCOL", "2C706 STATGETYCOL", "2C940 STATX",
		"2C959 STATY", "2C972 STATXX", "2C99A STATYY", "2C9C2 STATXY",
		"2CADA STATPREDY", "2CCBA ColumnMAX", "2CCD3 ColumnMIN", "2CCDF ColumnTOT",
		"2CCEE ColumnMEAN", "2CCFD ColumnVAR", "2CD09 ColumnSDEV", "35AEE SWITCH2ARRY",
		"35B47 SWITCHFLOATS", "35B88 SWITCH2FLOATS", "363DB MATFLOAT/", "36444 MATSQ",
		"365BB MATRSD", "368F4 MATRNRM", "3690D MATCNRM", "369E9 MATABS",
		"37508 SWAPCOLUMNS", "37C75 B%ABS", "37CD3 B%NEG", "37D19 F%>L%",
		"57405 2DROP2dropf", "57419 DROP2dropf", "57432 addtpsh", "57676 ObInMeta?",
		"63687 DUP#7<", "63808 #1-+"
	};
	/** in HP's supported entry list, but not marked as such in symbols.gx */
	static final int[] ALSO_SUPPORTED = {
		0x008E6, 0x009A5, 0x00D48, 0x01FD3, 0x01FDA, 0x0299D, 0x02A0A, 0x02A96, 0x02AFC, 0x02B62,
		0x02BAA, 0x02BCC, 0x02BEE, 0x02C10, 0x03DC7, 0x04E07, 0x04FF2, 0x05481, 0x06A8E, 0x0716B,
		0x07264, 0x072AD, 0x072C2, 0x074E4, 0x08CCC, 0x0970A, 0x0C147, 0x0CBC4, 0x0CC5B, 0x0D7A1,
		0x0D948, 0x0E235, 0x0E66A, 0x0E6ED, 0x0E7D3, 0x0EE50, 0x0FD68, 0x10FC6, 0x12B6C, 0x133AB,
		0x136AA, 0x136AC, 0x13B51, 0x13D28, 0x13D55, 0x13E85, 0x142FB, 0x1446F, 0x15B31, 0x15E83,
		0x1605F, 0x162AC, 0x162B8, 0x1686A, 0x169A5, 0x17980, 0x179D0, 0x179E8, 0x17ADB, 0x18CC2,
		0x18FA9, 0x199EB, 0x1C64E, 0x1C6A2, 0x1C6E3, 0x1CDF2, 0x1CE07, 0x1EBBE, 0x1EC5D, 0x216D8,
		0x21922, 0x24EA6, 0x255BD, 0x25632, 0x256E4, 0x25C41, 0x265ED, 0x27D00, 0x29A8D, 0x29BC2,
		0x29DFC, 0x29E21, 0x2A727, 0x2AC27, 0x2B7DC, 0x2BA0F, 0x2BD32, 0x2E4F0, 0x2E9E6, 0x312DA,
		0x320B1, 0x38908, 0x38B45, 0x38C18, 0x38C58, 0x38C78, 0x38CAB, 0x38D17, 0x38D8A, 0x38FB9,
		0x38FFF, 0x39059, 0x39072, 0x39086, 0x390E5, 0x390FE, 0x391B2, 0x391C6, 0x39419, 0x39427,
		0x39435, 0x3946D, 0x39489, 0x3958B, 0x39971, 0x39BF3, 0x39F6F, 0x39FB0, 0x39FC1, 0x39FD2,
		0x3A9B8, 0x3ADED, 0x3EE47, 0x3FA7A, 0x3FE7B, 0x40792, 0x40A95, 0x40C76, 0x40C94, 0x40CE9,
		0x40D93, 0x40DC0, 0x40E3D, 0x40E5B, 0x41111, 0x41924, 0x41934, 0x41A8D, 0x424DA, 0x4256B,
		0x42660, 0x426F1, 0x4272D, 0x427AF, 0x42BD4, 0x42C3D, 0x42E27, 0x42E86, 0x430CF, 0x43179,
		0x444A5, 0x444EE, 0x4488A, 0x4489E, 0x45AE0, 0x45C2F, 0x45D1F, 0x491D5, 0x4F0AC, 0x4F179,
		0x51735, 0x517F3, 0x53860, 0x53984, 0x53A20, 0x53A2E, 0x53A3C, 0x53A90, 0x54050, 0x544D9,
		0x55288, 0x5573D, 0x560ED, 0x56101, 0x5611F, 0x5DE55, 0x5E0DA, 0x5EA9F, 0x5EB1C, 0x5EDFC,
		0x5F13B, 0x5F19F, 0x5F208, 0x5F285, 0x63105, 0x634F7, 0x6350B, 0x63808, 0x63911, 0x63F1A,
		0x63F2E, 0x63F42, 0x63F56, 0x63F92, 0x65094, 0x715B1
	};

	/** rs1n's decomp48 data files, bundled with this module in data/decomp48 */
	File bundledData() {
		ResourceFile f = Application.findDataFileInAnyModule("decomp48/symbols.gx");
		if (f == null) f = new ResourceFile(getSourceFile().getParentFile().getParentFile(), "data/decomp48/symbols.gx");
		return f.exists() ? f.getFile(false).getParentFile() : null;
	}

	@Override
	public void run() throws Exception {
		if (currentProgram.getMemory().getBlock("ROM_0") == null) { popup("Run HP48SetupROM.java first."); return; }
		// "HP48-R" in the version string, one nibble per byte
		byte[] sig = { 8, 4, 0, 5, 4, 3, 8, 3, 13, 2, 2, 5 };
		if (currentProgram.getMemory().findBytes(toAddr(0), sig, null, true, monitor) == null) {
			popup("These addresses are for ROM revision R only.  Nothing was changed.");
			return;
		}
		File dir = null;
		String[] args = getScriptArgs();
		if (args.length > 0) dir = new File(args[0]);
		else dir = bundledData();
		if (dir == null && !isRunningHeadless()) dir = askDirectory("Select the data folder of decomp48 (symbols.gx)", "Use folder");
		if (dir != null && !new File(dir, "symbols.gx").exists()) dir = new File(dir, "data");

		Set<Integer> supported = new TreeSet<>();
		for (int a : ALSO_SUPPORTED) supported.add(a);
		if (dir != null) {
			Pattern p = Pattern.compile("([0-9A-F]{5})=.+");
			try (BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(new File(dir, "symbols.gx")), StandardCharsets.ISO_8859_1))) {
				for (String l; (l = r.readLine()) != null;) {
					Matcher m = p.matcher(l);
					if (m.matches()) supported.add(Integer.parseInt(m.group(1), 16));
				}
			}
		}

		SymbolTable st = currentProgram.getSymbolTable();
		Listing lst = currentProgram.getListing();
		int fresh = 0, second = 0;
		for (String row : NAMES) {
			int k = row.indexOf(' ');
			Address a = toAddr(Long.parseLong(row.substring(0, k), 16));
			String n = row.substring(k + 1);
			if (st.getSymbol(n, a, null) != null) continue;
			Function f = lst.getFunctionAt(a);
			if (f != null && f.getName().equals(n)) continue;
			Symbol s = st.getPrimarySymbol(a);
			boolean named = s != null && s.getSource() != SourceType.DEFAULT;
			if (named) { st.createLabel(a, n, SourceType.IMPORTED); second++; continue; }
			if (f == null) f = createFunction(a, n);
			else f.setName(n, SourceType.IMPORTED);
			if (f == null) st.createLabel(a, n, SourceType.IMPORTED).setPrimary();
			fresh++;
		}
		int tagged = 0, total = 0;
		for (int v : supported) {
			if (v < 0x140 || v >= 0x80000) continue;
			Function f = lst.getFunctionAt(toAddr(v));
			if (f == null) continue;
			total++;
			if (f.getTags().stream().noneMatch(t -> t.getName().equals("supported"))) { f.addTag("supported"); tagged++; }
		}
		println(String.format("ROM: %d new names, %d second names; %d functions tagged as supported (%d in all)", fresh, second, tagged, total));
	}
}
