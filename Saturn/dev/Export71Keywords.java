// Writes the BASIC keywords of an HP-71B ROM that HP71SetupROM has set up: the main keyword table and the
// mainframe's XROM 01 table, with each keyword's token, class nibble and execution, parse and decompile routines.
// Headless: analyzeHeadless <project> <name> -process -noanalysis -readOnly -scriptPath Saturn/dev
//             -postScript Export71Keywords.java out.tsv
// Also writes out.tsv.c: the decompiled code of every routine listed. keyword_list.py builds the tables.
//@category HP71
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.*;

import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

public class Export71Keywords extends GhidraScript {
	static String clean(String s) { return s == null ? "" : s.replace("\t", " ").replace("\r", "").replace("\n", " | ").trim(); }

	@Override
	public void run() throws Exception {
		String out = getScriptArgs()[0];
		Listing lst = currentProgram.getListing();
		FunctionManager fm = currentProgram.getFunctionManager();
		DecompInterface dec = new DecompInterface();
		DecompileOptions opt = new DecompileOptions(); opt.grabFromProgram(currentProgram); dec.setOptions(opt); dec.openProgram(currentProgram);
		Pattern main = Pattern.compile("^([0-9A-F]{2}) (\\S+) -> ([0-9A-F]{5}), type ([0-9A-F])$");
		Pattern xrom = Pattern.compile("^XROM 01 ([0-9A-F]{2}) (\\S+) -> ([0-9A-F]{5}), type ([0-9A-F])$");
		Set<Address> done = new HashSet<>();
		int rows = 0;
		try (PrintWriter w = new PrintWriter(new OutputStreamWriter(new FileOutputStream(out), StandardCharsets.UTF_8));
			PrintWriter cw = new PrintWriter(new OutputStreamWriter(new FileOutputStream(out + ".c"), StandardCharsets.UTF_8))) {
			w.println("table\ttoken\tkeyword\tclass\tentry\texecute\texecute_name\tparse\tparse_name\tdecompile\tdecompile_name\ttags\tplate");
			for (Data d : lst.getDefinedData(true)) {
				if (!d.getDataType().getName().equals("HP71_keyword")) continue;
				String c = clean(d.getComment(CommentType.EOL));
				Matcher m = main.matcher(c), x = xrom.matcher(c);
				String table;
				if (x.matches()) { m = x; table = "XROM 01"; }
				else if (m.matches()) table = "main";
				else continue;
				int exec = Integer.parseInt(m.group(3), 16);
				String[] parse = routine(exec - 5, "parse routine of"), deco = routine(exec - 10, "decompile routine of");
				Function f = fm.getFunctionAt(toAddr(exec));
				String tags = "";
				if (f != null) { List<String> tl = new ArrayList<>(); for (FunctionTag g : f.getTags()) tl.add(g.getName()); Collections.sort(tl); tags = String.join(" ", tl); }
				w.println(String.join("\t", table, m.group(1), m.group(2), m.group(4), String.format("%05X", d.getAddress().getOffset()),
					String.format("%05X", exec), f == null ? name(exec) : f.getName(), parse[0], parse[1], deco[0], deco[1], tags,
					f == null ? "" : clean(lst.getComment(CommentType.PLATE, f.getEntryPoint()))));
				rows++;
				for (int a : new int[] { exec, parse[0].isEmpty() ? -1 : Integer.parseInt(parse[0], 16), deco[0].isEmpty() ? -1 : Integer.parseInt(deco[0], 16) }) {
					if (a < 0) continue;
					Function g = fm.getFunctionAt(toAddr(a));
					if (g == null || !done.add(g.getEntryPoint())) continue;
					DecompileResults r = dec.decompileFunction(g, 60, monitor);
					if (r.decompileCompleted())
						cw.println("//---- " + String.format("%05X", a) + "\n" + new PrettyPrinter(g, r.getCCodeMarkup(), new IdentityNameTransformer()).print().getC());
				}
			}
		}
		dec.dispose();
		println(rows + " keywords written to " + out);
	}
	/** The parse or decompile routine that a statement's table points to, just before its execution routine. */
	String[] routine(int a, String what) throws Exception {
		Data d = currentProgram.getListing().getDataAt(toAddr(a));
		if (d == null || !clean(d.getComment(CommentType.EOL)).startsWith("-> " + what)) return new String[] { "", "" };
		Object v = d.getValue();
		if (!(v instanceof Address)) return new String[] { "", "" };
		int t = (int) ((Address) v).getOffset();
		Function f = currentProgram.getFunctionManager().getFunctionAt((Address) v);
		return new String[] { String.format("%05X", t), f == null ? name(t) : f.getName() };
	}
	String name(int a) { Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(toAddr(a)); return s == null ? "" : s.getName(); }
}
