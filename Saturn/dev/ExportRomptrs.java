// Writes every ROM pointer of an HP48 ROM that HP48SetupROM has set up: library, command, the address the
// library's link table gives, what kind of object is there, and the names, tags and comments setup gave it.
// Headless: analyzeHeadless <project> <name> -process -noanalysis -readOnly -scriptPath Saturn/dev
//             -postScript ExportRomptrs.java out.tsv [symbols.gx]
// Also writes out.tsv.c: the decompiled code of every routine a ROM pointer reaches.
// romptr_list.py turns the result into the published tables.
//@category HP48
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.*;

import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.*;

public class ExportRomptrs extends GhidraScript {
	AddressSpace ram, hi;
	Memory mem;

	Address at(int a) { return (a >= 0x80000 && hi != null ? hi : ram).getAddress(a); }
	int nib(int a) throws Exception { return mem.getByte(at(a)) & 15; }
	int val(int a, int n) throws Exception { int v = 0; for (int i = n - 1; i >= 0; i--) v = v << 4 | nib(a + i); return v; }
	int sval(int a, int n) throws Exception { int v = val(a, n); return v >= 1 << (4 * n - 1) ? v - (1 << 4 * n) : v; }
	static String clean(String s) { return s == null ? "" : s.replace("\t", " ").replace("\r", "").replace("\n", " | ").trim(); }

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		ram = currentProgram.getAddressFactory().getDefaultAddressSpace();
		hi = currentProgram.getAddressFactory().getAddressSpace("ROM_HI");
		mem = currentProgram.getMemory();
		Listing lst = currentProgram.getListing();
		SymbolTable st = currentProgram.getSymbolTable();
		FunctionManager fm = currentProgram.getFunctionManager();

		// decomp48's ROM pointer names: 1LLLCCC=~name
		Map<Integer, String> names = new HashMap<>();
		File sym = args.length > 1 ? new File(args[1]) : null;
		if (sym != null && sym.exists()) {
			Pattern p = Pattern.compile("1([0-9A-F]{6})[=,:](\\S+).*");
			try (BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(sym), StandardCharsets.ISO_8859_1))) {
				for (String l; (l = r.readLine()) != null;) { Matcher m = p.matcher(l); if (m.matches()) names.putIfAbsent(Integer.parseInt(m.group(1), 16), m.group(2)); }
			}
		}
		// the library headers setup marked: "library number LLL", then hash, message, link table offsets
		TreeMap<Integer, Integer> libs = new TreeMap<>();
		Map<Integer, String> libName = new HashMap<>();	// lib -> address of the link table field
		Pattern lp = Pattern.compile("library number ([0-9A-F]{3})");
		for (Data d : lst.getDefinedData(true)) {
			Matcher m = lp.matcher(clean(d.getComment(CommentType.EOL)));
			if (!m.find()) continue;
			int a = (int) d.getAddress().getOffset();
			int id = Integer.parseInt(m.group(1), 16);
			libs.putIfAbsent(id, a + 3 + 10);
			Symbol ls = st.getPrimarySymbol(d.getAddress());
			if (ls != null) libName.putIfAbsent(id, ls.getName());
		}
		int rows = 0;
		DecompInterface dec = new DecompInterface();
		DecompileOptions opt = new DecompileOptions(); opt.grabFromProgram(currentProgram); dec.setOptions(opt); dec.openProgram(currentProgram);
		Set<Address> done = new HashSet<>();
		try (PrintWriter cw = new PrintWriter(new OutputStreamWriter(new FileOutputStream(args[0] + ".c"), StandardCharsets.UTF_8));
			PrintWriter w = new PrintWriter(new OutputStreamWriter(new FileOutputStream(args[0]), StandardCharsets.UTF_8))) {
			w.println("lib\tcmd\taddress\tprolog\tsize\tromptr_name\tlabels\tfunction\tfunction_at\ttags\tplate\tpre\teol\tcontents\tlibrary");
			for (Map.Entry<Integer, Integer> e : libs.entrySet()) {
				int f = e.getValue(), o = sval(f, 5);
				if (o == 0) continue;
				int lt = f + o;
				if (val(lt, 5) != 0x02A4E) continue;		// a hex string holds the link table
				int n = (val(lt + 5, 5) - 5) / 5;
				for (int c = 0; c < n; c++) {
					int a = lt + 10 + 5 * c, t = a + sval(a, 5);
					int pro = val(t, 5);
					Symbol ps = st.getPrimarySymbol(ram.getAddress(pro));
					String prolog = pro == t + 5 ? "primitive" : ps != null ? ps.getName() : String.format("%05X", pro);
					int size = 0;
					Data d = lst.getDataAt(at(t));
					if (d != null) size = d.getLength();
					List<String> ls = new ArrayList<>();
					for (Symbol s : st.getSymbols(at(t))) ls.add(s.getName());
					Function fn = fm.getFunctionAt(at(t));
					int fa = t;
					if (fn == null && prolog.equals("DOCODE")) { fn = fm.getFunctionAt(at(t + 10)); fa = t + 10; }
					if (fn == null && prolog.equals("primitive")) { fn = fm.getFunctionAt(at(t + 5)); fa = t + 5; }
					String tags = "";
					if (fn != null) { List<String> tl = new ArrayList<>(); for (FunctionTag g : fn.getTags()) tl.add(g.getName()); Collections.sort(tl); tags = String.join(" ", tl); }
					Address ca = fn != null ? fn.getEntryPoint() : at(t);
					if (fn != null && done.add(ca)) {
						DecompileResults r = dec.decompileFunction(fn, 60, monitor);
						if (r.decompileCompleted()) cw.println("//---- " + String.format("%05X", fa) + "\n" + new PrettyPrinter(fn, r.getCCodeMarkup(), new IdentityNameTransformer()).print().getC());
					}
					String contents = prolog.equals("DOLIST") || prolog.equals("DOCOL") && fn == null ? listContents(t) : prolog.equals("DOARRY") ? arrayContents(t, names) : "";
					w.println(String.format("%03X\t%03X\t%05X\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s", e.getKey(), c, t, prolog, size,
						names.getOrDefault(e.getKey() << 12 | c, ""), String.join(" ", ls), fn == null ? "" : fn.getName(),
						fn == null ? "" : String.format("%05X", fa), tags,
						clean(lst.getComment(CommentType.PLATE, ca)), clean(lst.getComment(CommentType.PRE, ca)), clean(lst.getComment(CommentType.EOL, at(t))), contents, libName.getOrDefault(e.getKey(), "")));
					rows++;
				}
			}
		}
		dec.dispose();
		println(libs.size() + " libraries, " + rows + " ROM pointers written to " + args[0]);
	}

	/** The elements of a list, as the listing shows them: count, then up to 10 of them. */
	String listContents(int t) throws Exception {
		Listing lst = currentProgram.getListing();
		List<String> el = new ArrayList<>();
		int depth = 0, count = 0, inner = 0;
		String last = "";
		CodeUnit u = lst.getCodeUnitAt(at(t));
		for (int i = 0; u != null && i < 4000; i++, u = lst.getCodeUnitAfter(u.getAddress())) {
			String c = clean(u.getComment(CommentType.EOL));
			if (c.isEmpty() && u instanceof Data && ((Data) u).getDataType().getName().equals("saddr")) {
				Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(ram.getAddress(val((int) u.getAddress().getOffset(), 5)));
				c = s == null ? "" : s.getName();
			}
			if (c.isEmpty() && u instanceof Instruction) c = element((Instruction) u);
			if (c.startsWith("=")) c = c.substring(1);
			boolean open = c.equals("{") || c.equals("::") || c.startsWith("{ ") || c.equals("UNIT") || c.equals("SYMBOL");
			boolean close = c.equals(";") || c.equals("}");
			if (i == 0) { depth = 1; continue; }
			if (!c.isEmpty() && c.equals(last) && c.startsWith("$")) continue;	// a string's body after its literal
			if (!c.isEmpty()) last = c;
			if (close) {
				depth--;
				if (depth == 0) break;
				if (depth == 1 && count <= 10 && !el.isEmpty()) { int k = el.size() - 1; String o = el.get(k); if (o.startsWith("{")) el.set(k, o + " }"); else if (o.startsWith("::")) el.set(k, o + " ;"); }
				continue;
			}
			if (depth == 1 && !c.isEmpty()) { count++; inner = 0; if (el.size() < 10) el.add(open ? c : c); }
			else if (depth == 2 && !c.isEmpty() && count <= 10 && !el.isEmpty()) {
				int k = el.size() - 1;
				if (inner < 3) el.set(k, el.get(k) + " " + (open ? c + "…" : c));
				else if (inner == 3) el.set(k, el.get(k) + " …");
				inner++;
			}
			if (open) depth++;
		}
		return count + (count == 1 ? " element: " : " elements: ") + String.join(", ", el) + (count > el.size() ? ", ..." : "");
	}
	/** An array of ROM pointers (the menus): their names. Other arrays: type and size. */
	String arrayContents(int t, Map<Integer, String> names) throws Exception {
		int type = val(t + 10, 5), nd = val(t + 15, 5);
		if (nd < 1 || nd > 2) return "";
		int n = 1; List<String> dims = new ArrayList<>();
		for (int i = 0; i < nd; i++) { int d = val(t + 20 + 5 * i, 5); dims.add("" + d); n *= d; }
		Symbol ts = currentProgram.getSymbolTable().getPrimarySymbol(ram.getAddress(type));
		String tn = ts == null ? String.format("%05X", type) : ts.getName();
		if (type != 0x02E92) return "array of " + tn + ", " + String.join(" x ", dims);
		List<String> el = new ArrayList<>();
		int b = t + 20 + 5 * nd;
		for (int i = 0; i < n && i < 40; i++) { int k = val(b + 6 * i, 3) << 12 | val(b + 6 * i + 3, 3); el.add(names.getOrDefault(k, String.format("ROMPTR %03X %03X", k >> 12, k & 0xfff))); }
		return n + " ROM pointers: " + String.join(", ", el) + (n > el.size() ? ", ..." : "");
	}

	/** What an RPL element in the listing runs: the name it calls, a literal, or :: and ; */
	String element(Instruction i) {
		Address to = null;
		for (Reference r : i.getReferencesFrom()) if (r.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL) to = r.getToAddress();
		if (to == null) for (Reference r : i.getReferencesFrom()) if (r.isPrimary()) { to = r.getToAddress(); break; }
		Symbol s = to == null ? null : currentProgram.getSymbolTable().getPrimarySymbol(to);
		String n = s == null ? "" : s.getName();
		String pre = clean(i.getComment(CommentType.PRE));
		switch (n) {
			case "DOCOL": return "::";
			case "SEMI": return ";";
			case "DOLIST": return "{";
			case "DOSYMB": return "SYMBOL";
			case "DOEXT": return "UNIT";
		}
		if (n.startsWith("DO") && !pre.isEmpty()) return pre;
		if (n.equals("DOBINT") || n.equals("DOROMP")) return i.toString().replaceFirst("^RPL\\.\\w+\\s+", "").replaceFirst("^0x0+2911,", "BINT ").replaceFirst("^0x0+2e92,", "ROMPTR ");
		return n;
	}
}
