// Names the HP-71B (version 2CDCC) functions that no documentation names, from data/inferred/hp71b_cdcc_inferred_names.csv.
//
// These names are this project's own analysis, NOT documented names.  The CSV says for each one how it
// was found, how sure it is, and why.  In Ghidra every one of these functions has the tag "inferred" plus
// "inferred: <confidence>", and a comment with the evidence.
//
// To correct a name, edit the CSV and run this script again.  Column "review":  ok  = checked, the
// "inferred" tags are left off;  wrong = the row is not used and its name is taken off again.
// A function that already has another name (from HP's lists, the keyword tables, or typed in by you) is never renamed.
// HP71SetupROM.java runs this script at the end on version 2CDCC.
//
// Argument (optional): another CSV file
//
// SPDX-License-Identifier: MIT
//
//@category HP71
//@menupath Tools.HP71.Label inferred names

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

import generic.jar.ResourceFile;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;

public class HP71LabelInferred extends GhidraScript {

	static final String MARK = "inferred name (";

	File find() {
		ResourceFile f = Application.findDataFileInAnyModule("inferred/hp71b_cdcc_inferred_names.csv");
		if (f == null) f = new ResourceFile(getSourceFile().getParentFile().getParentFile(), "data/inferred/hp71b_cdcc_inferred_names.csv");
		return f.exists() ? f.getFile(false) : null;
	}
	/** One CSV record; quoted fields may hold commas, quotes and line ends. */
	static List<String> record(Reader r) throws IOException {
		List<String> o = new ArrayList<>();
		StringBuilder b = new StringBuilder();
		boolean q = false, any = false;
		for (int c; (c = r.read()) >= 0;) {
			any = true;
			if (q) {
				if (c != '"') { b.append((char) c); continue; }
				r.mark(1);
				int d = r.read();
				if (d == '"') b.append('"'); else { q = false; if (d >= 0) r.reset(); }
			}
			else if (c == '"') q = true;
			else if (c == ',') { o.add(b.toString()); b.setLength(0); }
			else if (c == '\n') break;
			else if (c != '\r' && c != 0xFEFF) b.append((char) c);
		}
		if (!any) return null;
		o.add(b.toString());
		return o;
	}

	/** The four revision letters, read at R1REV ... R4REV (one nibble per byte, low nibble first). */
	String revision() throws Exception {
		StringBuilder b = new StringBuilder();
		for (String s : new String[] { "R1REV", "R2REV", "R3REV", "R4REV" }) {
			List<Symbol> l = getSymbols(s, null);
			if (l.isEmpty()) return "";
			Address a = l.get(0).getAddress();
			b.append((char) ((getByte(a) & 15) | (getByte(a.add(1)) & 15) << 4));
		}
		return b.toString();
	}

	@Override
	public void run() throws Exception {
		if (currentProgram.getMemory().getBlock("RAM_SYS") == null || !revision().equals("CDCC")) { popup("Run HP71SetupROM.java on an HP-71B ROM of version 2CDCC first."); return; }
		String[] args = getScriptArgs();
		File csv = args.length > 0 ? new File(args[0]) : find();
		if (csv == null || !csv.exists()) { popup("Table of inferred names not found: " + csv); return; }
		AddressSpace low = currentProgram.getAddressFactory().getDefaultAddressSpace();
		FunctionManager fm = currentProgram.getFunctionManager();
		Listing lst = currentProgram.getListing();
		int named = 0, ok = 0, other = 0, rejected = 0, missing = 0, bad = 0;
		Map<String, Integer> level = new TreeMap<>();
		try (BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(csv), StandardCharsets.UTF_8))) {
			List<String> head = record(r);
			int ca = head.indexOf("address"), cn = head.indexOf("name"), cc = head.indexOf("confidence"), ce = head.indexOf("evidence"), cr = head.indexOf("review");
			if (ca < 0 || cn < 0 || cc < 0 || ce < 0) { popup("Columns address, name, confidence and evidence are needed in " + csv); return; }
			for (List<String> f; (f = record(r)) != null;) {
				monitor.checkCancelled();
				if (f.size() <= Math.max(Math.max(ca, cn), Math.max(cc, ce)) || f.get(ca).isBlank()) continue;
				long v;
				try { v = Long.parseLong(f.get(ca).trim().replaceFirst("^0[xX]", ""), 16); }
				catch (NumberFormatException e) { bad++; continue; }
				Address a = low.getAddress(v);
				String name = f.get(cn).trim(), conf = f.get(cc).trim(), review = cr >= 0 && f.size() > cr ? f.get(cr).trim().toLowerCase() : "";
				Function fn = fm.getFunctionAt(a);
				if (fn == null) { missing++; continue; }
				String plate = lst.getComment(CommentType.PLATE, a);
				boolean ours = plate != null && plate.contains(MARK);
				boolean free = fn.getSymbol().getSource() == SourceType.DEFAULT;
				// a name typed in since the last run has source USER_DEFINED and is kept
				if (!free && !(ours && fn.getSymbol().getSource() == SourceType.ANALYSIS)) { if (!fn.getName().equals(name)) other++; continue; }
				for (String t : new String[] { "inferred", "inferred: exact", "inferred: high", "inferred: medium", "inferred: low", "inferred: unknown" }) fn.removeTag(t);
				String keep = plate == null ? "" : plate.replaceAll("(?m)^\\Q" + MARK + "\\E.*\\R?", "").strip();
				if (review.equals("wrong")) {
					if (ours) fn.setName(null, SourceType.DEFAULT);
					lst.setComment(a, CommentType.PLATE, keep.isEmpty() ? null : keep);
					rejected++;
					continue;
				}
				try { fn.setName(name.replaceAll("\\s+", "_"), SourceType.ANALYSIS); }
				catch (Exception e) { println(f.get(ca) + " " + name + ": " + e.getMessage()); bad++; continue; }
				boolean checked = review.equals("ok");
				if (checked) ok++; else { fn.addTag("inferred"); fn.addTag("inferred: " + conf); }
				String note = MARK + conf + (checked ? ", checked" : "") + "): " + f.get(ce).replaceAll("\\s+", " ");
				lst.setComment(a, CommentType.PLATE, keep.isEmpty() ? note : keep + "\n" + note);
				named++;
				level.merge(conf, 1, Integer::sum);
			}
		}
		println(String.format("Inferred names: %d given %s, %d of them checked; %d rejected, %d have another name, %d without a function, %d unusable rows",
			named, level, ok, rejected, other, missing, bad));
	}
}
