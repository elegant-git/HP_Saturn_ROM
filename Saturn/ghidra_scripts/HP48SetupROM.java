// Turns a freshly imported HP48 ROM dump into an analysed Saturn program.
//
// 1. expands the packed dump to one nibble per byte, so Ghidra addresses equal Saturn addresses
// 2. builds the HP48 memory map (ROM, I/O registers, RAM, the bank-switched upper ROM half)
// 3. reads symbols.gx, formats.gx and comments.gx (rs1n's decomp48 data, included in data/decomp48)
// 4. walks the ROM, telling Saturn code, System RPL and data apart
// 5. marks every RPL element with its control flow, so secondaries decompile as functions
//
// Import the ROM as "Raw Binary" with language "Saturn", answer No to "analyze now?", run this.
// Headless: -noanalysis -postScript HP48SetupROM.java [data folder] [revision R image]
// Both are optional: a folder replaces the included data files; the image is only needed when the ROM
// being analysed is not revision R.
//
// SPDX-License-Identifier: MIT (the ROM walker is modelled on rs1n's decomp48, also MIT: see THIRD_PARTY.md)
//
//@category HP48
//@menupath Tools.HP48.Set up ROM

import java.io.*;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import generic.jar.ResourceFile;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;

public class HP48SetupROM extends GhidraScript {

	// ------------------------------------------------------------------ System RPL constants
	// Object prologues.  These addresses are the same in every HP48 ROM revision.
	static final int DOBINT = 0x02911, DOREAL = 0x02933, DOEREL = 0x02955, DOCMP = 0x02977, DOECMP = 0x0299D,
		DOCHAR = 0x029BF, DOARRY = 0x029E8, DOLNKARRY = 0x02A0A, DOCSTR = 0x02A2C, DOHSTR = 0x02A4E,
		DOLIST = 0x02A74, DORRP = 0x02A96, DOSYMB = 0x02AB8, DOEXT = 0x02ADA, DOTAG = 0x02AFC, DOGROB = 0x02B1E,
		DOLIB = 0x02B40, DOBAK = 0x02B62, DOEXT0 = 0x02B88, DOACPTR = 0x02BAA, DOEXT2 = 0x02BCC,
		DOEXT3 = 0x02BEE, DOEXT4 = 0x02C10, DOCOL = 0x02D9D, DOCODE = 0x02DCC, DOIDNT = 0x02E48,
		DOLAM = 0x02E6D, DOROMP = 0x02E92, SEMI = 0x0312B;
	static final Map<Integer, String> PRO = new LinkedHashMap<>();
	static {
		Object[] t = { DOBINT, "DOBINT", DOREAL, "DOREAL", DOEREL, "DOEREL", DOCMP, "DOCMP", DOECMP, "DOECMP",
			DOCHAR, "DOCHAR", DOARRY, "DOARRY", DOLNKARRY, "DOLNKARRY", DOCSTR, "DOCSTR", DOHSTR, "DOHSTR",
			DOLIST, "DOLIST", DORRP, "DORRP", DOSYMB, "DOSYMB", DOEXT, "DOEXT", DOTAG, "DOTAG", DOGROB, "DOGROB",
			DOLIB, "DOLIB", DOBAK, "DOBAK", DOEXT0, "DOEXT0", DOACPTR, "DOACPTR", DOEXT2, "DOEXT2",
			DOEXT3, "DOEXT3", DOEXT4, "DOEXT4", DOCOL, "DOCOL", DOCODE, "DOCODE", DOIDNT, "DOIDNT",
			DOLAM, "DOLAM", DOROMP, "DOROMP", SEMI, "SEMI" };
		for (int i = 0; i < t.length; i += 2) PRO.put((Integer) t[i], (String) t[i + 1]);
	}
	// Words that steer the thread.  Looked up by name first; the addresses (ROM revision R) are a
	// fallback for running without a symbol file.
	static final Object[] CORE = { 0x06E97, "'", 0x06FD1, "COLA", 0x0712A, "?SKIP", 0x0714D, "SKIP", 0x071A2, "BEGIN",
		0x071AB, "AGAIN", 0x071C8, "UNTIL", 0x071E5, "REPEAT", 0x071EE, "WHILE", 0x07334, "LOOP", 0x073A5, "+LOOP",
		0x073C3, "ZERO_DO", 0x073CE, "ONE_DO", 0x073DB, "#1+_ONE_DO", 0x073F7, "DO", 0x04EB8, "ERRTRAP",
		0x61993, "case", 0x619AD, "NOTcase", 0x619BC, "IT", 0x61AD8, "ITE", 0x61A3B, "?SEMI", 0x61A2C, "NOT?SEMI",
		0x619CB, "GOTO", 0x619E0, "?GOTO", 0x619F3, "NOT?GOTO", 0x641CC, "DupAndThen" };

	enum W { CALL, QUOTE, COLA, COLAX, SKIP, BEGIN, AGAIN, REPEAT, UNTIL, WHILE, DO, LOOP, CASE, EXITIF, SKIPIF, ITE,
		COLAITE, GOTO, IFGO, DISPATCH, EXIT, COLACASE, REQCASE }

	static final Set<String> SKIPIFS = Set.of("IT", "NOT_IT", "?SKIP", "EQIT", "DUP#0=IT", "DA1OK?NOTIT", "DA2aOK?NOTIT",
		"DA2bOK?NOTIT", "DA3OK?NOTIT", "#0=?SKIP", "#1=?SKIP", "#=?SKIP", "#>?SKIP", "dvar?SKIP", "ERRTRAP");
	static final Set<String> EXITIFS = Set.of("caseDROP", "case2DROP", "NOTcaseDROP", "NOTcase2DROP", "caseTRUE", "caseFALSE",
		"NOTcaseTRUE", "NOTcaseFALSE", "casedrpfls", "case2drpfls", "casedrptru", "#=casedrpfls", "caseSIZEERR",
		"NcaseSIZEERR", "NcaseTYPEERR", "caseERRJMP", "caseDoBadKey", "caseDEADKEY", "caseDrpBadKy", "?SEMIDROP",
		"EQcaseDROP");

	/** What a word does to the thread that contains it, derived from HP's naming conventions (book, ch. 2). */
	static W classify(String n) {
		if (n == null) return W.CALL;
		switch (n) {
			case "'": return W.QUOTE;
			case "COLA": return W.COLA;
			case "SWAPCOLA": case "XYZ>ZCOLA": case "ONECOLA": case "DROPCOLA": case "RDROPCOLA": case "caseout": return W.COLAX;
			case "COLA_EVAL": case "COLACOLA": case "COLASKIP": case "COLARPITE": case "2'RCOLARPITE": return W.EXIT;
			case "COLAcase": case "COLANOTcase": return W.COLACASE;
			case "REQcase": case "REQcasedrop": return W.REQCASE;
			case "?CaseKeyDef": case "?CaseRomptr@": case "cxcasecheck": return W.CASE;
			case "revalcase": case "revalcase:": return W.CALL;
			case "SKIP": return W.SKIP;
			case "BEGIN": return W.BEGIN;
			case "AGAIN": return W.AGAIN;
			case "REPEAT": return W.REPEAT;
			case "UNTIL": case "NOT_UNTIL": case "#0=UNTIL": return W.UNTIL;
			case "WHILE": case "NOT_WHILE": case "DUP#0<>WHILE": return W.WHILE;
			case "DO": case "ZERO_DO": case "ONE_DO": case "#1+_ONE_DO": case "toLEN_DO": case "DUP#0_DO": return W.DO;
			case "LOOP": case "+LOOP": case "SWAPLOOP": case "DROPLOOP": return W.LOOP;
			case "GOTO": return W.GOTO;
			case "?GOTO": case "NOT?GOTO": case "KCmdEQ?GOTO": return W.IFGO;
			case "COLAITE": return W.COLAITE;
			case "RPITE": return W.CALL;
		}
		if (SKIPIFS.contains(n)) return W.SKIPIF;
		if (EXITIFS.contains(n) || n.endsWith("?SEMI")) return W.EXITIF;
		if (n.matches("CK\\d&Dispatch")) return W.DISPATCH;
		if (n.matches("(.*=|AND|DUP#0=|EQ|User|Sys|#<|#>)?ITE")) return W.ITE;
		if (n.matches(".*(case|casedrop|case2drop|casedrp|csedrp|casedro|casedr)")) return W.CASE;
		return W.CALL;
	}

	// ------------------------------------------------------------------ ROM and databases
	byte[] nib;			// one nibble per entry
	int END;
	Map<Integer, List<String>> syms = new TreeMap<>();
	Map<Integer, Character> symKind = new HashMap<>();
	Map<Integer, String> romptr = new HashMap<>();		// lib<<12|cmd -> name
	Map<Integer, Integer> romptrAddr = new HashMap<>();	// lib<<12|cmd -> address
	TreeMap<Integer, String> formats = new TreeMap<>();
	List<Object[]> commentLines = new ArrayList<>();
	Map<String, Integer> byName = new HashMap<>();
	int dupAndThen = 0x641CC;
	AddressSpace ram, hi;

	boolean ok(int a, int n) { return a >= 0 && a + n <= END; }
	int val(int a, int n) { int v = 0; for (int i = n - 1; i >= 0; i--) v = v << 4 | nib[a + i]; return v; }
	int sval(int a, int n) { int v = val(a, n); return (v >> (4 * n - 1) & 1) != 0 ? v - (1 << 4 * n) : v; }
	String hex(int a, int n) { StringBuilder b = new StringBuilder(); for (int i = 0; i < n; i++) b.append("0123456789ABCDEF".charAt(nib[a + i])); return b.toString(); }
	String text(int a, int n) {
		StringBuilder b = new StringBuilder();
		for (int i = 0; i < n; i++) { int c = val(a + 2 * i, 2); b.append(c >= 32 && c < 127 ? "" + (char) c : c == 10 ? "\\n" : String.format("\\x%02X", c)); }
		return b.toString();
	}
	String sym(int a) { List<String> l = syms.get(a); return l == null ? null : l.get(0); }
	Address at(int a) { return (a >= 0x80000 && hi != null ? hi : ram).getAddress(a); }

	// ------------------------------------------------------------------ Saturn instruction lengths
	static class Ins { int n, target = -1; char kind = 's'; boolean yes; Ins(int n) { this.n = n; } Ins k(char c) { kind = c; return this; } Ins t(int t) { target = t; return this; } }
	// kind: s sequential, e ends, c conditional, C call, b bad
	static final Ins BAD = new Ins(1).k('b');
	Ins decode(int a) {
		if (!ok(a, 3)) return BAD;
		int n0 = nib[a], n1 = nib[a + 1], x = nib[a + 2], y = ok(a, 4) ? nib[a + 3] : 0, z = ok(a, 5) ? nib[a + 4] : 0;
		boolean fy = y < 8 || y == 15;
		Ins r;
		switch (n0) {
			case 0:
				if (n1 == 14) return x < 8 || x == 15 ? new Ins(4) : BAD;
				return new Ins(2).k(n1 <= 3 || n1 == 15 ? 'e' : 's');
			case 1:
				if (n1 <= 2) return (x & 7) <= 4 ? new Ins(3) : BAD;
				if (n1 == 5) return x < 8 && y > 7 ? BAD : new Ins(4);
				switch (n1) { case 9: case 13: return new Ins(4); case 10: case 14: return new Ins(6); case 11: case 15: return new Ins(7); }
				return new Ins(3);
			case 2: return new Ins(2);
			case 3: return ok(a, 3 + n1) ? new Ins(3 + n1) : BAD;
			case 4: case 5: { int o = sval(a + 1, 2); r = new Ins(3).k('c'); return o == 0 ? r : r.t(a + 1 + o); }
			case 6: return new Ins(4).k('e').t(a + 1 + sval(a + 1, 3));
			case 7: return new Ins(4).k('C').t(a + 4 + sval(a + 1, 3));
			case 8: break;
			case 9: r = new Ins(3); r.yes = true; return r;
			case 10: case 11: return new Ins(3);
			default: return new Ins(2);
		}
		switch (n1) {
			case 0:
				if (x == 8) {
					switch (y) {
						case 0: case 3: case 13: case 15: return new Ins(4);
						case 1: return z == 0 ? new Ins(5) : BAD;
						case 2: return new Ins(6 + z);
						case 4: case 5: case 8: case 9: return new Ins(5);
						case 12: case 14: return new Ins(4).k('e');
					}
					r = new Ins(5); r.yes = true; return r;
				}
				return x == 12 || x == 13 || x == 15 ? new Ins(4) : new Ins(3);
			case 1:
				if (x <= 7 || x >= 12) return new Ins(3);
				if (x == 8) return fy && (z & 7) <= 3 ? new Ins(6) : BAD;
				if (x == 9) return fy && z <= 3 ? new Ins(5) : BAD;
				if (x == 10) return fy && z <= 2 && ok(a, 6) && (nib[a + 5] & 7) <= 4 ? new Ins(6) : BAD;
				return y >= 2 && y <= 7 ? new Ins(4).k(y <= 3 || y >= 6 ? 'e' : 's') : BAD;
			case 2: case 4: case 5: return new Ins(3);
			case 12: return new Ins(6).k('e').t(a + 2 + sval(a + 2, 4));
			case 13: return ok(a, 7) ? new Ins(7).k('e').t(val(a + 2, 5)) : BAD;
			case 14: return new Ins(6).k('C').t(a + 6 + sval(a + 2, 4));
			case 15: return ok(a, 7) ? new Ins(7).k('C').t(val(a + 2, 5)) : BAD;
		}
		r = new Ins(3); r.yes = true; return r;
	}
	boolean isCRSTK(int a) { return ok(a, 2) && nib[a] == 0 && nib[a + 1] == 7; }

	// ------------------------------------------------------------------ walker (after decomp48's engine.py)
	static class Node {		// one RPL object or delimiter
		int a, len, word; Node parent; List<Node> kids; int end;
		Node(int a, int len, int word) { this.a = a; this.len = len; this.word = word; this.end = a + len; }
	}
	List<Node> roots = new ArrayList<>();
	Set<Integer> primitives = new TreeSet<>();	// words holding "CON(5) *+5"
	TreeMap<Integer, Integer> insns = new TreeMap<>();	// Saturn instruction starts -> length
	TreeMap<Integer, Object[]> data = new TreeMap<>();	// address -> {length, comment, reference or null}
	Set<Integer> targets = new HashSet<>(), callTargets = new TreeSet<>();
	Deque<Node> stack = new ArrayDeque<>();
	Deque<int[]> bounds = new ArrayDeque<>();
	Map<Integer, Integer> linkLib = new HashMap<>();
	int[] symAddrs;
	int walkStart, walkEnd;

	void dat(int a, int n, String c) { dat(a, n, c, null); }
	void dat(int a, int n, String c, Integer ref) { dat(a, n, c, ref, null); }
	/** hint: how makeData types it: a Saturn type name (saddr, hex5, sstring...), obj:prolog (a whole RPL object),
	 *  body:prolog (an object's body after its prolog), title (library title), or null (by length) */
	void dat(int a, int n, String c, Integer ref, String hint) { if (n > 0) data.put(a, new Object[] { n, c, ref, hint }); }
	void addNode(Node n) {
		if (stack.isEmpty()) roots.add(n); else { n.parent = stack.peek(); n.parent.kids.add(n); }
	}
	int limit(int pc) {
		Integer k = formats.higherKey(pc);
		int l = k == null ? END : Math.min(END, k);
		if (pc < 0x80000 && l > 0x80000) l = 0x80000;		// the upper half lives in another address space
		return bounds.isEmpty() ? l : Math.min(l, bounds.peek()[0]);
	}
	boolean isWord(int w, int pc) {
		if (PRO.containsKey(w) || w == pc + 5 || sym(w) != null) return true;
		if (w < 0x80000 && ok(w, 5)) { int t = val(w, 5); return PRO.containsKey(t) || t == dupAndThen || t == w + 5; }
		return false;
	}
	void walk(int pc, int end) {
		String mode = null;
		while (pc < end && !monitor.isCancelled()) {
			if ((pc & 0xfff) < 8) monitor.setMessage(String.format("Walking %05X", pc));
			while (!bounds.isEmpty() && pc >= bounds.peek()[0]) {
				int d = bounds.pop()[1];
				while (stack.size() > d) stack.pop();
				mode = null;
			}
			String f = formats.get(pc);
			if (f != null) mode = f;
			int lim = limit(pc);
			if (mode == null) mode = decide(pc, lim);
			if (mode.equals("L")) { pc = library(pc, false); mode = "r"; }
			else if (mode.equals("r") || mode.equals("h") || mode.equals("l")) {
				int q = rplStep(pc, lim);
				if (q == pc) { mode = targets.contains(pc) ? "c" : decideOrData(pc, lim); if (mode.equals("r")) mode = "x5"; }
				else pc = q;
			}
			else if (mode.equals("c")) {
				int[] r = asmRun(pc, lim);
				pc = r[0];
				mode = r[1] == 0 ? null : r[1] == 1 ? "c" : "r";
			}
			else { pc = dataRun(pc, mode, lim); mode = null; }
		}
	}
	String decide(int pc, int lim) {
		if (ok(pc, 5)) { int w = val(pc, 5); if (w == dupAndThen || w == pc + 5 || PRO.containsKey(w)) return "r"; }
		return decideOrData(pc, lim);
	}
	String decideOrData(int pc, int lim) { return targets.contains(pc) || looksLikeCode(pc, lim) ? "c" : "x5"; }

	boolean looksLikeCode(int pc, int lim) {
		if (ok(pc, 4) && val(pc, 4) == 0) return false;		// zero padding would read as RTNSXM RTNSXM...
		int i = Arrays.binarySearch(symAddrs, pc + 1);
		if (i < 0) i = -i - 1;
		int s = i < symAddrs.length ? symAddrs[i] : -1;
		if (s < 0 || s > lim) {
			int good = 0, p = pc, ends = 0;
			for (int k = 0; k < 8 && p <= lim; k++) {
				Ins q = decode(p);
				if (q.kind == 'b') return false;
				if (q.kind == 'e') ends++;
				if (nib[p] == 0 && nib[p + 1] == 0) { p += q.n; continue; }
				good++;
				p += q.n + (q.yes ? 2 : 0);
			}
			return good - ends > 2;
		}
		int p = pc; Ins last = null;
		while (p < s) { last = decode(p); if (last.kind == 'b') return false; p += last.n + (last.yes ? 2 : 0); }
		if (p != s || last == null || last.yes || last.kind != 'e') return false;
		if ((s - pc) % 5 == 0) {
			boolean all = true;
			for (int q = pc; q < s; q += 5) all &= isWord(val(q, 5), q);
			if (all) return false;
		}
		return true;
	}

	/** returns {next pc, mode}: mode 0 unknown, 1 code, 2 RPL */
	int[] asmRun(int pc, int lim) {
		int pending = pc;
		boolean first = true;
		while (pc < lim) {
			if (!first && formats.containsKey(pc)) return new int[] { pc, 1 };
			first = false;
			Ins i = decode(pc);
			if (i.kind == 'b') { dat(pc, 1, "invalid opcode"); pc++; continue; }
			int len = i.n + (i.yes ? 2 : 0);
			if (pc + len > lim) { dat(pc, lim - pc, null); return new int[] { lim, 1 }; }
			insns.put(pc, len);
			int t = i.target;
			if (i.yes) { int o = sval(pc + i.n, 2); t = o == 0 ? -1 : pc + i.n + o; }
			if (t > pc) targets.add(t);
			boolean rel = t >= 0 && !(nib[pc] == 8 && (nib[pc + 1] == 13 || nib[pc + 1] == 15));
			pc += len;
			if (rel && t >= pc && t < lim && t - pc < 0x8000) pending = Math.max(pending, t);
			if (i.kind == 'C') {
				if (rel && t > pc && isCRSTK(t)) {	// GOSUB over inline data, popped with C=RSTK
					formats.putIfAbsent(t, "c");
					if (!formats.containsKey(pc)) {
						String m = decide(pc, limit(pc));
						if (m.equals("r")) return new int[] { pc, 2 };
						if (m.equals("x5")) { formats.put(pc, m); return new int[] { pc, 0 }; }
					}
					return new int[] { pc, 1 };
				}
				callTargets.add(t);
			}
			if (i.kind == 'e') {
				int w = ok(pc, 5) ? val(pc, 5) : -1;
				if (w == pc + 5 || PRO.containsKey(w) || w == dupAndThen) return new int[] { pc, 2 };
				if (pc > pending) return new int[] { pc, 0 };
			}
		}
		return new int[] { pc, 1 };
	}

	/** consumes one RPL element; returns pc unchanged if it is not RPL */
	int rplStep(int pc, int lim) {
		if (pc + 5 > lim) { dat(pc, lim - pc, null); return lim; }
		int w = val(pc, 5);
		if (w == pc + 5 && !PRO.containsKey(w)) {
			primitives.add(pc);
			formats.putIfAbsent(pc + 5, "c");
			return pc + 5;
		}
		if (!PRO.containsKey(w)) {
			W c = classify(sym(w));
			if ((c == W.GOTO || c == W.IFGO) && pc + 10 <= lim) { addNode(new Node(pc, 10, w)); return pc + 10; }
			if (!isWord(w, pc) && !(formats.containsKey(pc) && formats.get(pc).equals("r"))) return pc;
			addNode(new Node(pc, 5, w));
			return pc + 5;
		}
		if (w == SEMI) {
			addNode(new Node(pc, 5, w));
			if (!stack.isEmpty()) { Node n = stack.pop(); n.end = pc + 5; }
			return pc + 5;
		}
		if (w == DOCOL || w == DOLIST || w == DOSYMB || w == DOTAG || w == DOEXT) {
			int h = 5;
			if (w == DOTAG) h = 7 + 2 * val(pc + 5, 2);
			if (w == DOEXT) { int t = val(pc + 5, 5); h = t == DOREAL ? 26 : t == DOEREL ? 31 : 10; }
			if (pc + h > lim) { dat(pc, lim - pc, null); return lim; }
			Node n = new Node(pc, h, w);
			n.kids = new ArrayList<>();
			addNode(n);
			stack.push(n);
			return pc + h;
		}
		int size = objectSize(pc, w);
		if (size < 0 || pc + size > END) return pc;
		if (pc + size > lim && w != DOLIB && w != DOCODE) { dat(pc, lim - pc, null); return lim; }
		if (w == DOLIB) return library(pc, true);
		Node n = new Node(pc, size, w);
		addNode(n);
		if (w == DOCODE) {
			bounds.push(new int[] { pc + size, stack.size() });
			formats.putIfAbsent(pc + size, "r");
			formats.putIfAbsent(pc + 10, "c");
			return pc + 10;
		}
		if (w == DOHSTR && linkLib.containsKey(pc)) linkTable(pc, size, linkLib.get(pc));
		return pc + size;
	}
	int objectSize(int a, int w) {
		switch (w) {
			case DOBINT: return 10; case DOREAL: return 21; case DOEREL: return 26; case DOCMP: return 37;
			case DOECMP: return 47; case DOCHAR: return 7; case DOACPTR: return 15; case DOROMP: return 11;
			case DOIDNT: case DOLAM: return 7 + 2 * val(a + 5, 2);
			case DORRP: return -1;
		}
		if (!ok(a, 10)) return -1;
		int l = val(a + 5, 5);
		return l < 5 ? -1 : 5 + l;
	}
	void linkTable(int pc, int size, int lib) {
		for (int a = pc + 10, c = 0; a + 5 <= pc + size; a += 5, c++) {
			int t = a + sval(a, 5);
			if (ok(t, 5)) { romptrAddr.put(lib << 12 | c, t); }
		}
	}
	int library(int pc, boolean hdr) {
		int a = pc;
		if (hdr) { dat(a, 5, "DOLIB", null, "saddr"); a += 5; }
		int endLib = a + val(a, 5);
		dat(a, 5, "library length", null, "hex5"); a += 5;
		int n = val(a, 2);
		dat(a, 2, "title length " + n, null, "hex2"); a += 2;
		if (n > 0) { dat(a, 2 * n + 2, "title \"" + text(a, n) + "\"", null, "title"); a += 2 * n + 2; }
		int id = val(a, 3);
		dat(a, 3, String.format("library number %03X", id), null, "hex3"); a += 3;
		String[] what = { "hash table", "message table", "link table", "configuration object" };
		for (int i = 0; i < 4; i++, a += 5) {
			int o = sval(a, 5);
			dat(a, 5, what[i], o == 0 ? null : a + o, "hex5");
			if (o == 0) continue;
			formats.putIfAbsent(a + o, i == 0 ? "h" : i == 2 ? "l" : "r");
			if (i == 2) {
				linkLib.put(a + o, id);
				if (val(a + o, 5) == DOHSTR) linkTable(a + o, 5 + val(a + o + 5, 5), id);
			}
		}
		if (hdr) formats.putIfAbsent(endLib - 4, "x4");
		formats.putIfAbsent(a, "r");
		formats.putIfAbsent(endLib, "r");
		return a;
	}

	// data formats: [rep]x|y|d|a|g|p...[width], groups in parentheses
	static final Pattern ITEM = Pattern.compile("(\\d*)([A-Za-z])(\\d*)");
	static List<String> split(String s) {
		List<String> r = new ArrayList<>(); int d = 0, b = 0;
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			if (c == '(') d++; else if (c == ')') d--; else if (c == ',' && d == 0) { r.add(s.substring(b, i)); b = i + 1; }
		}
		r.add(s.substring(b));
		return r;
	}
	int dataRun(int pc, String fmt, int lim) {
		while (pc < lim) {
			int q = runItems(fmt, pc, lim);
			if (q == pc) { dat(pc, lim - pc, null); return lim; }
			pc = q;
			if (formats.higherKey(pc - 1) != null && !bounds.isEmpty() && lim == bounds.peek()[0]) continue;
			if (formats.higherKey(pc - 1) == null) break;
		}
		return pc;
	}
	int runItems(String fmt, int pc, int lim) {
		for (String p : split(fmt)) {
			Matcher g = Pattern.compile("(\\d*)\\((.*)\\)").matcher(p);
			boolean grp = g.matches();
			Matcher m = grp ? g : ITEM.matcher(p);
			if (!grp && !m.matches()) return pc;
			int rep = m.group(1).isEmpty() ? 1 : Integer.parseInt(m.group(1));
			for (int i = 0; i < rep && pc < lim; i++) {
				if (grp) { pc = runItems(m.group(2), pc, lim); continue; }
				char c = m.group(2).charAt(0);
				int w = m.group(3).isEmpty() ? 5 : Integer.parseInt(m.group(3));
				int n = c == 'a' ? 2 * w : c == 'p' ? 11 : w;
				if (pc + n > lim) { dat(pc, lim - pc, null); return lim; }
				if (c == 'a') dat(pc, n, "\"" + text(pc, w) + "\"", null, "sstring");
				else if (c == 'y') dat(pc, n, "relative offset", pc + sval(pc, Math.min(n, 5)), n <= 5 ? "hex" + n : null);
				else if (c == 'g') { StringBuilder b = new StringBuilder(); for (int k = 0; k < Math.min(n, 34); k++) for (int j = 0; j < 4; j++) b.append((nib[pc + k] >> j & 1) != 0 ? '#' : '.'); dat(pc, n, b.toString()); }
				else if (c == 'p') dat(pc, n, romName(val(pc + 5, 3) << 12 | val(pc + 8, 3)), null, "obj:" + val(pc, 5));
				else dat(pc, n, n <= 5 ? String.format("#%0" + n + "X%s", val(pc, n), n == 5 && val(pc, 5) > 0xff && sym(val(pc, 5)) != null ? " =" + sym(val(pc, 5)) : "") : hex(pc, Math.min(n, 48)), n == 5 && val(pc, 5) > 0xff && sym(val(pc, 5)) != null ? Integer.valueOf(val(pc, 5)) : null);
				pc += n;
			}
		}
		return pc;
	}
	String romName(int k) { String s = romptr.get(k); return String.format("ROMPTR %03X %03X%s", k >> 12, k & 0xfff, s == null ? "" : " " + s); }

	// ------------------------------------------------------------------ RPL control flow
	static final int NEXT = 0, RET = 1, GO = 2;
	static class Flow { int cls, act, tgt, no; int len = 5; }
	TreeMap<Integer, Flow> flows = new TreeMap<>();
	Map<Integer, Integer> rplFunctions = new TreeMap<>();	// entry -> end
	Set<Integer> codeObjects = new TreeSet<>();
	Set<Node> consumed = new HashSet<>();

	void secondary(List<Node> seq, int from, Node self, int[] exit) { secondary(seq, exit, null); }
	/** outer = {address if true, address if false} when this secondary runs inline and may act as a case word */
	void secondary(List<Node> seq, int[] exit, int[] outer) {
		int from = 0;
		// exit = {RET} or {GO, address}: where this secondary's SEMI leads
		int n = seq.size();
		Deque<Integer> loops = new ArrayDeque<>();
		Map<Integer, int[]> act = new HashMap<>();	// index -> forced successor
		for (int i = from; i < n; i++) {
			Node e = seq.get(i);
			Flow f = new Flow();
			int next = i + 1 < n ? seq.get(i + 1).a : e.end;
			int[] go = act.get(i);
			W c = PRO.containsKey(e.word) ? W.CALL : classify(sym(e.word));
			boolean lits = PRO.containsKey(e.word);
			boolean two = i + 2 < n, three = i + 3 < n;
			int skip1 = two ? seq.get(i + 2).a : -1;
			if (e.word == SEMI) { f.cls = 1; if (go == null) go = exit; }
			else if (e.word == DOCOL) {
				f.cls = 1;
				int[] x = go != null ? go : new int[] { GO, next };
				flows.put(e.a, f);
				int[] o = null;
				if (two) for (Node k : e.kids) if (classify(sym(k.word)) == W.COLACASE) o = new int[] { next, skip1 };
				if (o != null) act.put(i + 1, exit);
				secondary(e.kids, x, o);
				continue;
			}
			else if (lits) literal(e, f);
			else switch (c) {
				case QUOTE:
					if (i + 1 < n && seq.get(i + 1).word != SEMI) {
						Node q = seq.get(i + 1);
						boolean ptr = !PRO.containsKey(q.word) && q.len == 5;
						if (ptr) { f.cls = 5; f.len = 10; }
						else { f.cls = 4; f.no = q.a; object(q); }
						consumed.add(q);
						next = two ? seq.get(i + 2).a : q.end;
						if (!ptr && go == null) go = new int[] { GO, next };
						flows.put(e.a, f);
						setAct(f, e, go, next);
						i++;
						continue;
					}
					break;
				case COLA: f.cls = 1; act.put(i + 1, exit); break;
				case COLAX: act.put(i + 1, exit); break;
				case EXIT: if (go == null) go = exit; break;
				case COLACASE:
					if (outer != null) { f.cls = 3; f.no = outer[1]; go = new int[] { GO, outer[0] }; }
					else if (go == null) go = exit;
					break;
				case REQCASE:		// takes the next object as a quoted argument, then acts like case
					if (three) {
						Node q = seq.get(i + 1);
						f.cls = 3;
						if (!PRO.containsKey(q.word) && q.len == 5) { f.cls = 14; f.len = 10; } else object(q);
						f.no = seq.get(i + 3).a;
						act.put(i + 2, exit);
						flows.put(e.a, f);
						setAct(f, e, new int[] { GO, skip1 }, skip1);
						i++;
						continue;
					}
					break;
				case SKIP: if (two) { f.cls = 1; go = new int[] { GO, skip1 }; } break;
				case BEGIN: f.cls = 1; loops.push(next); break;
				case DO: loops.push(next); break;
				case AGAIN: case REPEAT: if (!loops.isEmpty()) { f.cls = 1; go = new int[] { GO, loops.pop() }; } break;
				case UNTIL: case LOOP: if (!loops.isEmpty()) { f.cls = 3; f.no = loops.pop(); } break;
				case WHILE: if (three) { f.cls = 3; f.no = seq.get(i + 3).a; } break;
				case CASE: if (two) { f.cls = 3; f.no = skip1; act.put(i + 1, exit); } break;
				case EXITIF: if (i + 1 < n) { f.cls = 3; f.no = next; go = exit; } break;
				case SKIPIF: if (two) { f.cls = 3; f.no = skip1; } break;
				case ITE: if (three) { f.cls = 3; f.no = skip1; act.put(i + 1, go != null ? go : new int[] { GO, seq.get(i + 3).a }); if (go != null) act.put(i + 2, go); go = null; } break;
				case COLAITE: if (two) { f.cls = 3; f.no = skip1; act.put(i + 1, exit); act.put(i + 2, exit); } break;
				case GOTO: f.cls = 10; f.len = 10; break;
				case IFGO: f.cls = 11; f.len = 10; break;
				case DISPATCH:
					flows.put(e.a, f);
					for (i++; i + 1 < n && seq.get(i + 1).word != SEMI; i += 2) {
						Node ty = seq.get(i), o = seq.get(i + 1);
						int tv = ty.word == DOBINT ? val(ty.a + 5, 5) : ok(ty.word, 10) && val(ty.word, 5) == DOBINT ? val(ty.word + 5, 5) : -1;
						if (tv < 0) break;
						Flow tf = new Flow();
						tf.cls = ty.word == DOBINT ? 12 : 13;
						tf.tgt = tv;
						tf.len = ty.len;
						tf.no = seq.get(i + 2 < n ? i + 2 : n - 1).a;
						flows.put(ty.a, tf);
						act.put(i + 1, exit);
						Flow of = new Flow();
						if (o.word == DOCOL) { of.cls = 1; flows.put(o.a, of); secondary(o.kids, 0, o, exit); }
						else { if (PRO.containsKey(o.word)) literal(o, of); flows.put(o.a, of); setAct(of, o, exit, o.end); }
					}
					i--;
					continue;
				default:
			}
			flows.put(e.a, f);
			setAct(f, e, go, next);
		}
	}
	void setAct(Flow f, Node e, int[] go, int next) {
		if (go != null && go[0] == RET) f.act = RET;
		else {
			int t = go != null ? go[1] : next;
			if (t != e.a + f.len) { f.act = GO; f.tgt = t; }
		}
	}
	void literal(Node e, Flow f) {
		switch (e.word) {
			case DOBINT: f.cls = 6; f.len = 10; return;
			case DOCHAR: f.cls = 7; f.len = 7; return;
			case DOROMP: f.cls = 8; f.len = 11; return;
			case DOCODE: f.cls = 9; f.no = e.a + 10; codeObjects.add(e.a + 10); return;
		}
		f.cls = 2;
		if (e.kids != null) { for (Node k : e.kids) object(k); if (e.len > 5) dat(e.a + 5, e.len - 5, describe(e), null, "body:" + e.word); }
		else dat(e.a + 5, e.len - 5, describe(e), null, "body:" + e.word);
	}
	/** an object that is not executed in place: top level, list member, or quoted */
	void object(Node e) {
		if (e.word == DOCOL) {
			rplFunctions.put(e.a, e.end);
			Flow f = new Flow(); f.cls = 1;
			flows.put(e.a, f);
			secondary(e.kids, 0, e, new int[] { RET });
		}
		else if (e.word == DOCODE) { dat(e.a, 10, "DOCODE", null, "obj:" + DOCODE); codeObjects.add(e.a + 10); }
		else if (e.kids != null) { dat(e.a, e.len, describe(e), null, "list:" + e.word); for (Node k : e.kids) object(k); }
		else if (PRO.containsKey(e.word)) dat(e.a, e.len, describe(e), null, "obj:" + e.word);
		else dat(e.a, e.len, "=" + (sym(e.word) == null ? String.format("%05X", e.word) : sym(e.word)), e.word, "saddr");
	}
	/** Objects that threads refer to by address (ONE, strings, lists...) run as one-element functions. */
	void constantObjects() {
		Map<Integer, Node> byAddr = new HashMap<>();
		collect(roots, byAddr);
		Set<Integer> used = new TreeSet<>();
		for (Map.Entry<Integer, Flow> m : flows.entrySet()) { int c = m.getValue().cls; if (c == 0 || c == 3 || c == 11) used.add(val(m.getKey(), 5)); }
		for (int w : used) {
			Node e = byAddr.get(w);
			if (e != null && e.word == DOCOL && flows.containsKey(w) && !rplFunctions.containsKey(w)) { rplFunctions.put(w, e.end); continue; }
			if ((e == null || e.len == 5 && !PRO.containsKey(e.word)) && data.containsKey(w) && ok(w, 5) && !flows.containsKey(w)) {
				// an object whose first word points at its code: DupAndThen, or a shared routine
				int v = val(w, 5);
				if (v == dupAndThen) { flows.put(w, new Flow()); rplFunctions.put(w, w + 5); }
				else if (insns.containsKey(v)) { jumpHeaders.put(w, v); rplFunctions.put(w, w + 5); }
				else continue;
				data.remove(w);
				constants++;
				continue;
			}
			if (e == null || flows.containsKey(w) || !PRO.containsKey(e.word) || e.word == SEMI || e.word == DOCOL) continue;
			Flow f = new Flow();
			data.remove(w);
			boolean kids = e.kids != null;
			if (kids) { f.cls = 2; if (e.len > 5) dat(w + 5, e.len - 5, describe(e), null, "body:" + e.word); }
			else literal(e, f);
			if (e.word == DOCODE) dat(w + 5, 5, "code length", null, "hex5");
			f.act = RET;
			flows.put(w, f);
			rplFunctions.put(w, w + f.len);
			constants++;
		}
	}
	/** Shared thread tails that are only reached by GOTO: no DOCOL in front, so they look like pointer tables. */
	void gotoTargets() {
		Map<Integer, Integer> index = new HashMap<>();
		for (int i = 0; i < roots.size(); i++) index.put(roots.get(i).a, i);
		for (boolean again = true; again;) {
			again = false;
			for (Map.Entry<Integer, Flow> m : new ArrayList<>(flows.entrySet())) {
				int c = m.getValue().cls;
				if (c != 10 && c != 11) continue;
				int t = val(m.getKey() + 5, 5);
				Integer i = index.get(t);
				if (i == null || flows.containsKey(t)) continue;
				int j = i;
				while (j < roots.size() && roots.get(j).word != SEMI && classify(sym(roots.get(j).word)) != W.GOTO && (j == i || roots.get(j).a == roots.get(j - 1).end)) j++;
				if (j >= roots.size()) continue;
				List<Node> seq = roots.subList(i, j + 1);
				for (Node n : seq) data.remove(n.a);
				secondary(seq, new int[] { RET }, null);
				again = true;
			}
		}
	}
	int constants;
	Map<Integer, Integer> jumpHeaders = new TreeMap<>();
	void collect(List<Node> l, Map<Integer, Node> m) { for (Node e : l) { m.put(e.a, e); if (e.kids != null) collect(e.kids, m); } }

	void topLevel() {
		for (int i = 0; i < roots.size(); i++) {
			Node e = roots.get(i);
			if (e.word == dupAndThen && (primitives.contains(e.a + 5) || ok(e.a, 10) && val(e.a + 5, 5) == DOCOL)) {
				flows.put(e.a, new Flow());		// DUP, then run the object that follows
				rplFunctions.put(e.a, e.end);
				continue;
			}
			if (e.word == dupAndThen) {		// "DupAndThen" objects: a thread without its DOCOL
				int j = i;
				while (j < roots.size() && roots.get(j).word != SEMI && (j == i || roots.get(j).a == roots.get(j - 1).end)) j++;
				if (j < roots.size() && roots.get(j).word == SEMI) {
					rplFunctions.put(e.a, roots.get(j).end);
					secondary(roots.subList(i, j + 1), 0, null, new int[] { RET });
					i = j;
					continue;
				}
			}
			object(e);
		}
	}

	String real(int a, boolean ext) {
		int ed = ext ? 5 : 3, md = ext ? 15 : 12;
		String e = new StringBuilder(hex(a, ed)).reverse().toString(), m = new StringBuilder(hex(a + ed, md)).reverse().toString();
		int s = nib[a + ed + md];
		if (!(e + m).matches("\\d+") || s != 0 && s != 9) return "?";
		int x = Integer.parseInt(e), lim = ext ? 100000 : 1000;
		if (x >= lim / 2) x -= lim;
		String d = m.replaceAll("0+$", "");
		if (d.isEmpty()) return "0";
		return new java.math.BigDecimal((s == 9 ? "-" : "") + d.charAt(0) + (d.length() > 1 ? "." + d.substring(1) : "") + "E" + x).stripTrailingZeros().toString();
	}
	String describe(Node e) {
		int a = e.a;
		switch (e.word) {
			case DOBINT: return String.format("BINT #%05X (%d)", val(a + 5, 5), val(a + 5, 5));
			case DOREAL: return "% " + real(a + 5, false);
			case DOEREL: return "%% " + real(a + 5, true);
			case DOCMP: return "C% " + real(a + 5, false) + " " + real(a + 21, false);
			case DOECMP: return "C%% " + real(a + 5, true) + " " + real(a + 26, true);
			case DOCHAR: return "CHR \"" + text(a + 5, 1) + "\"";
			case DOCSTR: { int n = (e.len - 10) / 2; return "$ \"" + text(a + 10, Math.min(n, 200)) + "\""; }
			case DOHSTR: return "HXS " + (e.len - 10) + " nibbles" + (e.len <= 58 ? ": " + hex(a + 10, e.len - 10) : "");
			case DOIDNT: return "ID " + text(a + 7, val(a + 5, 2));
			case DOLAM: return "LAM " + text(a + 7, val(a + 5, 2));
			case DOROMP: return romName(val(a + 5, 3) << 12 | val(a + 8, 3));
			case DOGROB: return ok(a, 20) ? "GROB " + val(a + 15, 5) + "x" + val(a + 10, 5) : "GROB";
			case DOLIST: return "{"; case DOSYMB: return "SYMBOL";
			case DOTAG: return "TAG " + text(a + 7, val(a + 5, 2));
			case DOEXT: { int t = val(a + 5, 5); return "UNIT " + (t == DOREAL ? real(a + 10, false) : t == DOEREL ? real(a + 10, true) : String.valueOf(sym(t))); }
			case SEMI: return ";";
		}
		return String.valueOf(PRO.get(e.word));
	}
	String label(Node e) {
		String d = describe(e).replaceAll("^(\\$|%%|%|C%%|C%) ", "").replaceAll("\\\\x[0-9A-F]{2}|\\\\n", "_").replaceAll("[^A-Za-z0-9]+", "_").replaceAll("^_+|_+$", "");
		if (d.length() > 28) d = d.substring(0, 28);
		String p;
		switch (e.word) {
			case DOCSTR: p = "str_"; break;
			case DOREAL: case DOEREL: p = "real_"; d = describe(e).replaceAll("^%+ ", "").replace('-', 'm').replace('.', 'p').replace("+", ""); break;
			case DOCMP: case DOECMP: p = "cplx_"; break;
			case DOIDNT: case DOLAM: case DOGROB: case DOTAG: p = ""; break;
			case DOLIST: p = "list"; d = ""; break;
			case DOHSTR: p = "hxs"; d = ""; break;
			case DOSYMB: p = "symb"; d = ""; break;
			default: p = PRO.getOrDefault(e.word, "OBJ").substring(2).toLowerCase(); d = "";
		}
		return String.format("%s%s_%05X", p, d, e.a);
	}

	// ------------------------------------------------------------------ input files
	static final Pattern LINE = Pattern.compile("([0-9A-Fa-f]+)([=:,@])(.*?)\\s*");
	interface LineFn { void f(int a, char k, String s); }
	void read(File dir, String name, LineFn fn) throws IOException {
		File f = new File(dir, name);
		if (!f.exists()) { println("WARNING: " + f + " not found"); return; }
		try (BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(f), StandardCharsets.ISO_8859_1))) {
			for (String l; (l = r.readLine()) != null;) {
				Matcher m = LINE.matcher(l);
				if (m.matches()) fn.f(Integer.parseInt(m.group(1), 16), m.group(2).charAt(0), m.group(3));
			}
		}
	}
	void loadDatabases(File dir) throws IOException {
		Map<Integer, List<String>> ramSyms = new TreeMap<>();
		if (dir != null) {
			read(dir, "symbols.gx", (a, k, s) -> {
				s = s.replaceAll("\\s+", "_");
				if (a > 0xFFFFF) romptr.put(a & 0xFFFFFF, s);
				else if (k == '@') ramSyms.computeIfAbsent(a, x -> new ArrayList<>()).add(s);
				else if (k != ':') {
					List<String> l = syms.computeIfAbsent(a, x -> new ArrayList<>());
					if (k == '=' && symKind.getOrDefault(a, ',') != '=') { l.add(0, s); symKind.put(a, '='); } else l.add(s);
				}
				if (a <= 0xFFFFF && k != ':') byName.putIfAbsent(s, a);
			});
			read(dir, "formats.gx", (a, k, s) -> formats.put(a, s));
			read(dir, "comments.gx", (a, k, s) -> commentLines.add(new Object[] { a, k, s }));
		}
		for (Map.Entry<Integer, String> e : PRO.entrySet()) addCore(e.getKey(), e.getValue());
		if (syms.size() < 100) for (int i = 0; i < CORE.length; i += 2) addCore((Integer) CORE[i], (String) CORE[i + 1]);
		if (byName.containsKey("DupAndThen")) dupAndThen = byName.get("DupAndThen");
		ramNames = ramSyms;
	}
	Map<Integer, List<String>> ramNames = new TreeMap<>();
	void addCore(int a, String n) {
		List<String> l = syms.computeIfAbsent(a, x -> new ArrayList<>());
		l.remove(n); l.add(0, n); byName.put(n, a);
	}

	// ------------------------------------------------------------------ other ROM revisions
	/** ROM revision letter from the "HP48-R" version string, or 0 */
	char revision(byte[] n) {
		int[] k = { 8, 4, 0, 5, 4, 3, 8, 3, 13, 2 };	// "HP48-"
		for (int a = 0; a + 12 <= n.length; a++) {
			int i = 0;
			while (i < k.length && n[a + i] == k[i]) i++;
			if (i == k.length) { char c = (char) (n[a + 10] | n[a + 11] << 4); if (c >= 'A' && c <= 'Z') return c; }
		}
		return 0;
	}
	static int same(byte[] r, int a, byte[] m, int b, int w) {
		if (a < 0 || b < 0 || a + w > r.length || b + w > m.length) return 0;
		int s = 0;
		for (int i = 0; i < w; i++) if (r[a + i] == m[b + i]) s++;
		return s;
	}
	/**
	 * decomp48's databases describe revision R.  Most code in the other G/GX revisions is the same but
	 * moved, so line the two images up and carry every entry over; entries whose surroundings do not
	 * match are dropped and the walker works those places out by itself.
	 */
	void portFromR(byte[] r) {
		final int RANGE = 0x18000;
		int[] delta = new int[r.length];
		Arrays.fill(delta, Integer.MIN_VALUE);
		monitor.initialize(r.length, "Aligning this ROM with revision R");
		int d = 0, a = 0, start = 0, lost = 0, prev = 0;
		while (a + 48 < r.length && !monitor.isCancelled()) {
			if ((a & 0xfff) == 0) monitor.setProgress(a);
			if (same(r, a, nib, a + d, 48) >= 34) { Arrays.fill(delta, a, a + 8, d); a += 8; continue; }
			int bs = 0, bd = 0;
			for (int k = -RANGE; k <= RANGE; k++) {
				if (same(r, a, nib, a + k, 24) < 17 || same(r, a, nib, a + k, 48) < 36) continue;
				int q = same(r, a, nib, a + k, 200);
				if (q > bs || q == bs && Math.abs(k - d) < Math.abs(bd - d)) { bs = q; bd = k; }
			}
			if (bs >= 130 && bd != d) {
				// the shift happened somewhere in the last few dozen nibbles: put the seam where it fits best
				int cut = a, best = -1, lo = Math.max(0, a - 48);
				for (int c = lo; c <= a; c++) {
					int q = same(r, lo, nib, lo + d, c - lo) + same(r, c, nib, c + bd, a - c);
					if (q >= best) { best = q; cut = c; }
				}
				d = bd;
				Arrays.fill(delta, cut, a, d);
				continue;
			}
			lost += 8; a += 8;
		}
		int kept = 0, dropped = 0;
		TreeMap<Integer, String> f2 = new TreeMap<>();
		for (Map.Entry<Integer, String> e : formats.entrySet()) {
			int t = move(r, delta, e.getKey(), e.getValue().equals("r") || e.getValue().equals("c"));
			if (t < 0) { dropped++; continue; }
			f2.put(t, e.getValue()); kept++;
		}
		formats = f2;
		Map<Integer, List<String>> s2 = new TreeMap<>();
		for (Map.Entry<Integer, List<String>> e : syms.entrySet()) {
			int o = e.getKey(), t = o < 0x140 || o >= r.length ? o : move(r, delta, o, true);
			// supported entry points keep their address in every revision
			if (t < 0 && symKind.getOrDefault(o, ',') == '=') t = o;
			if (t < 0) { dropped++; for (String n : e.getValue()) byName.remove(n); continue; }
			kept++;
			s2.computeIfAbsent(t, x -> new ArrayList<>()).addAll(e.getValue());
			for (String n : e.getValue()) byName.put(n, t);
		}
		syms = s2;
		List<Object[]> c2 = new ArrayList<>();
		for (Object[] c : commentLines) {
			int o = (Integer) c[0], t = o < 0x140 ? o : move(r, delta, o, false);
			if (t < 0) { dropped++; continue; }
			kept++;
			c2.add(new Object[] { t, c[1], c[2] });
		}
		commentLines = c2;
		println(String.format("Ported the revision R database: %d entries carried over, %d dropped, %.1f%% of the ROM aligned",
			kept, dropped, 100.0 * (r.length - lost) / r.length));
	}
	/** new address of R address o, or -1 if the place looks different in this ROM */
	int move(byte[] r, int[] delta, int o, boolean object) {
		if (o < 0 || o + 24 > r.length || delta[o] == Integer.MIN_VALUE) return -1;
		int t = o + delta[o];
		if (!ok(t, 24) || same(r, o, nib, t, 24) < 12) return -1;
		if (object) {		// the first word must have the same nature
			int w = 0, v = val(t, 5);
			for (int i = 4; i >= 0; i--) w = w << 4 | r[o + i];
			if ((w == o + 5) != (v == t + 5)) return -1;
			if (PRO.containsKey(w) != PRO.containsKey(v)) return -1;
		}
		return t;
	}

	// ------------------------------------------------------------------ Ghidra side
	byte[] imported() throws Exception {
		MemoryBlock b = currentProgram.getMemory().getBlock(toAddr(0));
		if (b == null || !b.isInitialized()) throw new Exception("No ROM at address 0: import the dump as Raw Binary at base address 0");
		byte[] raw = new byte[(int) b.getSize()];
		b.getBytes(b.getStart(), raw);
		return raw;
	}
	static byte[] expand(byte[] raw) {
		boolean nibbles = true;
		for (byte x : raw) if ((x & 0xF0) != 0) { nibbles = false; break; }
		if (nibbles) return raw;
		boolean swapped = raw.length > 1 && (raw[0] & 0xff) == 0x23 && (raw[1] & 0xff) == 0x69;	// high nibble first
		byte[] o = new byte[raw.length * 2];
		for (int i = 0; i < raw.length; i++) {
			int lo = raw[i] & 15, h = raw[i] >> 4 & 15;
			o[2 * i] = (byte) (swapped ? h : lo);
			o[2 * i + 1] = (byte) (swapped ? lo : h);
		}
		return o;
	}
	void block(String name, int from, int len, int off, boolean overlay, String comment) throws Exception {
		MemoryBlock b = currentProgram.getMemory().createInitializedBlock(name, toAddr(from), new ByteArrayInputStream(nib, off, len), len, monitor, overlay);
		// Flagged writable on purpose: otherwise the decompiler replaces ROM tables by their raw
		// one-nibble-per-byte contents instead of showing the symbol
		b.setPermissions(true, true, true);
		b.setComment(comment);
	}
	void memoryMap() throws Exception {
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) currentProgram.getMemory().removeBlock(b, monitor);
		int low = Math.min(END, 0x80000);
		block("ROM_0", 0, 0x100, 0, false, "ROM below the I/O registers");
		MemoryBlock io = currentProgram.getMemory().createUninitializedBlock("IO", toAddr(0x100), 0x40, false);
		io.setPermissions(true, true, false);
		io.setVolatile(true);
		io.setComment("Memory-mapped hardware registers (hide the ROM nibbles underneath)");
		block("ROM_IOSHADOW", 0x100, 0x40, 0x100, true, "ROM nibbles hidden by the I/O registers");
		block("ROM", 0x140, low - 0x140, 0x140, false, "ROM, lower 256K");
		MemoryBlock r = currentProgram.getMemory().createUninitializedBlock("RAM", toAddr(low), END > 0x80000 ? 0x40000 : 0x10000, false);
		r.setPermissions(true, true, true);
		r.setComment("System RAM at its usual address");
		if (END > 0x80000) {
			block("ROM_HI", 0x80000, END - 0x80000, 0x80000, true, "ROM, upper 256K: bank-switched, visible when RAM/ports are unmapped");
			hi = currentProgram.getMemory().getBlock("ROM_HI").getStart().getAddressSpace();
		}
	}

	Register reg(String n) { return currentProgram.getLanguage().getRegister(n); }
	void ctx(String r, int a, long v, int bits) throws Exception {
		Address p = at(a);
		currentProgram.getProgramContext().setValue(reg(r), p, p, BigInteger.valueOf(v & ((1L << bits) - 1)));
	}

	void putLabel(Address a, String n, boolean primary) {
		try {
			Symbol s = currentProgram.getSymbolTable().createLabel(a, n, SourceType.IMPORTED);
			if (primary) s.setPrimary();
		}
		catch (Exception e) { /* duplicate or illegal name: the address keeps its other labels */ }
	}

	DataType nibs(int n) { return n == 1 ? ByteDataType.dataType : new ArrayDataType(ByteDataType.dataType, n, 1); }

	void disassembleAll() throws Exception {
		Listing lst = currentProgram.getListing();
		Disassembler dis = Disassembler.getDisassembler(currentProgram, monitor, null);
		// threads first: each element is exactly one instruction
		monitor.initialize(flows.size(), "Marking RPL threads");
		AddressSet rpl = new AddressSet();
		for (Map.Entry<Integer, Flow> m : flows.entrySet()) {
			monitor.increment();
			int a = m.getKey(); Flow f = m.getValue();
			ctx("rmode", a, 1, 2);
			ctx("rcls", a, f.cls, 5);
			if (f.act != 0) ctx("nact", a, f.act, 2);
			if (f.act == GO) ctx("ntgt", a, f.tgt - a, 21);
			if (f.cls == 13) ctx("ntgt", a, f.tgt, 21);
			if (f.no != 0) ctx("ftgt", a, f.no - a, 21);
			rpl.add(at(a));
		}
		for (int a : primitives) { ctx("rmode", a, 2, 2); rpl.add(at(a)); }
		for (int a : jumpHeaders.keySet()) { ctx("rmode", a, 2, 2); ctx("nact", a, 2, 2); rpl.add(at(a)); }
		for (int a : insns.keySet()) {		// conditional jump as the last instruction of an object
			int e = a + insns.get(a);
			if ((nib[a] == 4 || nib[a] == 5) && val(a + 1, 2) != 0 && !insns.containsKey(e) && (flows.containsKey(e) || data.containsKey(e) || primitives.contains(e))) ctx("nact", a, 1, 2);
		}
		monitor.initialize(rpl.getNumAddresses(), "Disassembling RPL");
		for (Address a : rpl.getAddresses(true)) {
			monitor.increment();
			dis.disassemble(a, new AddressSet(a, a.add(11)), false);
		}
		// Saturn code: follow the flow from region starts, so that SETDEC/SETHEX is tracked
		AddressSet code = new AddressSet();
		for (Map.Entry<Integer, Integer> m : insns.entrySet()) code.add(at(m.getKey()), at(m.getKey() + m.getValue() - 1));
		monitor.initialize(insns.size(), "Disassembling Saturn code");
		for (int a : insns.keySet()) {
			monitor.increment();
			if (lst.getInstructionAt(at(a)) == null) dis.disassemble(at(a), code, true);
		}
		fixDecimalCallees(dis, code);
	}
	/** A routine whose callers are all in decimal mode runs in decimal mode itself. */
	void fixDecimalCallees(Disassembler dis, AddressSet code) throws Exception {
		Listing lst = currentProgram.getListing();
		Register dec = reg("decm");
		for (int pass = 0; pass < 6; pass++) {
			Map<Address, int[]> votes = new TreeMap<>();
			for (int a : insns.keySet()) {
				Instruction i = lst.getInstructionAt(at(a));
				if (i == null) continue;
				BigInteger v = i.getValue(dec, false);
				int d = v != null && v.intValue() != 0 ? 1 : 0;
				Address ft = i.getFallThrough();
				if (ft != null && (nib[a] != 0 || nib[a + 1] != 4 && nib[a + 1] != 5)) votes.computeIfAbsent(ft, x -> new int[2])[d]++;
				for (Address t : i.getFlows()) votes.computeIfAbsent(t, x -> new int[2])[d]++;
			}
			int n = 0;
			for (Map.Entry<Address, int[]> m : votes.entrySet()) {
				if (m.getValue()[0] > 0 || m.getValue()[1] == 0) continue;
				Instruction i = lst.getInstructionAt(m.getKey());
				BigInteger v = i == null ? null : i.getValue(dec, false);
				if (i == null || v != null && v.intValue() != 0 || !code.contains(i.getAddress())) continue;
				// redo the straight-line run from here up to the next mode change
				Address s = i.getAddress(), e = s;
				for (Instruction j = i; j != null; j = j.getFallThrough() == null ? null : lst.getInstructionAt(j.getFallThrough())) {
					e = j.getMaxAddress();
					if (j.getMnemonicString().equals("SETHEX") || j.getMnemonicString().equals("SETDEC")) break;
				}
				lst.clearCodeUnits(s, e, false);
				currentProgram.getProgramContext().setValue(dec, s, e, BigInteger.ONE);
				dis.disassemble(s, new AddressSet(s, e), true);
				n++;
			}
			decFixed += n;
			if (n == 0) break;
		}
	}
	int decFixed;

	void makeData() throws Exception {
		Listing lst = currentProgram.getListing();
		ReferenceManager rm = currentProgram.getReferenceManager();
		rplTypes();
		monitor.initialize(data.size(), "Creating data");
		for (Map.Entry<Integer, Object[]> m : data.entrySet()) {
			monitor.increment();
			int a = m.getKey(), n = (Integer) m.getValue()[0];
			if (a < 0x140) continue;
			Integer r = (Integer) m.getValue()[2];
			String hint = (String) m.getValue()[3];
			if (!free(lst, a, n)) { dataFail++; continue; }
			if (typed(lst, a, n, hint, r)) dataTyped++;
			else {
				lst.clearCodeUnits(at(a), at(a + n - 1), false);
				try { make(lst, a, n, null); } catch (Exception e) { dataFail++; continue; }
			}
			String c = (String) m.getValue()[1];
			if (c != null) lst.setComment(at(a), CommentType.EOL, c);
			if (r != null && ok(r, 1)) rm.addMemoryReference(at(a), at(r), RefType.DATA, SourceType.ANALYSIS, 0);
		}
	}

	// ------------------------------------------------------------------ Saturn and RPL data types
	// The Saturn types (saddr, hex5, sreal, sstring, nibs ...) come with this extension (lib/Saturn.jar); they
	// read one nibble per byte.  Without them the data is made of plain byte arrays, as before.
	Map<String, DataType> sat = new HashMap<>();
	Map<Integer, DataType> rplStruct = new HashMap<>();
	DataType st(String name) {
		return sat.computeIfAbsent(name, k -> BuiltInDataTypeManager.getDataTypeManager().getDataType(CategoryPath.ROOT, k));
	}
	/** RPL object structures, added to the program's data types under /HP48 RPL. */
	void rplTypes() {
		if (st("saddr") == null) { println("WARNING: Saturn data types not found (lib/Saturn.jar): data stays untyped"); return; }
		DataTypeManager dtm = currentProgram.getDataTypeManager();
		CategoryPath cp = new CategoryPath("/HP48 RPL");
		Object[][] defs = {
			{ DOBINT, "RPL_bint", "binary integer", new Object[] { "hex5", "value" } },
			{ DOREAL, "RPL_real", "real number", new Object[] { "sreal", "value" } },
			{ DOEREL, "RPL_ereal", "extended real", new Object[] { "sereal", "value" } },
			{ DOCMP, "RPL_complex", "complex number", new Object[] { "sreal", "re", "sreal", "im" } },
			{ DOECMP, "RPL_ecomplex", "extended complex", new Object[] { "sereal", "re", "sereal", "im" } },
			{ DOCHAR, "RPL_char", "character", new Object[] { "satchar", "value" } },
			{ DOROMP, "RPL_romptr", "XLIB name: library number and command number", new Object[] { "hex3", "lib", "hex3", "cmd" } },
			{ DOCODE, "RPL_code", "code object header; the machine code follows", new Object[] { "hex5", "length" } },
			{ -1, "RPL_lenhdr", "object with a length field: string, hex string, grob, array, library...", new Object[] { "hex5", "length" } },
			{ -2, "RPL_namehdr", "identifier, local name or tag: name length in characters; the name follows", new Object[] { "hex2", "chars" } },
			{ -3, "RPL_grobhdr", "graphics object header; the bits follow, rows padded to whole bytes", new Object[] { "hex5", "length", "hex5", "height", "hex5", "width" } },
		};
		for (Object[] d : defs) {
			StructureDataType sd = new StructureDataType(cp, (String) d[1], 0, dtm);
			sd.setDescription("RPL " + d[2]);
			sd.add(st("saddr"), 5, "prolog", null);
			Object[] f = (Object[]) d[3];
			for (int i = 0; i < f.length; i += 2) sd.add(st((String) f[i]), (String) f[i + 1], null);
			rplStruct.put((Integer) d[0], dtm.addDataType(sd, DataTypeConflictHandler.REPLACE_HANDLER));
		}
	}
	static final Set<Integer> LENGTHED = Set.of(DOCSTR, DOHSTR, DOGROB, DOARRY, DOLNKARRY, DOLIB, DOBAK, DOEXT0, DOCODE);
	static final Set<Integer> NAMED = Set.of(DOIDNT, DOLAM, DOTAG);
	boolean free(Listing lst, int a, int n) {
		CodeUnit u = lst.getCodeUnitContaining(at(a));
		if (u instanceof Instruction || u instanceof Data && ((Data) u).isDefined()) return false;
		Data d = lst.getDefinedDataAfter(at(a));
		Instruction i = lst.getInstructionAfter(at(a));
		long end = at(a).getOffset() + n;
		if (d != null && d.getAddress().getAddressSpace() == at(a).getAddressSpace() && d.getAddress().getOffset() < end) return false;
		if (i != null && i.getAddress().getAddressSpace() == at(a).getAddressSpace() && i.getAddress().getOffset() < end) return false;
		return true;
	}
	/** One data unit: a Saturn type by name, or nibbles when name is null or the type is missing. */
	void make(Listing lst, int a, int n, String name) throws Exception {
		DataType t = name == null ? null : st(name);
		if (t == null) {
			if (st("nibs") != null) lst.createData(at(a), st("nibs"), n);
			else lst.createData(at(a), nibs(n));
		}
		else if (t.getLength() > 0) lst.createData(at(a), t);
		else lst.createData(at(a), t, n);
	}
	/** Types data[a, a+n) by its hint; false if that does not fit (the caller then makes plain nibbles). */
	boolean typed(Listing lst, int a, int n, String hint, Integer ref) {
		try {
			if (st("saddr") == null) return false;
			if (hint == null) {
				if (n == 5 && ref != null) hint = "saddr";
				else if (Set.of(1, 2, 3, 4, 5, 8, 12, 16).contains(n)) hint = "hex" + n;
				else { make(lst, a, n, null); return true; }
			}
			if (hint.startsWith("obj:")) return object(lst, a, n, Integer.parseInt(hint.substring(4)));
			if (hint.startsWith("list:")) { make(lst, a, 5, "saddr"); return true; }	// the elements have their own entries
			if (hint.startsWith("body:")) return body(lst, a, n, Integer.parseInt(hint.substring(5)));
			if (hint.equals("title")) { make(lst, a, n - 2, "sstring"); make(lst, a + n - 2, 2, "hex2"); return true; }
			DataType t = st(hint);
			if (t == null || t.getLength() > 0 && t.getLength() != n) return false;
			make(lst, a, n, hint);
			return true;
		}
		catch (Exception e) { return false; }
	}
	boolean object(Listing lst, int a, int n, int w) throws Exception {
		DataType s = w == DOCODE ? null : rplStruct.get(w);
		if (s != null && s.getLength() == n) { lst.createData(at(a), s); return true; }
		// a code object's header stays two plain units: as a structure it would become the decompiler's type for D0
		if (w == DOCODE && n >= 10) { make(lst, a, 5, "saddr"); make(lst, a + 5, 5, "hex5"); if (n > 10) make(lst, a + 10, n - 10, null); return true; }
		if (w == DOGROB && n >= 20) { lst.createData(at(a), rplStruct.get(-3)); if (n > 20) make(lst, a + 20, n - 20, null); return true; }
		if (LENGTHED.contains(w) && n >= 10) { lst.createData(at(a), rplStruct.get(-1)); rest(lst, a + 10, n - 10, w); return true; }
		if (NAMED.contains(w) && n >= 7) { lst.createData(at(a), rplStruct.get(-2)); rest(lst, a + 7, n - 7, w); return true; }
		make(lst, a, 5, "saddr");
		return n == 5 || body(lst, a + 5, n - 5, w);
	}
	/** The body of an object after its prolog. */
	boolean body(Listing lst, int a, int n, int w) throws Exception {
		switch (w) {
			case DOBINT: if (n != 5) return false; make(lst, a, 5, "hex5"); return true;
			case DOREAL: if (n != 16) return false; make(lst, a, 16, "sreal"); return true;
			case DOEREL: if (n != 21) return false; make(lst, a, 21, "sereal"); return true;
			case DOCMP: if (n != 32) return false; make(lst, a, 16, "sreal"); make(lst, a + 16, 16, "sreal"); return true;
			case DOECMP: if (n != 42) return false; make(lst, a, 21, "sereal"); make(lst, a + 21, 21, "sereal"); return true;
			case DOCHAR: if (n != 2) return false; make(lst, a, 2, "satchar"); return true;
			case DOROMP: if (n != 6) return false; make(lst, a, 3, "hex3"); make(lst, a + 3, 3, "hex3"); return true;
		}
		if (LENGTHED.contains(w) && n >= 5) { make(lst, a, 5, "hex5"); rest(lst, a + 5, n - 5, w); return true; }
		if (NAMED.contains(w) && n >= 2) { make(lst, a, 2, "hex2"); rest(lst, a + 2, n - 2, w); return true; }
		make(lst, a, n, null);
		return true;
	}
	/** What follows the length field: text, a long number, a grob's size and bits, or plain nibbles. */
	void rest(Listing lst, int a, int n, int w) throws Exception {
		if (n <= 0) return;
		if (w == DOCSTR && n % 2 == 0) make(lst, a, n, "sstring");
		else if (w == DOHSTR) make(lst, a, n, "shex");
		else if (w == DOGROB && n >= 10) { make(lst, a, 5, "hex5"); make(lst, a + 5, 5, "hex5"); if (n > 10) make(lst, a + 10, n - 10, null); }
		else if (NAMED.contains(w)) {
			int c = Math.min(2 * val(a - 2, 2), n);
			if (c > 0) make(lst, a, c, "sstring");
			if (n > c) make(lst, a + c, n - c, null);
		}
		else make(lst, a, n, null);
	}
	int dataFail, dataTyped;

	void function(int a, String conv, boolean isVoid) throws Exception {
		FunctionManager fm = currentProgram.getFunctionManager();
		if (currentProgram.getListing().getInstructionAt(at(a)) == null) return;
		Function f = fm.getFunctionAt(at(a));
		if (f == null) {
			CreateFunctionCmd cmd = new CreateFunctionCmd(at(a));
			cmd.applyTo(currentProgram, monitor);
			f = fm.getFunctionAt(at(a));
		}
		if (f == null) { fnFail++; return; }
		if (conv != null) {
			if (f.isThunk()) f.setThunkedFunction(null);	// ":: word ;" is not a thunk in the RPL sense
			f.setCallingConvention(conv);
			if (isVoid) f.setReturnType(VoidDataType.dataType, SourceType.ANALYSIS);
			else if (conv.equals("__rplif")) f.setReturnType(BooleanDataType.dataType, SourceType.ANALYSIS);
			f.setSignatureSource(SourceType.ANALYSIS);
		}
	}
	int fnFail;
	void param(String word, String name, DataType t) throws Exception {
		Integer a = byName.get(word);
		Function f = a == null ? null : currentProgram.getFunctionManager().getFunctionAt(at(a));
		if (f == null) return;
		f.setCallingConvention("__rpl");
		f.replaceParameters(FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.IMPORTED, new ParameterImpl(name, t, currentProgram));
		f.setReturnType(VoidDataType.dataType, SourceType.IMPORTED);
	}

	void makeFunctions() throws Exception {
		Listing lst = currentProgram.getListing();
		TreeMap<Integer, String> fns = new TreeMap<>();
		for (int a : rplFunctions.keySet()) fns.put(a, "__rpl");
		for (int a : primitives) fns.put(a, "__rpl");
		for (int a : codeObjects) fns.putIfAbsent(a, "__rpl");
		for (int w : PRO.keySet()) if (w != SEMI) fns.putIfAbsent(w, "__rpl");
		// words used as RPL elements, including unnamed ones
		for (int a : flows.keySet()) {
			int w = val(a, 5);
			Flow f = flows.get(a);
			if (f.cls == 3 || f.cls == 11 || f.cls == 14) condWords.add(w);
			else if (f.cls == 0 && !fns.containsKey(w) && w < 0x80000 && insns.containsKey(w)) fns.put(w, "__rpl");
		}
		for (int a : callTargets) if (a != 0 && insns.containsKey(a)) fns.putIfAbsent(a, "");
		// named code that nothing falls into
		for (int a : syms.keySet()) {
			if (a == 0 || fns.containsKey(a) || !insns.containsKey(a)) continue;
			Integer p = insns.lowerKey(a);
			boolean falls = p != null && p + insns.get(p) == a && lst.getInstructionAt(at(p)) != null && lst.getInstructionAt(at(p)).getFallThrough() != null;
			if (!falls) fns.put(a, "");
		}
		monitor.initialize(fns.size(), "Creating functions");
		for (int pass = 0; pass < 2; pass++)
			for (Map.Entry<Integer, String> m : fns.entrySet()) {
				monitor.increment();
				int a = m.getKey();
				if ((pass == 0) != m.getValue().isEmpty()) continue;
				boolean cond = condWords.contains(a);
				function(a, m.getValue().isEmpty() ? null : cond ? "__rplif" : "__rpl", !cond);
			}
		DataType ptr = new PointerDataType(VoidDataType.dataType);
		for (String p : PRO.values()) {
			if (p.equals("DOCOL") || p.equals("SEMI") || p.equals("DOCODE")) continue;
			if (p.equals("DOBINT")) param(p, "n", UnsignedIntegerDataType.dataType);
			else if (p.equals("DOCHAR")) param(p, "c", UnsignedIntegerDataType.dataType);
			else if (p.equals("DOROMP")) param(p, "lib_cmd", UnsignedIntegerDataType.dataType);
			else param(p, "obj", ptr);
		}
		param("'", "obj", ptr);
		for (String p : new String[] { "REQcase", "REQcasedrop" }) {
			param(p, "obj", ptr);
			Integer a = byName.get(p);
			Function f = a == null ? null : currentProgram.getFunctionManager().getFunctionAt(at(a));
			if (f != null) { f.setCallingConvention("__rplif"); f.setReturnType(BooleanDataType.dataType, SourceType.IMPORTED); }
		}
	}
	Set<Integer> condWords = new HashSet<>();

	/** GOSUB over inline data never returns there: the callee pops the address with C=RSTK. */
	void fixInlineDataCalls() throws Exception {
		Listing lst = currentProgram.getListing();
		for (Map.Entry<Integer, Integer> m : insns.entrySet()) {
			Ins i = decode(m.getKey());
			int after = m.getKey() + m.getValue();
			if (i.kind != 'C' || insns.containsKey(after) && !isCRSTK(i.target)) continue;
			Instruction g = lst.getInstructionAt(at(m.getKey()));
			if (g == null) continue;
			if (isCRSTK(i.target) && i.target > after && i.target - after < 0x8000) { g.setFlowOverride(FlowOverride.BRANCH); inlineCalls++; }
			else if (!insns.containsKey(after)) {
				// either arguments stored after the call, which the callee steps over, or no return at all
				int e = after;
				while (data.containsKey(e) && e - after < 24) e += (Integer) data.get(e)[0];
				if (e > after && insns.containsKey(e)) { g.setFallThrough(at(e)); inlineArgs++; }
				else g.setFlowOverride(FlowOverride.CALL_RETURN);
			}
		}
	}
	int inlineCalls, inlineArgs;

	/**
	 * Follows D0=(5) x ... DAT0=C A pairs: adds the references and gives RAM and I/O variables
	 * the size they are accessed with.  (2)- and (4)-digit loads change only the low part of the
	 * pointer, so the upper digits come from the previous load in the same straight-line run.
	 */
	void variables() throws Exception {
		Listing lst = currentProgram.getListing();
		ReferenceManager rm = currentProgram.getReferenceManager();
		Pattern load = Pattern.compile("D([01])=\\(([245])\\)");
		Map<Integer, Map<Integer, Integer>> sizes = new TreeMap<>();
		long[] ptr = { -1, -1 };
		Instruction[] from = new Instruction[2];
		int expect = -1;
		for (int a : insns.keySet()) {
			Instruction i = lst.getInstructionAt(at(a));
			if (i == null) { expect = -1; continue; }
			if (a != expect || i.getReferenceIteratorTo().hasNext()) ptr[0] = ptr[1] = -1;
			expect = i.hasFallthrough() ? a + insns.get(a) : -1;
			String m = i.getMnemonicString();
			Matcher l = load.matcher(m);
			if (l.matches()) {
				int p = l.group(1).charAt(0) - '0', k = l.group(2).charAt(0) - '0';
				int v = val(a + 2, k);
				// a lone (4) load means RAM, a lone (2) load the I/O page, as everywhere in the HP48
				if (k == 5) ptr[p] = v;
				else if (k == 4) ptr[p] = (ptr[p] >= 0 ? ptr[p] & 0xF0000 : 0x80000) | v;
				else ptr[p] = ptr[p] >= 0 ? ptr[p] & 0xFFF00 | v : v < 0x40 ? 0x100 | v : -1;
				from[p] = i;
				if (ptr[p] > 0xFF && ptr[p] < END) rm.addMemoryReference(i.getAddress(), target((int) ptr[p]), RefType.DATA, SourceType.ANALYSIS, 0);
				continue;
			}
			if (m.matches("L[CA]\\(5\\)")) {
				int v = val(a + (m.charAt(1) == 'C' ? 2 : 5), 5);
				if (v > 0xFF && (sym(v) != null || ramNames.containsKey(v))) rm.addMemoryReference(i.getAddress(), target(v), RefType.DATA, SourceType.ANALYSIS, 0);
				continue;
			}
			if (i.getFlowType().isCall()) ptr[0] = ptr[1] = -1;
			for (int p = 0; p < 2; p++) {
				if (m.contains("DAT" + p) && ptr[p] >= 0) {
					int n = accessSize(i);
					int v = (int) ptr[p];
					if (n > 0) {
						sizes.computeIfAbsent(v, x -> new TreeMap<>()).merge(n, 1, Integer::sum);
						if (v > 0xFF) rm.addMemoryReference(i.getAddress(), target(v), m.startsWith("DAT") ? RefType.WRITE : RefType.READ, SourceType.ANALYSIS, Reference.MNEMONIC);
					}
				}
				else if (m.startsWith("D" + p) || m.contains("D" + p + "EX") || m.contains("D" + p + "XS")) ptr[p] = -1;
			}
		}
		for (Map.Entry<Integer, Map<Integer, Integer>> m : sizes.entrySet()) {
			int v = m.getKey(), best = 0, votes = 0;
			if (!(v >= 0x100 && v < 0x140) && !(v >= 0x80000 && v < 0xC0000)) continue;
			for (Map.Entry<Integer, Integer> k : m.getValue().entrySet()) if (k.getValue() >= votes) { votes = k.getValue(); best = k.getKey(); }
			varSize.put(v, best);
		}
		for (int v : ramNames.keySet()) if (!varSize.containsKey(v)) {
			Integer nx = ((TreeMap<Integer, List<String>>) ramNames).higherKey(v);
			if (nx != null && nx - v == 5) varSize.put(v, 5);
		}
		for (Map.Entry<Integer, Integer> m : varSize.entrySet()) {
			int n = m.getValue();
			Integer nx = varSize.higherKey(m.getKey());
			if (nx != null && nx < m.getKey() + n) n = nx - m.getKey();
			DataType t = Set.of(1, 2, 3, 4, 5, 8, 12, 16).contains(n) ? st("hex" + n) : null;
			if (t == null) t = n <= 8 ? Undefined.getUndefinedDataType(n) : nibs(n);
			try { lst.createData(toAddr(m.getKey()), t); } catch (Exception e) { /* overlaps */ }
		}
	}
	TreeMap<Integer, Integer> varSize = new TreeMap<>();
	Address target(int v) { return v >= 0x100 && v < 0x140 || v >= 0x80000 && v < 0xC0000 ? ram.getAddress(v) : at(v); }
	int accessSize(Instruction i) {
		String f = i.getDefaultOperandRepresentation(0);
		switch (f) { case "A": return 5; case "B": return 2; case "X": return 3; case "XS": case "S": case "P": return 1; case "M": return 12; case "W": return 16; case "WP": return 0; }
		try { return Integer.parseInt(f); } catch (NumberFormatException e) { return 0; }
	}

	void annotate() throws Exception {
		Listing lst = currentProgram.getListing();
		for (Map.Entry<Integer, List<String>> m : ramNames.entrySet())
			for (String s : m.getValue()) putLabel(toAddr(m.getKey()), s, false);
		for (Map.Entry<Integer, List<String>> m : syms.entrySet()) {
			int a = m.getKey();
			if (a >= END) continue;
			Address p = a >= 0x100 && a < 0x140 ? toAddr(a) : at(a);
			boolean first = true;
			for (String s : m.getValue()) { putLabel(p, s, first); first = false; }
		}
		for (Object[] c : commentLines) {
			int a = (Integer) c[0];
			if (a >= END) continue;
			Address p = a >= 0x100 && a < 0x140 ? toAddr(a) : at(a);
			CommentType t = (Character) c[1] == '=' ? CommentType.PLATE : CommentType.EOL;
			String old = lst.getComment(t, p);
			lst.setComment(p, t, old == null ? (String) c[2] : old + "\n" + c[2]);
		}
		labelObjects(roots);
	}
	void labelObjects(List<Node> l) {
		for (Node e : l) {
			if (e.kids != null) labelObjects(e.kids);
			if (!PRO.containsKey(e.word) || e.word == SEMI || e.word == DOBINT || e.word == DOCHAR) continue;
			if (e.word == DOCOL) { if (rplFunctions.containsKey(e.a) && sym(e.a) == null) putLabel(at(e.a), String.format("RPL_%05X", e.a), true); continue; }
			if (e.word == DOCODE) { if (sym(e.a + 10) == null) putLabel(at(e.a + 10), String.format("CODE_%05X", e.a + 10), true); continue; }
			Flow f = flows.get(e.a);
			if (e.word == DOROMP) {
				int k = val(e.a + 5, 3) << 12 | val(e.a + 8, 3);
				if (f == null) continue;
				Integer t = romptrAddr.get(k);
				currentProgram.getListing().setComment(at(e.a), t == null ? CommentType.PRE : CommentType.EOL, romName(k));
				if (t != null && sym(t) == null && romptr.get(k) != null) putLabel(at(t), romptr.get(k).replaceFirst("^~", ""), true);
				if (t != null || romptr.get(k) != null) romCalls.put(e.a, k);
				continue;
			}
			if (f != null) currentProgram.getListing().setComment(at(e.a), CommentType.PRE, describe(e));	// PRE comments also show in the decompiler
			if (sym(e.a) == null) putLabel(at(e.a), label(e), true);
		}
	}
	Map<Integer, Integer> romCalls = new TreeMap<>();	// ROMPTR element -> lib<<12|cmd
	/** Every ROMPTR call shows its target by name: the routine itself when it is code in this ROM,
	 *  otherwise a stub named after the ROMPTR, for an object that is data (a local name, a grob...) or not in
	 *  this ROM. The stubs sit one byte each in block ROMPTR at 0x1000000, in ROM pointer order. */
	void resolveRomptrs() throws Exception {
		ReferenceManager rm = currentProgram.getReferenceManager();
		FunctionManager fm = currentProgram.getFunctionManager();
		Map<Integer, Address> target = new HashMap<>();		// ROMPTR element -> routine, or null for a stub
		Map<Integer, Integer> objectOf = new HashMap<>();
		TreeSet<Integer> stubKeys = new TreeSet<>();
		for (Map.Entry<Integer, Integer> m : romCalls.entrySet()) {
			int k = m.getValue();
			Integer t = romptrAddr.get(k);
			if (t != null && fm.getFunctionAt(at(t)) == null && val(t, 5) == DOCODE && fm.getFunctionAt(at(t + 10)) != null) t = t + 10;	// a code object: its machine code
			if (t != null && fm.getFunctionAt(at(t)) != null) { target.put(m.getKey(), at(t)); continue; }
			if (romptr.get(k) == null) continue;
			target.put(m.getKey(), null);
			stubKeys.add(k);
			if (t != null) objectOf.put(k, t);
		}
		Map<Integer, Address> stubs = new HashMap<>();
		if (!stubKeys.isEmpty()) {
			Address base = ram.getAddress(0x1000000L);
			MemoryBlock b = currentProgram.getMemory().createUninitializedBlock("ROMPTR", base, stubKeys.size(), false);
			b.setRead(true); b.setWrite(false); b.setExecute(true);
			b.setComment("ROMPTR stubs: one for each ROM pointer whose object is not code in this ROM");
			int i = 0;
			for (int k : stubKeys) stubs.put(k, romptrStub(k, objectOf.get(k), base.add(i++)));
		}
		for (Map.Entry<Integer, Integer> m : romCalls.entrySet()) {
			if (!target.containsKey(m.getKey())) continue;
			Address to = target.get(m.getKey());
			boolean stub = to == null;
			if (stub) to = stubs.get(m.getValue());
			Address from = at(m.getKey());
			// the decompiler takes the override only when the plain call to DOROMP is not the primary reference
			for (Reference d : rm.getReferencesFrom(from)) if (d.isPrimary() && d.getReferenceType() != RefType.CALL_OVERRIDE_UNCONDITIONAL) rm.setPrimary(d, false);
			Reference r = rm.addMemoryReference(from, to, RefType.CALL_OVERRIDE_UNCONDITIONAL, SourceType.ANALYSIS, Reference.MNEMONIC);
			rm.setPrimary(r, true);
			if (stub) romStubbed++; else romResolved++;
		}
	}
	int romStubbed;
	Address romptrStub(int k, Integer t, Address a) throws Exception {
		String what;
		if (t == null) what = "not in this ROM";
		else {
			Data d = currentProgram.getListing().getDataAt(at(t));
			String c = currentProgram.getListing().getComment(CommentType.EOL, at(t));
			what = String.format("object at %05X%s: data, not code, so running the ROMPTR pushes or recalls it", t,
				c != null ? ", " + c : d != null ? ", " + d.getDataType().getName() : "");
		}
		Function f = currentProgram.getFunctionManager().createFunction(romptr.get(k), a, new AddressSet(a), SourceType.ANALYSIS);
		f.setCallingConvention("__rpl");
		f.setReturnType(VoidDataType.dataType, SourceType.ANALYSIS);
		f.setNoReturn(false);
		currentProgram.getListing().setComment(a, CommentType.PLATE, romName(k) + "\n" + what);
		return a;
	}
	int romResolved;

	/** rs1n's decomp48 data files, bundled with this module in data/decomp48 */
	File bundledData() {
		ResourceFile f = Application.findDataFileInAnyModule("decomp48/symbols.gx");
		if (f == null) f = new ResourceFile(getSourceFile().getParentFile().getParentFile(), "data/decomp48/symbols.gx");
		return f.exists() ? f.getFile(false).getParentFile() : null;
	}

	@Override
	public void run() throws Exception {
		if (currentProgram == null || !currentProgram.getLanguage().getProcessor().toString().equals("Saturn")) {
			popup("Import the ROM first: Raw Binary, language Saturn:LE:32:HP48");
			return;
		}
		if (currentProgram.getMemory().getBlock("ROM_0") != null) { popup("This program has already been set up."); return; }
		// arguments, both optional: a folder with other data files, a revision R image
		File dir = null, refArg = null;
		for (String x : getScriptArgs()) {
			File f = new File(x);
			if (f.isDirectory()) dir = new File(f, "formats.gx").exists() ? f : new File(f, "data");
			else refArg = f;
		}
		if (dir == null) dir = bundledData();
		if (dir == null && !isRunningHeadless()) dir = askDirectory("Select the data folder of decomp48 (symbols.gx, formats.gx, comments.gx)", "Use folder");
		if (dir != null && !new File(dir, "formats.gx").exists() && new File(dir, "data/formats.gx").exists()) dir = new File(dir, "data");
		if (dir == null) println("WARNING: without decomp48's data files only the structure can be shown, with almost no names. Get them from https://github.com/rs1n/decomp48");
		if (dir != null && !new File(dir, "formats.gx").exists()) { popup("No formats.gx in " + dir); return; }
		println("Data files: " + dir);

		ram = currentProgram.getAddressFactory().getDefaultAddressSpace();
		nib = expand(imported());
		END = nib.length;
		boolean hp48 = END == 0x100000 || END == 0x80000;
		if (!hp48) println(String.format("WARNING: %d nibbles is not a 256K or 512K HP48 ROM", END));
		loadDatabases(dir);
		char rev = revision(nib);
		println("ROM revision " + (rev == 0 ? "unknown" : "" + rev));
		if (!formats.isEmpty() && rev != 'R') {
			File ref = null;
			if (refArg != null) ref = refArg;
			else if (!isRunningHeadless() && askYesNo("HP48 setup", "This is ROM revision " + (rev == 0 ? "?" : "" + rev) + ", but the bundled names describe revision R.\n" +
				"If you have a revision R image the files can be adapted automatically.  Select it?"))
				ref = askFile("HP48GX ROM image, revision R", "Use as reference");
			byte[] r = ref == null ? null : expand(java.nio.file.Files.readAllBytes(ref.toPath()));
			if (r != null && revision(r) == 'R') portFromR(r);
			else {
				println("WARNING: no revision R image given: using only the supported (fixed-address) entry points");
				syms.keySet().removeIf(a -> symKind.getOrDefault(a, ',') != '=' && !PRO.containsKey(a) && a >= 0x140);
				byName.clear();
				for (Map.Entry<Integer, List<String>> e : syms.entrySet()) for (String n : e.getValue()) byName.put(n, e.getKey());
				formats.clear();
				commentLines.clear();
			}
			if (byName.containsKey("DupAndThen")) dupAndThen = byName.get("DupAndThen");
		}
		symAddrs = syms.keySet().stream().filter(a -> a >= 0x1000 && a < 0x100000).mapToInt(a -> a).sorted().toArray();
		if (formats.isEmpty()) discover();
		memoryMap();
		walk(0, END);
		topLevel();
		gotoTargets();
		constantObjects();
		disassembleAll();
		makeData();
		annotate();
		variables();
		fixInlineDataCalls();
		makeFunctions();
		resolveRomptrs();
		// Everything these would look for is already known, and they guess wrong on nibble-spread
		// memory and threaded code
		Map<String, String> have = getCurrentAnalysisOptionsAndValues(currentProgram);
		for (String o : new String[] { "Non-Returning Functions - Discovered", "Non-Returning Functions - Known", "Create Address Tables",
			"Subroutine References", "Shared Return Calls", "ASCII Strings", "Embedded Media", "Data Reference", "Reference", "Stack", "Function ID",
			"Function Start Search", "Aggressive Instruction Finder", "Decompiler Parameter ID", "Demangler GNU", "Apply Data Archives",
			"Call Convention ID", "Basic Constant Reference Analyzer", "Scalar Operand References" })
			if (have.containsKey(o)) setAnalysisOption(currentProgram, o, "false");
		println(String.format("%d Saturn instructions, %d RPL elements, %d secondaries, %d primitives, %d data items",
			insns.size(), flows.size(), rplFunctions.size() - constants, primitives.size(), data.size()));
		println(String.format("%d functions; %d + %d calls with inline data; %d decimal-mode runs corrected; %d ROMPTRs resolved, %d named by stub",
			currentProgram.getFunctionManager().getFunctionCount(), inlineCalls, inlineArgs, decFixed, romResolved, romStubbed));
		if (END == 0x100000) {
			try { runScript("HP48LabelRAM.java"); }
			catch (Exception e) { println("RAM labels skipped: " + e); }
			if (rev == 'R' && dir != null) {
				try { runScript("HP48LabelROM.java", new String[] { dir.getPath() }); }
				catch (Exception e) { println("Extra ROM labels skipped: " + e); }
				try { runScript("HP48LabelInferred.java"); }
				catch (Exception e) { println("Inferred names skipped: " + e); }
			}
		}
		try { runScript("HP48RplRegisters.java"); }
		catch (Exception e) { println("RPL register types skipped: " + e); }
		if (!sat.isEmpty() && st("saddr") != null) println(String.format("Data types: %d data items typed (RPL objects under /HP48 RPL, Saturn types saddr, hex5, sreal, sstring, nibs ...)", dataTyped));
		if (dataFail + fnFail > 0) println(dataFail + " data items and " + fnFail + " functions could not be created");
	}

	/** Without formats.gx: take every well-formed secondary and primitive as a starting point. */
	void discover() {
		println("No format file: finding RPL objects by pattern.  Expect gaps and some mistakes.");
		formats.put(0, "c");
		for (int a = 0x140; a + 10 <= END; a++) {
			int w = val(a, 5);
			if (w == a + 5 && decode(a + 5).kind != 'b') formats.put(a, "r");
			else if (w == DOCOL) {
				int e = parseSecondary(a, 0);
				if (e > 0) { formats.put(a, "r"); a = e - 1; }
			}
		}
	}
	int parseSecondary(int a, int depth) {
		a += 5;
		for (int n = 0; n < 5000 && ok(a, 10); n++) {
			int w = val(a, 5);
			if (w == SEMI) return a + 5;
			if (w == DOCOL || w == DOLIST || w == DOSYMB) { if (depth > 40) return -1; a = parseSecondary(a, depth + 1); if (a < 0) return -1; continue; }
			if (PRO.containsKey(w)) { if (w == DOEXT || w == DOTAG || w == DOLIB) return -1; int s = objectSize(a, w); if (s < 0 || !ok(a, s)) return -1; a += s; continue; }
			if (!isWord(w, a)) return -1;
			a += sym(w) != null && classify(sym(w)) == W.GOTO ? 10 : 5;
		}
		return -1;
	}
}
