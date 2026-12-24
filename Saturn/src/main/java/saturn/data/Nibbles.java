// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Symbol;

/** Reading Saturn values: in these programs each byte of memory holds one 4-bit nibble, low nibble first. */
public final class Nibbles {
	private Nibbles() {}

	public static int nib(MemBuffer b, int i) {
		try { return b.getByte(i) & 15; }
		catch (Exception e) { return -1; }
	}

	/** n nibbles from offset off as an unsigned number, low nibble first; -1 if unreadable. */
	public static long val(MemBuffer b, int off, int n) {
		long v = 0;
		for (int i = n - 1; i >= 0; i--) {
			int x = nib(b, off + i);
			if (x < 0) return -1;
			v = v << 4 | x;
		}
		return v;
	}

	public static String hex(MemBuffer b, int off, int n) {
		StringBuilder s = new StringBuilder("#");
		for (int i = n - 1; i >= 0; i--) {
			int x = nib(b, off + i);
			if (x < 0) return "??";
			s.append(Character.toUpperCase(Character.forDigit(x, 16)));
		}
		return s.toString();
	}

	public static boolean readable(MemBuffer b, int off, int n) {
		for (int i = 0; i < n; i++) if (nib(b, off + i) < 0) return false;
		return true;
	}

	/** The address a 5-nibble value points at: in the space where the program has memory there. */
	public static Address address(MemBuffer b, long v) {
		Memory m = b.getMemory();
		Program p = m == null ? null : m.getProgram();
		if (p == null) return null;
		AddressSpace def = p.getAddressFactory().getDefaultAddressSpace();
		try {
			Address a = def.getAddress(v);
			if (m.contains(a)) return a;
			for (AddressSpace s : p.getAddressFactory().getAddressSpaces()) {
				if (!s.isMemorySpace() || s == def) continue;
				Address x = s.getAddress(v);
				if (m.contains(x)) return x;
			}
			return a;
		}
		catch (Exception e) { return null; }
	}

	public static String symbol(MemBuffer b, Address a) {
		Memory m = b.getMemory();
		Program p = m == null ? null : m.getProgram();
		if (p == null || a == null) return null;
		Symbol s = p.getSymbolTable().getPrimarySymbol(a);
		return s == null || s.isDynamic() ? null : s.getName();
	}

	/** Characters, two nibbles each, in the HP48 / HP-71B character set shown as ASCII with escapes. */
	public static String text(MemBuffer b, int off, int chars, int max) {
		StringBuilder s = new StringBuilder();
		for (int i = 0; i < chars && i < max; i++) {
			long c = val(b, off + 2 * i, 2);
			if (c < 0) break;
			if (c == '"') s.append("\\\"");
			else if (c == '\\') s.append("\\\\");
			else if (c == 10) s.append("\\n");
			else if (c >= 32 && c < 127) s.append((char) c);
			else s.append(String.format("\\x%02X", c));
		}
		if (chars > max) s.append("...");
		return s.toString();
	}

	/** A Saturn BCD real: exponent (3 or 5 nibbles, ten's complement), mantissa (12 or 15 digits), sign. */
	public static String real(MemBuffer b, boolean ext) {
		int en = ext ? 5 : 3, mn = ext ? 15 : 12;
		long e = 0;
		for (int i = en - 1; i >= 0; i--) {
			int x = nib(b, i);
			if (x < 0 || x > 9) return null;
			e = e * 10 + x;
		}
		long lim = ext ? 100000 : 1000;
		if (e >= lim / 2) e -= lim;
		StringBuilder m = new StringBuilder();
		for (int i = en + mn - 1; i >= en; i--) {
			int x = nib(b, i);
			if (x < 0 || x > 9) return null;
			m.append((char) ('0' + x));
		}
		int s = nib(b, en + mn);
		if (s != 0 && s != 9) return null;
		String digits = m.toString().replaceAll("0+$", "");
		if (digits.isEmpty()) return "0.";
		String r = digits.charAt(0) + "." + digits.substring(1);
		if (e != 0) r += "E" + e;
		return (s == 9 ? "-" : "") + r;
	}
}
