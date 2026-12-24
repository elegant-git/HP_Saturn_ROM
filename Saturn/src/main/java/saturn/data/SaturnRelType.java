// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;

/** A signed offset of n nibbles, counted from the field's own address, as HP-71B tables store their pointers.
 *  Shows the address it reaches, by name if it has one. */
public abstract class SaturnRelType extends NibbleType {
	private final int n;
	protected SaturnRelType(String name, int n, DataTypeManager dtm) {
		super(name, n, "Saturn relative address: " + n + "-nibble signed offset from the field itself, low nibble first", dtm);
		this.n = n;
	}
	long target(MemBuffer buf) {
		if (!Nibbles.readable(buf, 0, n)) return -1;
		long v = Nibbles.val(buf, 0, n);
		if (v >= 1L << (4 * n - 1)) v -= 1L << (4 * n);
		return buf.getAddress().getOffset() + v;
	}
	@Override public Class<?> getValueClass(Settings settings) { return Address.class; }
	@Override public Object getValue(MemBuffer buf, Settings settings, int length) {
		long t = target(buf);
		return t < 0 ? null : Nibbles.address(buf, t);
	}
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) {
		long t = target(buf);
		if (t < 0) return "??";
		String s = Nibbles.symbol(buf, Nibbles.address(buf, t));
		return s != null ? s : String.format("#%05X", t);
	}
}
