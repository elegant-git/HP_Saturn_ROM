// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;

/** A 5-nibble Saturn address: an RPL prolog or object pointer, a jump table entry, a pointer variable. */
public class SaturnAddrDataType extends NibbleType {
	public static final SaturnAddrDataType dataType = new SaturnAddrDataType();
	public SaturnAddrDataType() { this(null); }
	public SaturnAddrDataType(DataTypeManager dtm) { super("saddr", 5, "Saturn address: 5 nibbles, low nibble first", dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new SaturnAddrDataType(dtm); }
	@Override public Class<?> getValueClass(Settings settings) { return Address.class; }
	@Override public Object getValue(MemBuffer buf, Settings settings, int length) {
		long v = Nibbles.val(buf, 0, 5);
		return v < 0 ? null : Nibbles.address(buf, v);
	}
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) {
		long v = Nibbles.val(buf, 0, 5);
		if (v < 0) return "??";
		String s = Nibbles.symbol(buf, Nibbles.address(buf, v));
		return s != null ? s : String.format("#%05X", v);
	}
}
