// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;

/** A long number, low nibble first (the body of a hex string), shown most significant digit first. */
public class SaturnHexStringDataType extends VarType {
	public static final SaturnHexStringDataType dataType = new SaturnHexStringDataType();
	public SaturnHexStringDataType() { this(null); }
	public SaturnHexStringDataType(DataTypeManager dtm) { super("shex", "Saturn number of any length, low nibble first, shown in hex", dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new SaturnHexStringDataType(dtm); }
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) {
		StringBuilder s = new StringBuilder("#");
		int n = Math.min(length, 64);
		for (int i = length - 1; i >= length - n; i--) { int x = Nibbles.nib(buf, i); s.append(x < 0 ? '?' : Character.toUpperCase(Character.forDigit(x, 16))); }
		if (length > n) s.append("... (").append(length).append(" nibbles)");
		return s.toString();
	}
}
