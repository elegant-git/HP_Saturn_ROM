// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;

/** Raw nibbles, shown as hex digits in memory order (as an assembler's NIBHEX would write them). */
public class SaturnNibblesDataType extends VarType {
	public static final SaturnNibblesDataType dataType = new SaturnNibblesDataType();
	public SaturnNibblesDataType() { this(null); }
	public SaturnNibblesDataType(DataTypeManager dtm) { super("nibs", "Saturn nibbles, shown in memory order", dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new SaturnNibblesDataType(dtm); }
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) {
		StringBuilder s = new StringBuilder();
		for (int i = 0; i < length && i < 64; i++) { int x = Nibbles.nib(buf, i); s.append(x < 0 ? '?' : Character.toUpperCase(Character.forDigit(x, 16))); }
		if (length > 64) s.append("... (").append(length).append(")");
		return s.toString();
	}
}
