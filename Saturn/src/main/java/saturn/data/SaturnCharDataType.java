// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;

/** One character: two nibbles, low nibble first. */
public class SaturnCharDataType extends NibbleType {
	public static final SaturnCharDataType dataType = new SaturnCharDataType();
	public SaturnCharDataType() { this(null); }
	public SaturnCharDataType(DataTypeManager dtm) { super("satchar", 2, "Saturn character: two nibbles, low nibble first", dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new SaturnCharDataType(dtm); }
	@Override public Class<?> getValueClass(Settings settings) { return Character.class; }
	@Override public Object getValue(MemBuffer buf, Settings settings, int length) {
		long v = Nibbles.val(buf, 0, 2);
		return v < 0 ? null : Character.valueOf((char) v);
	}
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) { return "'" + Nibbles.text(buf, 0, 1, 1).replace("\\\"", "\"") + "'"; }
}
