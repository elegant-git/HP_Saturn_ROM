// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.scalar.Scalar;

/** An unsigned number of 2 nibbles, low nibble first, shown in hex. */
public class Hex2DataType extends NibbleType {
	public static final Hex2DataType dataType = new Hex2DataType();
	public Hex2DataType() { this(null); }
	public Hex2DataType(DataTypeManager dtm) { super("hex2", 2, "Saturn 2-nibble unsigned number (field B, a byte)", dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new Hex2DataType(dtm); }
	@Override public Class<?> getValueClass(Settings settings) { return Scalar.class; }
	@Override public Object getValue(MemBuffer buf, Settings settings, int length) {
		if (!Nibbles.readable(buf, 0, 2)) return null;
		long v = Nibbles.val(buf, 0, 2);
		return new Scalar(8, v, false);
	}
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) { return Nibbles.hex(buf, 0, 2); }
}
