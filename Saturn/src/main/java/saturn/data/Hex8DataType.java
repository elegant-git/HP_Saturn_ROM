// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.scalar.Scalar;

/** An unsigned number of 8 nibbles, low nibble first, shown in hex. */
public class Hex8DataType extends NibbleType {
	public static final Hex8DataType dataType = new Hex8DataType();
	public Hex8DataType() { this(null); }
	public Hex8DataType(DataTypeManager dtm) { super("hex8", 8, "Saturn 8-nibble unsigned number (eight nibbles)", dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new Hex8DataType(dtm); }
	@Override public Class<?> getValueClass(Settings settings) { return Scalar.class; }
	@Override public Object getValue(MemBuffer buf, Settings settings, int length) {
		if (!Nibbles.readable(buf, 0, 8)) return null;
		long v = Nibbles.val(buf, 0, 8);
		return new Scalar(32, v, false);
	}
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) { return Nibbles.hex(buf, 0, 8); }
}
