// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.scalar.Scalar;

/** An unsigned number of 4 nibbles, low nibble first, shown in hex. */
public class Hex4DataType extends NibbleType {
	public static final Hex4DataType dataType = new Hex4DataType();
	public Hex4DataType() { this(null); }
	public Hex4DataType(DataTypeManager dtm) { super("hex4", 4, "Saturn 4-nibble unsigned number (four nibbles)", dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new Hex4DataType(dtm); }
	@Override public Class<?> getValueClass(Settings settings) { return Scalar.class; }
	@Override public Object getValue(MemBuffer buf, Settings settings, int length) {
		if (!Nibbles.readable(buf, 0, 4)) return null;
		long v = Nibbles.val(buf, 0, 4);
		return new Scalar(16, v, false);
	}
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) { return Nibbles.hex(buf, 0, 4); }
}
