// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.scalar.Scalar;

/** An unsigned number of 3 nibbles, low nibble first, shown in hex. */
public class Hex3DataType extends NibbleType {
	public static final Hex3DataType dataType = new Hex3DataType();
	public Hex3DataType() { this(null); }
	public Hex3DataType(DataTypeManager dtm) { super("hex3", 3, "Saturn 3-nibble unsigned number (field X)", dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new Hex3DataType(dtm); }
	@Override public Class<?> getValueClass(Settings settings) { return Scalar.class; }
	@Override public Object getValue(MemBuffer buf, Settings settings, int length) {
		if (!Nibbles.readable(buf, 0, 3)) return null;
		long v = Nibbles.val(buf, 0, 3);
		return new Scalar(12, v, false);
	}
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) { return Nibbles.hex(buf, 0, 3); }
}
