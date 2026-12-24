// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.scalar.Scalar;

/** An unsigned number of 12 nibbles, low nibble first, shown in hex. */
public class Hex12DataType extends NibbleType {
	public static final Hex12DataType dataType = new Hex12DataType();
	public Hex12DataType() { this(null); }
	public Hex12DataType(DataTypeManager dtm) { super("hex12", 12, "Saturn 12-nibble unsigned number (field M)", dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new Hex12DataType(dtm); }
	@Override public Class<?> getValueClass(Settings settings) { return Scalar.class; }
	@Override public Object getValue(MemBuffer buf, Settings settings, int length) {
		if (!Nibbles.readable(buf, 0, 12)) return null;
		long v = Nibbles.val(buf, 0, 12);
		return new Scalar(48, v, false);
	}
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) { return Nibbles.hex(buf, 0, 12); }
}
