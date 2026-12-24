// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.scalar.Scalar;

/** An unsigned number of 5 nibbles, low nibble first, shown in hex. */
public class Hex5DataType extends NibbleType {
	public static final Hex5DataType dataType = new Hex5DataType();
	public Hex5DataType() { this(null); }
	public Hex5DataType(DataTypeManager dtm) { super("hex5", 5, "Saturn 5-nibble unsigned number (field A)", dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new Hex5DataType(dtm); }
	@Override public Class<?> getValueClass(Settings settings) { return Scalar.class; }
	@Override public Object getValue(MemBuffer buf, Settings settings, int length) {
		if (!Nibbles.readable(buf, 0, 5)) return null;
		long v = Nibbles.val(buf, 0, 5);
		return new Scalar(20, v, false);
	}
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) { return Nibbles.hex(buf, 0, 5); }
}
