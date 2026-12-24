// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.scalar.Scalar;

/** An unsigned number of 16 nibbles, low nibble first, shown in hex. */
public class Hex16DataType extends NibbleType {
	public static final Hex16DataType dataType = new Hex16DataType();
	public Hex16DataType() { this(null); }
	public Hex16DataType(DataTypeManager dtm) { super("hex16", 16, "Saturn 16-nibble unsigned number (field W)", dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new Hex16DataType(dtm); }
	@Override public Class<?> getValueClass(Settings settings) { return Scalar.class; }
	@Override public Object getValue(MemBuffer buf, Settings settings, int length) {
		if (!Nibbles.readable(buf, 0, 16)) return null;
		long v = Nibbles.val(buf, 0, 16);
		return new Scalar(64, v, false);
	}
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) { return Nibbles.hex(buf, 0, 16); }
}
