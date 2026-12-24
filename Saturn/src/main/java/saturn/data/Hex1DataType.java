// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.scalar.Scalar;

/** An unsigned number of 1 nibbles, low nibble first, shown in hex. */
public class Hex1DataType extends NibbleType {
	public static final Hex1DataType dataType = new Hex1DataType();
	public Hex1DataType() { this(null); }
	public Hex1DataType(DataTypeManager dtm) { super("hex1", 1, "Saturn 1-nibble unsigned number (one nibble: a field such as S or P)", dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new Hex1DataType(dtm); }
	@Override public Class<?> getValueClass(Settings settings) { return Scalar.class; }
	@Override public Object getValue(MemBuffer buf, Settings settings, int length) {
		if (!Nibbles.readable(buf, 0, 1)) return null;
		long v = Nibbles.val(buf, 0, 1);
		return new Scalar(4, v, false);
	}
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) { return Nibbles.hex(buf, 0, 1); }
}
