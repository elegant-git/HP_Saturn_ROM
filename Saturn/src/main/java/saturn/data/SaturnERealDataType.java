// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;

/** Saturn extended real: 5-nibble exponent, 15 BCD digits, sign. */
public class SaturnERealDataType extends NibbleType {
	public static final SaturnERealDataType dataType = new SaturnERealDataType();
	public SaturnERealDataType() { this(null); }
	public SaturnERealDataType(DataTypeManager dtm) { super("sereal", 21, "Saturn extended real: 5-nibble exponent, 15 BCD digits, sign", dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new SaturnERealDataType(dtm); }
	@Override public Class<?> getValueClass(Settings settings) { return String.class; }
	@Override public Object getValue(MemBuffer buf, Settings settings, int length) { return Nibbles.real(buf, true); }
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) {
		String r = Nibbles.real(buf, true);
		return r == null ? "(not BCD)" : r;
	}
}
