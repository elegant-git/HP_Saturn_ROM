// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;

/** Saturn real number: 3-nibble exponent, 12 BCD digits, sign. */
public class SaturnRealDataType extends NibbleType {
	public static final SaturnRealDataType dataType = new SaturnRealDataType();
	public SaturnRealDataType() { this(null); }
	public SaturnRealDataType(DataTypeManager dtm) { super("sreal", 16, "Saturn real number: 3-nibble exponent, 12 BCD digits, sign", dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new SaturnRealDataType(dtm); }
	@Override public Class<?> getValueClass(Settings settings) { return String.class; }
	@Override public Object getValue(MemBuffer buf, Settings settings, int length) { return Nibbles.real(buf, false); }
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) {
		String r = Nibbles.real(buf, false);
		return r == null ? "(not BCD)" : r;
	}
}
