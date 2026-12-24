// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.MemBuffer;

/** Text, two nibbles per character, low nibble first. */
public class SaturnStringDataType extends VarType {
	public static final SaturnStringDataType dataType = new SaturnStringDataType();
	public SaturnStringDataType() { this(null); }
	public SaturnStringDataType(DataTypeManager dtm) { super("sstring", "Saturn text: two nibbles per character", dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new SaturnStringDataType(dtm); }
	@Override public DataType getReplacementBaseType() { return CharDataType.dataType; }
	@Override public String getRepresentation(MemBuffer buf, Settings settings, int length) { return "\"" + Nibbles.text(buf, 0, length / 2, 200) + "\""; }
}
