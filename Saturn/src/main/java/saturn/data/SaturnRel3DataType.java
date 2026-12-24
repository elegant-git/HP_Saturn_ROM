// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;

/** A 3-nibble relative address: the HP-71B's tables of keywords, jumps and parse routines. */
public class SaturnRel3DataType extends SaturnRelType {
	public static final SaturnRel3DataType dataType = new SaturnRel3DataType();
	public SaturnRel3DataType() { this(null); }
	public SaturnRel3DataType(DataTypeManager dtm) { super("srel3", 3, dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new SaturnRel3DataType(dtm); }
}
