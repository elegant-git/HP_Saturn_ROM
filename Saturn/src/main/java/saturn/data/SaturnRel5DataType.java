// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;

/** A 5-nibble relative address: the HP-71B's tables of keywords, jumps and parse routines. */
public class SaturnRel5DataType extends SaturnRelType {
	public static final SaturnRel5DataType dataType = new SaturnRel5DataType();
	public SaturnRel5DataType() { this(null); }
	public SaturnRel5DataType(DataTypeManager dtm) { super("srel5", 5, dtm); }
	@Override public DataType clone(DataTypeManager dtm) { return dtm == getDataTypeManager() ? this : new SaturnRel5DataType(dtm); }
}
