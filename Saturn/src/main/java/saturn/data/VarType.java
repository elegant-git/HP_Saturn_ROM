// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.*;
import ghidra.program.model.mem.MemBuffer;

/** Shared part of the Saturn types whose length is given when the data is created. */
public abstract class VarType extends BuiltIn implements Dynamic {
	private final String description;

	protected VarType(String name, String description, DataTypeManager dtm) {
		super(CategoryPath.ROOT, name, dtm);
		this.description = description;
	}

	@Override public int getLength() { return -1; }
	@Override public int getLength(MemBuffer buf, int maxLength) { return maxLength > 0 ? maxLength : -1; }
	@Override public boolean canSpecifyLength() { return true; }
	@Override public DataType getReplacementBaseType() { return ByteDataType.dataType; }
	@Override public String getDescription() { return description; }
	@Override public String getMnemonic(Settings settings) { return getName(); }
	@Override public String getDefaultLabelPrefix() { return getName().toUpperCase(); }
	@Override public Class<?> getValueClass(Settings settings) { return String.class; }
	@Override public Object getValue(MemBuffer buf, Settings settings, int length) { return getRepresentation(buf, settings, length); }
}
