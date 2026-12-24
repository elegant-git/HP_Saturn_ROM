// SPDX-License-Identifier: MIT
package saturn.data;

import ghidra.docking.settings.Settings;
import ghidra.program.model.data.*;

/** Shared part of the fixed-length Saturn types. */
public abstract class NibbleType extends BuiltIn {
	private final int length;
	private final String description;

	protected NibbleType(String name, int length, String description, DataTypeManager dtm) {
		super(CategoryPath.ROOT, name, dtm);
		this.length = length;
		this.description = description;
	}

	@Override public int getLength() { return length; }
	@Override public String getDescription() { return description; }
	@Override public String getMnemonic(Settings settings) { return getName(); }
	@Override public String getDefaultLabelPrefix() { return getName().toUpperCase(); }
}
