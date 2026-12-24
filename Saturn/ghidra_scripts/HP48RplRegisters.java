// Types D0 and D1 as RPL pointers in HP48 machine code that uses them the RPL way, in a program prepared by
// HP48SetupROM.java (which runs this script). Can be run again at any time.
//
// In System RPL, D1 points at the top of the data stack and D0 is I, the interpreter pointer: both point at
// 5-nibble slots that hold object addresses. So in those routines D0 and D1 become local variables of type
// saddr * (a pointer to a 5-nibble address), keeping their register names. One step of D1 is then one stack
// level: D1 + 2 drops two objects (it was D1 + 10, counted in nibbles).
//
// Only routines that use D0 and D1 that way from start to end get the types:
//  - they end in the RPL inner loop (A=DAT0 A, D0=D0+5, PC=(A)),
//  - they never load D0 or D1 with a fixed address, never exchange them with A or C and never call SAVPTR
//    (after which D0 and D1 are free for other uses).
//
// SPDX-License-Identifier: MIT
//
//@category HP48
//@menupath Tools.HP48.Type RPL registers

import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

public class HP48RplRegisters extends GhidraScript {

	@Override
	public void run() throws Exception {
		if (currentProgram == null || !currentProgram.getLanguage().getProcessor().toString().equals("Saturn")) {
			println("Not a Saturn program");
			return;
		}
		DataType saddr = BuiltInDataTypeManager.getDataTypeManager().getDataType(CategoryPath.ROOT, "saddr");
		if (saddr == null) { println("No saddr type: is the Saturn extension's lib/Saturn.jar installed?"); return; }
		DataTypeManager dtm = currentProgram.getDataTypeManager();
		DataType slot = dtm.resolve(new PointerDataType(saddr, 4, dtm), DataTypeConflictHandler.DEFAULT_HANDLER);
		Register d0 = currentProgram.getLanguage().getRegister("D0"), d1 = currentProgram.getLanguage().getRegister("D1");
		Listing lst = currentProgram.getListing();
		int typed = 0, seen = 0;
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (monitor.isCancelled()) break;
			if (f.getBody().getNumAddresses() == 0) continue;
			boolean loop = false, bad = false;
			// follow the code from the entry the way the decompiler does: fall-through and jumps, not calls
			Deque<Address> work = new ArrayDeque<>();
			Set<Address> done = new HashSet<>();
			work.add(f.getEntryPoint());
			while (!work.isEmpty() && !bad && done.size() < 3000) {
				Address a = work.poll();
				if (!done.add(a)) continue;
				Instruction i = lst.getInstructionAt(a);
				if (i == null) continue;
				String m = i.toString();
				if (m.startsWith("D0=(") || m.startsWith("D1=(") || m.matches("[AC]D[01](EX|XS).*") || m.startsWith("D1=AS")) { bad = true; break; }
				FlowType ft = i.getFlowType();
				if (ft.isCall()) {
					for (Reference r : i.getReferencesFrom()) {
						Function c = getFunctionAt(r.getToAddress());
						if (c != null && c.getName().contains("SAVPTR")) bad = true;
					}
				}
				if (m.equals("PC=(A)")) {
					Instruction p1 = lst.getInstructionBefore(a), p2 = p1 == null ? null : lst.getInstructionBefore(p1.getAddress());
					if (p1 != null && p2 != null && p1.toString().equals("D0=D0+ 0x5") && p2.toString().equals("A=DAT0 A")) loop = true;
					continue;
				}
				if (ft.isTerminal() && !ft.isCall()) continue;
				if (i.getFallThrough() != null) work.add(i.getFallThrough());
				if (ft.isJump()) for (Address t : i.getFlows()) work.add(t);
			}
			if (bad || !loop) continue;
			seen++;
			boolean have = false;
			for (Variable v : f.getLocalVariables()) if (v.isRegisterVariable() && (v.getRegister() == d0 || v.getRegister() == d1)) have = true;
			if (have) continue;
			f.addLocalVariable(new LocalVariableImpl("D1", 0, slot, d1, currentProgram), SourceType.ANALYSIS);
			f.addLocalVariable(new LocalVariableImpl("D0", 0, slot, d0, currentProgram), SourceType.ANALYSIS);
			typed++;
		}
		println(String.format("RPL registers: D0 and D1 typed saddr * in %d routines (%d qualify)", typed, seen));
	}
}
