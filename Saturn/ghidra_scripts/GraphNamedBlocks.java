// Block flow graph of the function at the cursor, with names: each block shows where it is (its label, or the
// function and an offset in nibbles) and the routines it calls or jumps to, by name. Jumps that leave the function
// end in a vertex named after their target.
//
// Run it from Graph > Named Block Flow, or from the Script Manager (category Saturn), with the cursor in a function.
// The graph opens in Ghidra's graph window, styled like Graph > Block Flow; clicking a block moves the Listing there.
// Headless, it prints the graph instead: give the function's name or address as the argument.
//
// SPDX-License-Identifier: MIT
//
//@category Saturn
//@menupath Graph.Named Block Flow

import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.app.services.GraphDisplayBroker;
import ghidra.graph.BlockFlowGraphType;
import ghidra.graph.ProgramGraphDisplayOptions;
import ghidra.graph.ProgramGraphType;
import ghidra.graph.program.BlockModelGraphDisplayListener;
import ghidra.program.model.address.*;
import ghidra.program.model.block.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.service.graph.*;

public class GraphNamedBlocks extends GhidraScript {
	static final int MAX_LINES = 12;		// lines of calls and jumps shown in one block

	@Override
	public void run() throws Exception {
		Function f = null;
		if (isRunningHeadless() && getScriptArgs().length > 0) {
			String a = getScriptArgs()[0];
			for (Function g : currentProgram.getFunctionManager().getFunctions(true)) if (g.getName().equals(a)) { f = g; break; }
			if (f == null) { Address x = toAddr(a); if (x != null) f = getFunctionContaining(x); }
		}
		else if (currentAddress != null) f = getFunctionContaining(currentAddress);
		if (f == null) { printerr("Put the cursor in a function first"); return; }

		CodeBlockModel model = new BasicBlockModel(currentProgram);
		AttributedGraph graph = new AttributedGraph("Named Block Flow: " + f.getName(), new BlockFlowGraphType());
		Map<Address, AttributedVertex> vertex = new LinkedHashMap<>();
		List<CodeBlock> blocks = new ArrayList<>();
		CodeBlockIterator it = model.getCodeBlocksContaining(f.getBody(), monitor);
		while (it.hasNext()) blocks.add(it.next());
		for (CodeBlock b : blocks) {
			AttributedVertex v = graph.addVertex(b.getFirstStartAddress().toString(), place(f, b.getFirstStartAddress()));
			v.setAttribute("Code", text(f, b));
			v.setVertexType(b.getFirstStartAddress().equals(f.getEntryPoint()) ? ProgramGraphType.ENTRY : exits(b) ? ProgramGraphType.EXIT : ProgramGraphType.BODY);
			vertex.put(b.getFirstStartAddress(), v);
		}
		int edges = 0;
		for (CodeBlock b : blocks) {
			CodeBlockReferenceIterator d = b.getDestinations(monitor);
			while (d.hasNext()) {
				CodeBlockReference r = d.next();
				FlowType ft = r.getFlowType();
				if (ft.isCall()) continue;				// calls are listed inside the block
				Address to = r.getDestinationBlock() == null ? r.getReference() : r.getDestinationBlock().getFirstStartAddress();
				AttributedVertex w = vertex.get(to);
				if (w == null) {					// a jump out of the function: a vertex named after the target
					String id = "out:" + to;
					w = graph.getVertex(id);
					if (w == null) {
						w = graph.addVertex(id, "→ " + name(to));
						w.setAttribute("Code", "→ " + name(to) + "\n" + to);
						w.setVertexType(ProgramGraphType.EXTERNAL);
					}
				}
				AttributedEdge e = graph.addEdge(vertex.get(b.getFirstStartAddress()), w);
				e.setEdgeType(ProgramGraphType.getEdgeType(ft));
				edges++;
			}
		}

		if (isRunningHeadless() || state.getTool() == null) {
			println(graph.getName() + ": " + graph.getVertexCount() + " blocks, " + edges + " edges");
			for (AttributedVertex v : graph.vertexSet()) {
				StringBuilder s = new StringBuilder("[" + v.getVertexType() + "] " + v.getAttribute("Code").replace("\n", " | "));
				for (AttributedEdge e : graph.outgoingEdgesOf(v)) s.append("\n      -> ").append(graph.getEdgeTarget(e).getName()).append(" (").append(e.getEdgeType()).append(")");
				println(s.toString());
			}
			return;
		}
		GraphDisplayBroker broker = state.getTool().getService(GraphDisplayBroker.class);
		if (broker == null) { printerr("No graph service: enable the graph plugins (File > Configure > Graph)"); return; }
		GraphDisplay display = broker.getDefaultGraphDisplay(false, monitor);
		GraphDisplayOptions options = new ProgramGraphDisplayOptions(new BlockFlowGraphType(), state.getTool());
		options.setVertexLabelOverrideAttributeKey("Code");
		display.setGraphDisplayListener(new BlockModelGraphDisplayListener(state.getTool(), model, display));
		display.setGraph(graph, options, "Named Block Flow: " + f.getName(), false, monitor);
	}

	/** The block's label, or the function and the offset in nibbles: Coldstart+28 */
	String place(Function f, Address a) {
		Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(a);
		String at = String.format("%05X", a.getOffset());
		if (s != null && s.getSource() != SourceType.DEFAULT) return s.getName() + "  " + at;
		long o = a.subtract(f.getEntryPoint());
		return (o == 0 ? f.getName() : String.format("%s+%X", f.getName(), o)) + "  " + at;
	}

	/** First line: where the block is. Then each call or jump in it with its target's name. */
	String text(Function f, CodeBlock b) {
		StringBuilder s = new StringBuilder(place(f, b.getFirstStartAddress()));
		int n = 0, more = 0;
		for (Instruction i : currentProgram.getListing().getInstructions(b, true)) {
			FlowType ft = i.getFlowType();
			String m = i.getMnemonicString(), line;
			if (!(ft.isCall() || ft.isJump() || ft.isTerminal() || m.startsWith("RPL.IF"))) continue;
			Address to = target(i);
			if (m.startsWith("RPL.IF")) {					// a conditional word: the word itself
				Reference[] r = i.getOperandReferences(0);
				line = "if " + (r.length > 0 ? name(r[0].getToAddress()) : i.getDefaultOperandRepresentation(0));
			}
			else if (m.equals("RPL.CTL")) line = ";";
			else if (m.equals("RPL.TYPE")) line = "if args are " + i.getDefaultOperandRepresentation(1).replace("0x", "#");	// a CKn&Dispatch case
			else if (m.startsWith("RPL") && to != null) line = name(to);		// an RPL element: just the word it runs
			else if (m.startsWith("RPL")) line = ";";
			else if (to != null) line = m + " " + name(to);
			else if (ft.isTerminal()) line = m;
			else continue;
			if (n < MAX_LINES) s.append("\n").append(line); else more++;
			n++;
		}
		if (more > 0) s.append("\n... ").append(more).append(" more");
		return s.toString();
	}

	/** Where a call or jump goes: an override first (named ROM pointers), then the flow. */
	Address target(Instruction i) {
		for (Reference r : i.getReferencesFrom())
			if (r.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL || r.getReferenceType() == RefType.JUMP_OVERRIDE_UNCONDITIONAL) return r.getToAddress();
		Address[] fl = i.getFlows();
		if (fl != null && fl.length > 0) return fl[0];
		for (Reference r : i.getReferencesFrom()) if (r.getReferenceType().isFlow()) return r.getToAddress();
		return null;
	}

	String name(Address a) {
		Function g = getFunctionAt(a);
		if (g != null) return g.getName();
		Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(a);
		if (s != null && s.getSource() != SourceType.DEFAULT) return s.getName();
		Function c = getFunctionContaining(a);
		return c != null ? String.format("%s+%X", c.getName(), a.subtract(c.getEntryPoint())) : String.format("%05X", a.getOffset());
	}

	boolean exits(CodeBlock b) throws Exception {
		CodeBlockReferenceIterator d = b.getDestinations(monitor);
		while (d.hasNext()) if (!d.next().getFlowType().isCall()) return false;
		return true;
	}
}
