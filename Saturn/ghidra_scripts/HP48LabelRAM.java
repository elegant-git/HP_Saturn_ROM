// Labels the HP48G/GX system RAM variables (80000-80AFF) in a program prepared by HP48SetupROM.java.
//
// Names come from the GX table in Mika Heiskanen's entry list.  That table was made from ROM M; R uses
// the same RAM layout.  Where decomp48 already supplied a name, that one stays in front and the entry
// list's name is added as a second label, so both can be searched.  Can be run again at any time.
//
// SPDX-License-Identifier: MIT (name sources: see THIRD_PARTY.md)
//
//@category HP48
//@menupath Tools.HP48.Label RAM variables

import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;

public class HP48LabelRAM extends GhidraScript {

	// address name length-in-nibbles description   (length 0: not known)
	static final String[] TABLE = {
		"80000 RAMID 5 Signature A5C3F, shows that RAM is intact",
		"80005 RAMSIZE 5 RAM size mask",
		"8000A RAMSIZE2 0 ",
		"80010 WSLOGDAT1 1 Reason for the latest warmstart",
		"80011 WSLOGTICKS1 17 Time of the latest warmstart, with checksum",
		"80036 WSLOGLAST 0 Start of the oldest log entry, used when shifting the warmstart log",
		"80048 WSLOGLASTWD 0 End area of the warmstart log, used when shifting it",
		"80058 ACCESSTIME 13 Timer access time",
		"80065 ACCESSCRC 4 Checksum of ACCESSTIME",
		"80069 TIMEOUT 13 Automatic power-off time",
		"80076 TIMEOUTCLK 1 Power-off timer active (F) or not (0)",
		"80077 TIMEOUTCLK? 0 ",
		"800E1 CARDST 1 Previous card status",
		"800E2 CARD1CRC 4 Previous checksum of card 1",
		"800E8 RAMsave 3 Earlier RAM base and size mask",
		"800F5 IRAMBUFF 0 Buffer for copying data out of hidden ROM",
		"80319 RECVBUF 512 Serial receive buffer",
		"80519 RECVHEAD 0 Serial buffer counters",
		"8051B uart_open 0 ",
		"8051E uart_handshk 1 Serial handshake setting",
		"80520 uart_parity 1 Serial parity setting",
		"80523 uart_ioc 0 ",
		"8052F PORTST 0 ",
		"805DB INTRSAVE 0 CPU registers saved during an interrupt",
		"805E0 STsave 0 ",
		"805F4 GOTOsave 15 Scratch copy of C.A, RSTK and B.A",
		"80603 GOTOmode 2 Scratch copy of the HEX/DEC mode",
		"80605 INTRSAVEST 3 Interrupt copy of ST",
		"80608 INTRSAVEB 16 Interrupt copy of B",
		"80642 ORghost 3 Copy of the keyboard output register",
		"80645 VDISPSTART 5 Address of the first displayed grob row",
		"8064A VDISPEND 5 End address of the display grob",
		"80654 ANN2SAVE 0 ",
		"80655 CLKSPEED 5 Measured CPU speed",
		"8065A INITEN 1 Blocks some ON-key actions while HOME changes",
		"8065B DISABLE_KBD 1 0 = keyboard enabled",
		"8065C KEYSTATE 13 Keys currently down",
		"80669 KEYBUFFER 34 Key queue: start index, end index, 16 keys",
		"8068B POPPEDKEY 2 Key last taken from the queue",
		"8068D DISPADDRg 5 Display start address",
		"80692 LINEOFFSg 3 Display row offset",
		"80695 MENUADDRg 5 Menu display address",
		"8069A LINECOUNTg 2 Display row counter",
		"8069C RSTKSAVE 30 Six saved return stack levels",
		"806BA R1R2SAVE 11 Saved R1.A and R2.A",
		"806C5 GLINEOFFLOW 0 ",
		"806C6 GLINECOUNTg 0 ",
		"806C8 GLINESAVE 0 ",
		"806CB GLINEOFFSAVE 0 ",
		"806D0 VDISP2 5 -> menu grob",
		"806D5 ADISP 5 -> stack (text) grob",
		"806DA VDISP 5 -> grob being displayed",
		"806DF PDISP 0 ",
		"806E4 GDISP 5 -> graphics grob (PICT)",
		"806E9 TEMPBOT 5 -> start of temporary objects",
		"806EE TEMPTOP 5 -> end of temporary objects",
		"806F3 RETTOP 5 -> top of the RPL return stack",
		"806F8 DSKTOP 5 -> top of the data stack",
		"806FD DSKBOT 5 -> bottom of the data stack",
		"80702 TEMPENV 5 -> temporary environments (LAMs)",
		"80707 LOOPENV 5 -> DO/LOOP environments",
		"8070C TOUCHTAB 5 -> menu key table",
		"80711 HOMETOP 5 -> HOME directory",
		"80716 PORT0TOP 5 -> port 0",
		"8071B CONTEXT 5 -> current directory",
		"80720 LCONTEXT 5 -> last directory",
		"80725 UserKeys 5 -> user key assignments",
		"8072A Alarms 5 -> alarm list",
		"8072F RPLTOP 5 Saved D0, the RPL instruction pointer",
		"80734 TEMPSAVEA 5 Scratch copy of A.A",
		"80739 CKARG1 5 -> saved argument 1 (LASTARG)",
		"8073E CKARG2 5 -> saved argument 2 (LASTARG)",
		"80743 CKARG3 5 -> saved argument 3 (LASTARG)",
		"80748 CKARG4 5 -> saved argument 4 (LASTARG)",
		"8074D CKARG5 5 -> saved argument 5 (LASTARG)",
		"80752 MEMOUTHXS 5 -> memory reserve for out-of-memory handling",
		"8075C HISTORY1 5 -> most recent command line",
		"80761 HISTORY2 5 -> 2nd command line",
		"80766 HISTORY3 5 -> 3rd command line",
		"8076B HISTORY4 5 -> 4th command line",
		"80775 KERRM 5 -> Kermit error message",
		"8077F EXITMSG 5 -> user error message",
		"80784 AppDisplay 0 ",
		"80789 AppKeys 0 ",
		"8078E AppExitCond 0 ",
		"80793 AppError 0 ",
		"80798 CtlAlarm 0 ",
		"8079D MenuDef 0 ",
		"807A2 LastMenuDef 0 ",
		"807A7 MenuData 0 ",
		"807AC MenuRowAct 0 ",
		"807B1 LabelDef 0 ",
		"807B6 MenuKeysNS 0 ",
		"807BB MenuKeysLS 0 ",
		"807C0 MenuKeysRS 0 ",
		"807C5 ReviewKey 0 ",
		"807CA SavedContext 0 ",
		"807CF TrackAct 0 ",
		"807D4 ExitAction 0 ",
		"807D9 LASTCKCMD 5 Command last recorded by a CKn word",
		"807DE KeyOb 0 ",
		"807E3 PORT0rstk 0 ",
		"807E8 PORT0save 0 ",
		"807ED FREETOP 5 Saved D.A, free memory in stack levels",
		"807F2 ERRN 0 ",
		"807F7 ATTNFLG 0 ATTN (ON) press counter",
		"807FC FIRSTPROC 5 -> outermost RPL program",
		"8080E UNUSED 0 ",
		"8081D STACKMARK 5 Stack depth recorded by a CKn word",
		"80822 RANDOMSEED 15 Random number seed",
		"80831 ClkOnsave 1 Saved clock-display flag",
		"80832 AlarmSet? 0 ",
		"80833 AlarmOff? 0 ",
		"80834 Douse? 0 ",
		"80835 AlarmMode 0 ",
		"80836 LastAlarm 5 Number of the last alarm",
		"8083B PASTDUE# 5 Number of past-due alarms",
		"80840 WarnData 1 Low battery warnings: port 2, port 1, system",
		"80841 ANNUNCIATORS 2 Annunciators: busy, alpha, right shift, left shift",
		"80843 SystemFlags 16 System flags -1 to -64",
		"80853 UserFlags 16 User flags 1 to 64",
		"80865 FIRSTCHAR 5 Column of the first visible edit character",
		"8086A EditParts 5 Number of edit lines",
		"80874 1stEditLine 5 Number of the first visible edit line",
		"8087A HISTORYNUM 1 Number of saved command lines",
		"8087B CKARGNUM 1 Number of saved arguments",
		"8087D LASTERRN 5 Last error number",
		"80882 CURSORPOS 5 Cursor position in the text",
		"80887 CURSORLINE 5 Cursor line",
		"8088C CURSOROFFSET 2 Cursor column on screen",
		"8088E CURSORSTATE 1 Whether cursor or character is drawn",
		"8088F CurChar 2 Character under the cursor",
		"80891 CharGrob 40 Grob of that character, for blinking",
		"808B9 CURSORX 5 Cursor x position in pixels",
		"808BE CURSORY 5 Cursor y position in pixels",
		"808CC Blink 1 Cursor blink counter",
		"808CD Indent 1 Indentation counter",
		"808CE RstkSave 0 ",
		"808D3 TempenvSave 0 ",
		"808E2 StSave 0 ",
		"808E3 Rstk1Save 0 ",
		"808E8 Rstk2Save 0 ",
		"808EE DcompWidth 2 Decompiler line width",
		"80911 Lock 1 Pending alpha lock",
		"80912 PrgmEntry 1 PRG entry mode",
		"80914 MatWrWidth 2 MatrixWriter column width",
		"80916 MatWrGoDir 0 MatrixWriter cursor direction",
		"8091B ClkOnNib 1 Clock display on",
		"80924 IoStatus 0 ",
		"80947 MenuRow 5 Current menu page",
		"80951 KeyRomp 0 ",
		"8099E LastMenuRow 5 Previous menu page",
		"809A3 ROMPTAB 0 Library count, then number and address of each"
	};
	static final int FIRST = 0x80000, LAST = 0x80AFF;
	AddressSpace ram;
	SymbolTable st;
	Listing lst;
	ReferenceManager rm;

	boolean named(Address a) {
		for (Symbol s : st.getSymbols(a)) if (s.getSource() != SourceType.DEFAULT) return true;
		return false;
	}
	boolean inRam(long v) { return v >= FIRST && v <= LAST; }

	/** Follows D0/D1 through D0=D0+n, which the setup script does not, and records the RAM accesses. */
	int pointerWalk() throws Exception {
		long[] p = { -1, -1 };
		boolean[] moved = new boolean[2];
		Address expect = null;
		int added = 0;
		for (Instruction i : lst.getInstructions(true)) {
			monitor.checkCancelled();
			Address a = i.getAddress();
			if (!a.equals(expect) || i.getReferenceIteratorTo().hasNext()) p[0] = p[1] = -1;
			expect = i.getFallThrough();
			String m = i.getMnemonicString();
			if (m.startsWith("RPL") || i.getFlowType().isCall()) { p[0] = p[1] = -1; continue; }
			byte[] b = i.getBytes();
			for (int r = 0; r < 2; r++) {
				String d = "D" + r;
				if (m.startsWith(d + "=(")) {
					int n = m.charAt(4) - '0';
					long v = 0;
					for (int k = n - 1; k >= 0; k--) v = v << 4 | b[2 + k];
					if (n == 5) p[r] = v;
					else if (n == 4) p[r] = (p[r] >= 0 ? p[r] & 0xF0000 : 0x80000) | v;
					else p[r] = p[r] >= 0 ? p[r] & 0xFFF00 | v : -1;
					moved[r] = false;
				}
				else if (m.equals(d + "=" + d + "+") || m.equals(d + "=" + d + "-")) {
					if (p[r] >= 0) p[r] += (b[2] + 1) * (m.endsWith("+") ? 1 : -1);
					moved[r] = true;
				}
				else if (m.contains("DAT" + r)) {
					if (moved[r] && inRam(p[r])) {
						Address t = ram.getAddress(p[r]);
						if (rm.getReference(a, t, Reference.MNEMONIC) == null) {
							rm.addMemoryReference(a, t, m.startsWith("DAT") ? RefType.WRITE : RefType.READ, SourceType.ANALYSIS, Reference.MNEMONIC);
							added++;
						}
					}
				}
				else if (m.startsWith(d) || m.contains(d + "EX") || m.contains(d + "XS")) p[r] = -1;
			}
		}
		return added;
	}

	@Override
	public void run() throws Exception {
		MemoryBlock b = currentProgram.getMemory().getBlock("RAM");
		if (b == null || b.getStart().getOffset() != FIRST) { popup("Run HP48SetupROM.java on a G/GX ROM first."); return; }
		ram = b.getStart().getAddressSpace();
		st = currentProgram.getSymbolTable();
		lst = currentProgram.getListing();
		rm = currentProgram.getReferenceManager();

		int refs = pointerWalk(), fresh = 0, alias = 0, notes = 0, derived = 0;
		for (String row : TABLE) {
			String[] f = row.split(" ", 4);
			Address a = ram.getAddress(Long.parseLong(f[0], 16));
			boolean had = named(a);
			if (st.getSymbol(f[1], a, null) == null) {
				Symbol s = st.createLabel(a, f[1], SourceType.IMPORTED);
				if (had) alias++; else { s.setPrimary(); fresh++; }
			}
			int n = Integer.parseInt(f[2]);
			if (n > 0 && lst.getDefinedDataAt(a) == null) {
				DataType t = Set.of(1, 2, 3, 4, 5, 8, 12, 16).contains(n) ? BuiltInDataTypeManager.getDataTypeManager().getDataType(CategoryPath.ROOT, "hex" + n) : null;
				if (t == null) t = n <= 8 ? Undefined.getUndefinedDataType(n) : new ArrayDataType(ByteDataType.dataType, n, 1);
				try { lst.createData(a, t); }
				catch (Exception e) { /* a part of it is already defined */ }
			}
			if (!f[3].isEmpty()) {
				String old = lst.getComment(CommentType.EOL, a);
				if (old == null || !old.contains(f[3])) { lst.setComment(a, CommentType.EOL, old == null ? f[3] : old + "\n" + f[3]); notes++; }
			}
		}
		// addresses the ROM uses inside a variable: name them after the variable they belong to
		List<Address> used = new ArrayList<>();
		for (Address a : rm.getReferenceDestinationIterator(new AddressSet(ram.getAddress(FIRST), ram.getAddress(LAST)), true)) if (!named(a)) used.add(a);
		for (Address a : used) {
			Address q = a;
			String base = null;
			while (base == null && q.getOffset() > FIRST) {
				q = q.subtract(1);
				if (named(q)) { Symbol s = st.getPrimarySymbol(q); if (!s.getName().matches(".*\\+[0-9A-F]+h")) base = s.getName(); }
			}
			if (base == null) continue;
			st.createLabel(a, String.format("%s+%Xh", base, a.subtract(q)), SourceType.ANALYSIS).setPrimary();
			derived++;
		}
		println(String.format("RAM: %d new names, %d second names, %d descriptions, %d addresses inside variables named, %d references added",
			fresh, alias, notes, derived, refs));
	}
}
