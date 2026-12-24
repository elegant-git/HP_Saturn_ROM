# Saturn: HP48 and HP-71B processor module for Ghidra

Disassembles and decompiles ROM code of HP calculators with the
[HP Saturn](https://en.wikipedia.org/wiki/HP_Saturn) processor in
[Ghidra](https://github.com/NationalSecurityAgency/ghidra).

| Calculator | What you get |
|---|---|
| **HP48G/GX** | Saturn machine code **and** the System RPL threads that make up most of the ROM. RPL secondaries become functions with real control flow. |
| **HP-71B** | The operating system ROM, with HP's 868 supported entry points, 105 more routines from HP's internal documentation, system RAM, BASIC keywords and error messages named. |

![HP48GX routine 5ROLL in Ghidra: listing on the left, decompiled code on the right](48g_5ROLL.png)

*HP48GX, ROM revision R: the routine `5ROLL`.*

![HP-71B cold start and interrupt routines in Ghidra: listing on the left, decompiled code on the right, script summary below](71b_COLDST.png)

*HP-71B, operating system 2CDCC: the cold start `COLDST` and the interrupt routine `INTRPT`, with the
setup script's summary in the console.*

No ROM images are included. You need a dump of your own calculator's ROM.

## Documented and inferred names

Of the 11,871 functions in HP48GX ROM R (not counting the 401 [ROM pointer stubs](#rom-pointers)), 10,134 (85%) have a documented name, from decomp48 or the entry
lists. The other 1,737 (15%) have names inferred by this project:

| Exact | High | Medium | Low |
|---|---|---|---|
| 1,060 | 492 | 162 | 23 |

**[See the table of inferred names (CSV)](Saturn/data/inferred/hp48gx_r_inferred_names.csv)**, with the evidence
for each. [Inferred names](#inferred-names) explains the levels and how to correct a name.

Of the 2,530 functions in the HP-71B operating system 2CDCC:

| Named by | Functions |
|---|---|
| HP's *HP71 Entry Points* list (868 supported entry points, and `uMODES`) | 1,039 |
| HP's *Internal Design Specification* Vol. II (entry points HP did not support) | 105 |
| The ROM's own keyword tables (`kw_SIN`, `kw_COPY_parse`, ...) | 229 |
| This project: continuations such as `COLDST_cont` | 2 |
| This project: inferred names | 1,150 (45%) |

Ghidra also names 209 short jump stubs after their target. Of the inferred names, 791 describe what the routine
does or who uses it; the other 359 only say where it is. See [HP-71B inferred names](#hp-71b-inferred-names).

The Volume II names come without addresses, so this project placed them in the ROM.
**[See the table of these names (CSV)](Saturn/data/hp71b/hp71b_cdcc_ids_names.csv)**, with the page, the
confidence and the evidence for each. [HP-71B names from Volume II](#hp-71b-names-from-volume-ii) has the details.

## Decompiled code

All of this is the decompiler's own output; only the `...` mark cuts. [Reading the
output](#reading-the-output) explains the notation.

### HP48GX: System RPL

```c
/* SIN (XLIB 2 81) H:0CC */                 /* Display current menu */
void __rpl xSIN(void)                       void __rpl DispMenu.1(void)
{                                           {
  CK1&Dispatch();                             ...
  cVar1 = args_are(1);                        ONE_DO();
  if (cVar1 != '\0') {                        do {
    %SIN();                                     INDEX@();
    return;                                     GETDF();
  }                                             DoLabel();
  cVar1 = args_are(2);                          bVar1 = LOOP();
  if (cVar1 != '\0') {                        } while (!bVar1);
    C%SIN();                                  AddVertSync();
    return;                                   return;
  }                                         }
  ...
```

Storing a library or backup in port 0, with its two `?SKIP` conditions:

```c
/* Store to port0 (1:LIB/BAK) Does NEWOB & memory check */

void __rpl XSTOp0OB(void)

{
  bool bVar1;
  
  GARBAGE();
  FREEINTEMP?();
  bVar1 = ?SKIP();
  if (bVar1) {
    TOTEMPOB();
  }
  romproom();
  MEM();
  #<();
  bVar1 = ?SKIP();
  if (bVar1) {
    SETMEMERR();
  }
  freeCFGcode();
  return;
}
```

### HP48GX: machine code

The carry flag is the return value, here 1 (set) if the block is larger than 100h nibbles:

```c
undefined1 BubbleUp(void)

{
  uint uVar1;
  
  uVar1 = C;
  A = C;
  C = 0x100;
  if (uVar1 < 0x101) {
    nUnCover4K();
    C = (uint)(&IRAMBUFF + A) & 0xfffff;
    D1 = C;
    D1ADJ();
    D0 = D0 + A & 0xfffff;
    C = A;
    MOVEUP();
    CoverUp();
    AllowIntr();
    return 0;
  }
  return 1;
}
```

### HP-71B: a BASIC function

`UPRC$` pops the string, converts it character by character and goes back to the expression evaluator:

```c
/* BASIC function UPRC$ (token AB): execution */

void kw_UPRC$(void)

{
  undefined2 uVar1;
  bool bVar2;
  
  C = D1;
  D = D1;
  POP1S();
  B = A >> 1;
  B_hi = 0;
  B_s = 0;
  while (bVar2 = B != 0, B = B - 1 & 0xfffff, bVar2) {
    CNVUCR();
    uVar1 = nib_unpack((undefined1)A);
    *D1 = uVar1;
    D1 = D1 + 1;
  }
  C = D;
  D1 = D;
  EXPR();
  return;
}
```

### HP-71B: system code

The cold start puts an address on the return stack and "returns" to it. The setup script follows that:

```c
void COLDST(void)                           void COLDST_cont(void)
{                                           {
  C = COLDST_cont;                            ...
  rti();                                      WIPOUT();
  COLDST_cont();                              DSPRST();
  return;                                     LCDINI();
}                                             ...
                                              CONF();
                                              ...
```

Moving the cursor right a given number of places, stopping early when `CURSRR` returns with carry set:

```c
void CURSRT(void)

{
  bool bVar1;
  char cVar2;
  
  D1 = C;
  CURSFL();
  do {
    bVar1 = D1 == 0;
    D1 = D1 - 1;
    if (bVar1) {
      return;
    }
    cVar2 = CURSRR();
  } while (cVar2 == '\0');
  C = C & 0xfff00 | 0x3c;
  ESCSEQ();
  return;
}
```

## Requirements

| | |
|---|---|
| **Ghidra 12.x** | [Ghidra releases](https://github.com/NationalSecurityAgency/ghidra/releases). Tested on 12.2, the HP48 part also on 12.1.3. |
| **JDK** | The version Ghidra asks for: 25 for Ghidra 12.2, 21 for 12.1. |

Nothing else is needed. The HP48GX names, formats and comments from rs1n's
[decomp48](https://github.com/rs1n/decomp48) are included, under its MIT licence.

## Install

1. Download [`ghidra_Saturn.zip`](ghidra_Saturn.zip). Do not unzip it.
2. In Ghidra's project window choose **File > Install Extensions**, press **+**, select the zip, make
   sure **Saturn** is ticked, and restart Ghidra.
   The zip is labelled for 12.2. Another 12.x version warns about that. Accept it, or edit the
   `version=` line in `Saturn/extension.properties` and run `python build.py`.

Ghidra compiles the language the first time it is used, which takes a few seconds.

Manual alternative: unzip and copy the `Saturn` folder to `<ghidra>/Ghidra/Processors/`, then restart.

## Load an HP48GX ROM

1. **File > Import File**, pick the ROM dump (the usual packed 512 KB file). Format **Raw Binary**,
   language **Saturn**, compiler **default**. Leave the base address at 0.
2. Open it in the CodeBrowser and answer **No** to "analyze now?".
3. **Window > Script Manager**, category **HP48**, run **HP48SetupROM.java**.
   On revision R it asks nothing and takes about half a minute.
4. Press **G** and go to a name (`xSIN`, `GETPTR`, `DispMenu.1`) or an address (`3188`).

To use newer decomp48 files, replace the three `.gx` files in `data/decomp48` of the installed extension.

Auto-analysis is not needed. If you run it, keep the analyzers the script switched off switched off:
Ghidra's guesses about non-returning functions and address tables wreck threaded code.

Without the GUI: see [Headless use](#headless-use).

### Data types

Ghidra's own types read memory a byte at a time, and here each byte holds one nibble, so an address or a real number
in the ROM shows up as a row of meaningless bytes. The extension adds Saturn types that read nibbles (they appear
under **BuiltInTypes**) and the setup applies them:

| Type | Length | Shows | Used for |
|---|---|---|---|
| `saddr` | 5 | `DOBINT`, `#3188A`: the name of the address if it has one | Prologs, object pointers, tables of addresses |
| `hex1` ... `hex16` | 1-16 | `#0000D` | Fields, counters, lengths; also the RAM variables |
| `sreal`, `sereal` | 16, 21 | `3.14159265359`, `-1.E-10000` | The body of a real and an extended real |
| `satchar` | 2 | `'k'` | A character |
| `sstring` | any | `"STATL"` | Text: two nibbles a character |
| `shex` | any | `#0526260410` | The body of a hex string, most significant digit first |
| `nibs` | any | `3000000000000` | Other data, in memory order |
| `srel3`, `srel5` | 3, 5 | `kw_CAT_parse`: the address it reaches | HP-71B self-relative pointers: a signed offset from the field itself |

RPL objects outside the threads become structures in the program's data types, under **HP48 RPL**:
`RPL_bint`, `RPL_real`, `RPL_ereal`, `RPL_complex`, `RPL_ecomplex`, `RPL_char`, `RPL_romptr` (library and
command number), `RPL_lenhdr` (prolog and length of a string, hex string, array or library), `RPL_grobhdr`
(prolog, length, height, width) and `RPL_namehdr` (identifiers, local names, tags). Open one in the Listing
to see its fields, for example `prolog=DOBINT value=#0062E`. Inside a thread the prolog is an RPL element and
only the body is typed: `hex5` after `DOBINT`, `sreal` after `DOREAL`, length and `sstring` after `DOCSTR`.
On revision R, setup types 21,961 data items this way.

The same structures are in the archive **saturn_rpl** (Data Type Manager, **Open Ghidra Data Type Archive**),
to apply by hand, for example to RAM or to a library you load separately.

Pointers in registers stay plain numbers: the decompiler keeps the processor's 4-byte pointer size, which fits
the D0/D1 registers. A pointer stored in memory, in the ROM or in RAM, is a `saddr`.

**RPL registers.** In System RPL, D1 points at the top of the data stack and D0 is I, the pointer to the next
object of the running thread. Both point at 5-nibble slots that hold object addresses, so in machine code that uses
them this way setup gives them the type `saddr *` (**HP48RplRegisters.java**). One step is then one slot:

```c
void __rpl 2DROP(void)            /* before: D1 = D1 + 10; */
{
  saddr *D0;
  saddr *D1;

  D1 = D1 + 2;                    /* two stack levels */
  ...
  A = (undefined5 *)nib_pack(*D0);   /* the next object of the thread */
  D0 = D0 + 1;
```

Only routines that use D0 and D1 the RPL way from start to end are typed: they end in the RPL inner loop and never
load D0 or D1 with a fixed address, never exchange them with A or C and never call `SAVPTR`. That is 584 routines on
revision R, among them `DUP`, `SWAP`, `DROP` and most stack and object primitives. Elsewhere D0 and D1 are plain
memory pointers (after `SAVPTR`, for example `D0 = &AVMEM`) and stay untyped. The other RPL registers are left as
they are: B (the return stack) and D (free memory, counted in 5-nibble units) also hold other values in many routines.

### ROM pointers

A ROM pointer (`ROMPTR 0E7 001`, an XLIB name) runs command 1 of library 0E7. Setup looks the command up in the
library tables in the ROM, so the decompiler shows the routine it reaches instead of a call to the `DOROMP` prolog.
Library dispatchers, such as `xZFACTOR`, read as a list of named routines:

```c
  CK2&Dispatch();
  cVar1 = args_are(0x11);
  if (cVar1 != '\0') {
    UT%Z();
    return;
  }
```

`0x11` is real on level 2 and level 1; `UT%Z` is `ROMPTR 0E7 001 ~UT%Z`.

- A pointer to code calls the routine (`UT%Z`), or the machine code of a code object (`MFPutChr.code`).
- A pointer to data, such as a local name or a grob, calls a stub named after the ROM pointer:
  `~MFRclCellX()` recalls the local variable `'MF2`. The stubs are in block **ROMPTR** at 1000000, one byte
  each in ROM pointer order (401 on revision R), with a comment naming the ROM pointer and the object. They hold no
  code, so decompiling a stub itself shows nothing useful.
- On revision R, 3,601 ROM pointers go to a routine and 838 to a stub; none is left as `DOROMP`.

The [MineHunt example](examples/minehunt/) follows one library from the decompiled routines to a playable web page.

### ROM pointer list

Every ROM pointer of revision R, 3,564 in 42 libraries, is in two tables:

- **[hp48gx_r_romptrs.csv](Saturn/data/romptr/hp48gx_r_romptrs.csv)**: each ROM pointer with its library,
  `XLIB` number in decimal, entry address, kind of object, the name Ghidra shows, decomp48's ROM pointer name,
  the user command it is (if any), where the name comes from (`decomp48` or `inferred`), whether HP supports
  the entry, and where the machine code starts for a code object.
- **[hp48gx_r_romptrs_described.csv](Saturn/data/romptr/hp48gx_r_romptrs_described.csv)**: the same, with
  three more columns:
  - `library_about`: what the library is for.
  - `description`, with `description_source`: for the 527 user commands, a one-line description written for
    this list (`command`); otherwise decomp48's comment (`decomp48`) or the evidence for an inferred name
    (`inferred`). The other routines have none.
  - `summary`: generated from the decompiled code or the object, for every entry. For a routine it gives the
    argument check, the type dispatch, local and global variables, messages, errors it can raise, strings and
    the routines it calls (`Takes 2 arguments. Dispatches on the argument types: real, real → UT%Z; ...`). For data
    it says what the object is: `Local variable 'MF2: running it recalls the variable`, `Array of 9 ROM pointers:
    ~xABS, ~xDOT, ...`, `Menu key "RECT": ...`. A summary lists what the code uses; it is not an explanation of
    what the routine is for.

Nearly all ROM pointer targets have decomp48 names; four get an inferred name instead of decomp48's
placeholder (`~L_CABAC` becomes `AngUnitCode`). The library descriptions and command descriptions are in
[`hp48_libraries.tsv`](Saturn/data/romptr/hp48_libraries.tsv) and
[`hp48_commands.tsv`](Saturn/data/romptr/hp48_commands.tsv).

To make the tables again, after setup on revision R:

```sh
analyzeHeadless ~/ghidra_projects HP48 -process -noanalysis -readOnly -scriptPath Saturn/dev \
  -postScript ExportRomptrs.java /tmp/romptrs.tsv Saturn/data/decomp48/symbols.gx
python3 Saturn/dev/romptr_list.py /tmp/romptrs.tsv
```

### RAM variables

Setup also runs **HP48LabelRAM.java**, which names the system variables at 80000-80AFF from the GX
table in Mika Heiskanen's entry list. It is safe to run again.

- decomp48's name stays in front and the entry list's name is a second label: `RSKTOP` / `RETTOP`.
  **G** finds either. The decompiler shows the first one.
- `IRAMBUFF+5h` is an address the ROM uses inside a larger variable.
- The list's `RAMEND` (8000F) is left out because decomp48 uses that name for 807E8.
- Some of the list's descriptions are its author's best guesses.

### Supported entry points and extra ROM names

On ROM R, setup also runs **HP48LabelROM.java**.

- Functions at addresses HP promised not to move between revisions get the function tag
  **supported**. See them all with **Window > Function Tags**.
- It adds about 65 names from HP's list as shipped with Jazz, Mika Heiskanen's entry list and the SysRPL
  book, nearly all as second labels next to decomp48's name.

### Inferred names

1,737 functions of ROM R have no name in decomp48 or in HP's lists. Setup gives them one with
**HP48LabelInferred.java**. These names are **this project's own analysis, not documentation**:

- Each has the function tag **inferred** and one for its confidence, and a comment with the evidence.
- They are all in one table,
  [`hp48gx_r_inferred_names.csv`](Saturn/data/inferred/hp48gx_r_inferred_names.csv), with method, confidence,
  evidence, callers and a code excerpt.

| Confidence | Count | Meaning |
|---|---|---|
| `exact` | 1,060 | Follows from the ROM's structure or from the routine's complete code: `ToByteMenu.key` is the key action in `ToByteMenu`, `j_SAVPTR` jumps to `SAVPTR`, `SPLITC_DIVF` does just those two. |
| `high` | 492 | Read from the routine's complete code, or from rs1n's comment on it. |
| `medium` | 162 | The purpose is inferred from code and callers. |
| `low` | 23 | A guess, with `maybe_` in front of the name. |

The names were made in passes, recorded in the `pass` column. Pass 1 named every function. Pass 2 looked at
each unknown, low or medium name again, now that its neighbours had names; it named 30 of the 62 unknown
ones and gave 36 others a higher confidence or a better name. Pass 3 changed only one more: the remaining unknowns are steps
inside the statistics distributions and the polynomial root finder, plus a few short fragments; their
neighbours are named but do not explain them. Pass 4 read the code of those 32 and gave each an educated guess:
most turned out to be small helpers (alternate entry points, work-area address loaders, counter steps),
the rest are rated `medium` or `low`. Column `based_on` lists the other inferred names a row relies
on, so a correction can be followed to the names that depend on it.

None of them has been checked by running the code. To correct one, edit the CSV in `data/inferred` of the
installed extension and run **HP48LabelInferred.java** again (or give it the path of your own copy as a
script argument). Put `ok` in the `review` column for a name you have checked, or `wrong` to drop it; `review_note`
is free text. Names you typed into Ghidra yourself are never overwritten.

### Other HP48 ROM revisions

decomp48's files describe revision R. For another G/GX revision the script asks for a revision R
image too, lines the two ROMs up, and carries the entries over (headless: give it as a script argument). On revision M, 96.5% of the ROM lined up and 338 of about 24,800 entries were dropped.

The 256 KB S/SX ROMs are untested.

## Load an HP-71B ROM

1. Import the 64 KB operating system ROM the same way: **Raw Binary**, language **Saturn**, base
   address 0, and **No** to "analyze now?".
2. In the Script Manager, category **HP71**, run **HP71SetupROM.java**. It asks nothing and takes a few
   seconds.
3. Press **G** and go to a name (`MAINLP`, `kw_SIN`, `MSGTBL`) or an address (`BE53`).

Tested with the operating system version that shows `2CDCC`. On other versions the script still names
HP's supported entry points, which do not move, but leaves out keywords, messages and the Volume II names.

| You see | Meaning |
|---|---|
| `FINDA`, `MTHSTK`, ... | HP's own names for 868 ROM entry points and about 200 RAM and I/O locations. Entry points that are code have the function tag **supported**. |
| `EXCADR`, `POKEP`, `FILSKP`, ... | HP's names from the *Internal Design Specification* Vol. II for routines HP did not support. Function tags **IDS** and **IDS: exact / high / medium**; the comment above each one gives the page and why it is at this address. |
| `kw_SIN`, `kw_COPY_parse`, `kw_COPY_decompile` | Routines of a BASIC keyword, found through the ROM's keyword tables (the main one and the mainframe's XROM 01 one with `RENAME`, `MERGE`, `CAT$` ...): execution, parsing, decompiling. |
| `poll pCAT` after a call to `POLL` | The poll number stored behind the call. |
| `if F5 token ELSE` after `WRDSCN` or `FINDA` | One line of a branch table stored behind the call, with a reference to its target. |
| `error 43: NEXT w/o FOR` | The message a routine is about to report, read from the ROM's message table. |
| `return to 001EE` | The address is put on the return stack, and the next return goes there. `COLDST_cont` is such a continuation. |
| `goes on at ..., inside the instruction at ...` | Deliberate overlap: the ROM jumps into the middle of an instruction to save space. |

About 92% of the ROM is accounted for as code or known tables. The rest stays undefined: mostly the
character and key tables and code nothing known leads to. Branch tables behind a call are shown
as data with references, not as a `switch`, and their targets are separate functions.

The HP-71B part does not use decomp48's files or engine. Its ROM is machine code without System RPL, so
there are no object prologues or format entries to look up: the script traces the code from the entry
points and from the ROM's own tables. The other way round works: [`decomp48_hp71b`](decomp48_hp71b) has
the results in decomp48's format (`.71b` files), so that decomp48 can list the HP-71B ROM.

Without the GUI: see [Headless use](#headless-use).

### HP-71B data types

Setup gives every table it reads the same Saturn types as on the HP48 (see [Data types](#data-types)), so the
Listing shows values instead of rows of nibbles. All 1,497 data items of version 2CDCC are typed:

| Data | Type | Shows |
|---|---|---|
| Keyword table entry | `HP71_keyword` (under **HP71**): `text` (`hex3`), `execute` (`srel5`), `type` (`hex1`) | `execute = kw_SIN` |
| Parse and decompile pointers of a statement, jump-table cases | `srel5`, `srel3` | `kw_CAT_parse`, `LINEP` |
| Keyword text | `hex1` length, `sstring`, `hex2` token | `"UPRC$"` |
| Messages | `hex2` length, `hex2` number, `nibs` body (the comment gives the text) | |
| Poll numbers, tokens in branch tables, masks, buffer IDs | `hex2`, `hex4`, `hex3` | `#14` |
| Prompts, revision letters | `sstring`, `satchar` | `'C'` |
| RAM and I/O locations | `hex1` ... `hex16`, or `nibs` | |

`srel3` and `srel5` are new Saturn types for the HP-71B's self-relative pointers: a signed offset counted from
the field's own address. They show the address reached, by name if it has one.

**The math stack.** During expression evaluation D1 points at the math stack (HP's Volume II, for the function
returns `FNRTN1`-`FNRTN4`: "D0 = PC, D1 = stack pointer"). Setup types D1 as `sreal *` in those four routines, so
pushing a result reads `D1 = D1 + -1`, one real. The BASIC functions themselves leave the stack to these routines and
to `POP1N` and its relatives (`kw_SIN` is `MPOP1N`, `SIN12`, `uRES12`, `FNRTN4`), and the pop routines step into
the middle of stack items, where the type would only add casts. So no other routine is typed.

### BASIC keyword list

**[hp71b_cdcc_keywords.csv](Saturn/data/hp71b/hp71b_cdcc_keywords.csv)** lists the 267 keywords of version 2CDCC:
187 in the main keyword table and 80 in the mainframe's XROM 01 table. For each one:

- the table, token, keyword and its class nibble. Volume II calls that nibble "syntactic class and spacing
  information". In this ROM, class F holds the functions, D the programmable statements, 7 keyboard commands such
  as `EDIT` and `CONT`, and 0 internal tokens (number constants, line references) and words such as `THEN`;
- the address of its entry, and its execution, parse and decompile routines with their names;
- whether HP supports the execution routine;
- `description`: a one-line description, written for this list (263 keywords);
- `summary`: generated from the decompiled execution routine: the routines it calls, the errors it reports, and how
  it returns (`Calls MPOP1N, SIN12, uRES12, poll_pCMPLX. Errors: MFERR. Then returns a number to the expression
  evaluator.`).

To make it again, after setup:

```sh
analyzeHeadless ~/ghidra_projects HP71 -process -noanalysis -readOnly -scriptPath Saturn/dev \
  -postScript Export71Keywords.java /tmp/keywords.tsv
python3 Saturn/dev/keyword_list.py /tmp/keywords.tsv
```

### HP-71B names from Volume II

HP's *Internal Design Specification* Volume II (entry points of version 1BBBB, 1983) also documents
routines that HP did not support for outside use. Those entries name the routine and say what it expects,
but give no address, and unsupported routines can move between versions. This project placed them in
version 2CDCC by reading each entry's description against the code. Most are second entry points of a
documented routine, such as `FLSKPB` and `FILSKP` two instructions before `FILSK+`. Some come from the
ROM's own keyword tables, such as `POKEP`, the parse routine of `POKE`.

| Confidence | Names | Meaning |
|---|---|---|
| exact | 74 | The description matches the code exactly, or the ROM's keyword table gives the address. |
| high | 25 | A clear match, with small doubts (for example about the entry conditions). |
| medium | 11 | The best match found. |

Five of these are a second name for an address that already has one. Volume II says so for `SETIME`/`ADJN`;
for `BIASA-`, `BIASC-`, `POPGSB` and `END10` this project found no separate entry. Ten more names are in the
table without an address: three are other spellings of names in HP's list, and seven have no separate entry
in this version. The script applies the table to version 2CDCC only. To correct an entry, edit
[the CSV](Saturn/data/hp71b/hp71b_cdcc_ids_names.csv) and run the setup again on a fresh import.

### HP-71B inferred names

The 1,150 functions that still had no name after setup get one from **HP71LabelInferred.java**, which
setup runs at the end on version 2CDCC. As for the HP48, these names are **this project's own analysis,
not documentation**: function tags **inferred** and **inferred: exact / high / medium**, a comment with the
evidence, and one table, [`hp71b_cdcc_inferred_names.csv`](Saturn/data/inferred/hp71b_cdcc_inferred_names.csv),
with method, confidence, evidence, callers and a code excerpt.

| Method | Count | Example | Meaning |
|---|---|---|---|
| `caller` | 334 | `FILFIL.sub1` | Called (`.sub`) or jumped to (`.part`) only from that routine and its own parts. |
| `body` | 185 | `C=C4_OUTBYT`, `D=D+4`, `D1=FIRSTC` | The whole routine, written out: loads C with C4, then goes to OUTBYT. |
| `tail` | 96 | `pre_PRSC00` | Up to eight instructions that then fall into (`pre_`) or go to (`to_`) a named routine; the evidence lists them. |
| `reading` | 84 | `TRCLIN`, `DELFIB`, `CURFIL`, `MEMCKD` | Read from the code by hand; a few take a name that Volume II lists among a routine's calls. |
| `RAM` | 73 | `rd_CURSOR`, `wr_TIMLST` | A short routine that only reads or writes one system RAM location. |
| `poll`, `error`, `flag`, `jump` | 19 | `poll_pFILDC`, `rtnerr_InvalidFileType`, `setflag-48`, `j_KEYSCN` | Issues that poll, returns or reports that error, tests or sets that flag, only jumps. |
| `position` | 359 | `BLDLCD.pos1` | Nothing above applies: named after the closest name before it. The evidence lists the named routines it calls and the RAM it uses. |

Confidence: 997 `exact` (follows from the code or the structure), 98 `high`, 55 `medium`. The names were made in
passes (column `pass`): each pass could use the names of the one before, so `kw_SUB_decompile.sub3.sub1` is
called only from `kw_SUB_decompile.sub3`. Column `based_on` lists the inferred names a row relies on.

A reading pass went through all the `position` names once: 47 got a name from their code (`reading`), and the
names they gave let 96 more be described as `tail` and a few as `caller`. The 359 left are mostly steps inside
long routines (the expression parser and decompiler, the math library, the card reader, the BASIC
statement executors) whose purpose only shows in context; they are the ones to work on next.

To correct a name, edit the CSV and run **HP71LabelInferred.java** again, with `ok` or `wrong`
in the `review` column as for the HP48.

## Named block flow graph

**Graph → Named Block Flow** (the script **GraphNamedBlocks.java**, category **Saturn**) draws the function at the
cursor like **Graph → Block Flow**, with names. Ghidra's Block Flow labels a block only by the label at its first
address, so most blocks show just an address. In the named graph each block shows:

- where it is: its label, or the function and the offset in nibbles (`norecCSseq+55  0202F`);
- each call and jump in it, by name (`GOSUB WrtFailCode`, `GOTO Coldstart`). In RPL: each word it runs,
  conditional words as `if nonrmcase`, type tests as `if args are #11`, and ROM pointers by name (`UT%Z`).

A jump that leaves the function ends in a vertex named after its target (`→ Coldstart`). Clicking a block moves
the Listing there. It works for both the HP48 and the HP-71B. Headless, it prints the graph instead: pass the function's
name, for example `-postScript GraphNamedBlocks.java xZFACTOR`.

## Headless use

`analyzeHeadless` is in Ghidra's `support` folder. On Windows it is `analyzeHeadless.bat`; put each
command on one line, without the `\`. The project folder must exist.

### HP48G/GX

Set up revision R:

```
analyzeHeadless <projdir> HP48 -import gxrom-r -processor Saturn:LE:32:HP48 -noanalysis \
    -postScript HP48SetupROM.java
```

Another revision, here M, with the revision R image as reference:

```
analyzeHeadless <projdir> HP48 -import gxrom-m -processor Saturn:LE:32:HP48 -noanalysis \
    -postScript HP48SetupROM.java gxrom-r
```

A folder as first argument replaces the included decomp48 files, for example a checkout's `data` folder.

List all functions of the finished program with a script that comes with Ghidra 12.2:

```
analyzeHeadless <projdir> HP48 -process gxrom-r -noanalysis -readOnly \
    -postScript ExportFunctionInfoScript.java "CSV (Detailed metrics)" <folder>/hp48.csv
```

### HP-71B

Set up and list:

```
analyzeHeadless <projdir> HP71 -import hp71.bin -processor Saturn:LE:32:HP48 -noanalysis \
    -postScript HP71SetupROM.java

analyzeHeadless <projdir> HP71 -process hp71.bin -noanalysis -readOnly \
    -postScript ExportFunctionInfoScript.java "CSV (Detailed metrics)" <folder>/hp71.csv
```

The projects open normally in the GUI afterwards (`HP48.gpr`, `HP71.gpr`).
The language id ends in `HP48` for the HP-71B too: both use the same processor description. For the CSV, give the full path.

## Reading the output

| You see | Meaning |
|---|---|
| addresses | Real Saturn nibble addresses. Each nibble is stored in one Ghidra byte. |
| `nib_pack(DSKTOP)` | Memory read: n nibbles packed into a number. `nib_unpack` is the reverse, for writes. |
| `D1 = D1 + -1` on a 5-byte pointer | One stack level: 5 nibbles. Where D1 is typed `saddr *`, `D1 + 2` is two levels. |
| `A`, `A_hi`, `A_s`, `A_b` | Nibbles 0-4 (the A field), 5-14, 15 (S field), 0-1 (B field). Same for B, C, D, R0-R4. |
| return value of machine code | The carry flag. `return 0` is `RTNCC`, `return 1` is `RTNSC`. |
| `bcd_add(x, y, n)` | Arithmetic in `SETDEC` mode on n digits. |
| `(*pcVar)()` then `return` | The RPL inner loop `PC=(A)`: go on to the next object. |
| `DOBINT(0x58)`, `DOCSTR(...)` | A literal in the thread. The comment above shows strings, reals and names. |
| `if (case())`, `if (ITE())` | RPL conditional words, true when the next object runs. |
| `args_are(1)` | Type test of a `CKn&Dispatch` table (1 real, 2 complex, 3 string, ...). |
| `UT%Z()`, `~MFRclCellX()` | A ROM pointer: the routine it runs, or a stub for a data object. See [ROM pointers](#rom-pointers). |

RPL stack effects are not modelled, so calls show no arguments.

On the HP48GX, **ROM_HI** is an overlay holding the upper 256 KB, because system RAM sits at 80000 in the normal
address space. The ROM nibbles hidden by the I/O registers are in **ROM_IOSHADOW**.

The black band in the overview bars beside the Listing is memory with no contents: the HP48's RAM, which a
ROM image does not include, and the small ROMPTR stub block.

The second compiler option, **register parameters**, treats registers as arguments. It looks more
like C but drops results left in registers other than A, so use it only for single routines.

## Known limits

- D0/D1 additions do not wrap at FFFFF (carry is still right). This keeps pointers readable.
- ROM blocks are flagged writable on purpose, otherwise table reads show raw spread-out nibbles.
- P is assumed to be 0 on entry and preserved by calls, which is the HP convention.
- Decimal mode is followed through the code statically. A routine called in both modes shows one.
- Words that take arguments from their caller's thread in unusual ways are shown as plain calls.
- Computed jumps (`PC=C`) are not resolved as switches: 24 HP48 routines show a warning.
- HP48: two "Failed to create function" messages (1BC and 1FC6, the warm-start loop) are harmless.

## Repository

| File | Purpose |
|---|---|
| `ghidra_Saturn.zip` | The installable extension, built from the files below |
| `build.py` | Builds the zip: `python build.py` |
| `decomp48_hp71b/` | HP-71B symbols, formats and comments for rs1n's decomp48, exported from this project's results |
| `Saturn/data/languages/saturn.slaspec` | SLEIGH: registers, branches, system instructions, RPL elements |
| `Saturn/data/languages/saturn_fields.sinc` | SLEIGH: arithmetic, tests and memory access for all nine fields (generated) |
| `Saturn/data/languages/saturn.ldefs`, `.pspec`, `.cspec` | Language registration, processor defaults, calling conventions |
| `Saturn/data/decomp48/` | rs1n's symbols, formats and comments for HP48GX ROM R, unmodified, with their licence |
| `Saturn/data/inferred/` | Tables of inferred HP48GX and HP-71B names with their evidence |
| `Saturn/data/romptr/` | HP48GX ROM pointer tables: names and entry points, and a version with descriptions and summaries |
| `Saturn/data/hp71b/` | HP-71B names from HP's Volume II, with their addresses in version 2CDCC and the evidence; the BASIC keyword list and its descriptions |
| `Saturn/ghidra_scripts/HP48SetupROM.java` | HP48: ROM loading, symbols, RPL walker |
| `Saturn/ghidra_scripts/HP48LabelRAM.java` | HP48: names and sizes of the RAM variables |
| `Saturn/ghidra_scripts/HP48LabelROM.java` | HP48: extra ROM names, "supported" tags (revision R) |
| `Saturn/ghidra_scripts/HP48RplRegisters.java` | HP48: types D0 and D1 as RPL stack and thread pointers where code uses them that way |
| `Saturn/ghidra_scripts/HP48LabelInferred.java` | HP48: applies the table of inferred names (revision R) |
| `Saturn/ghidra_scripts/GraphNamedBlocks.java` | Graph → Named Block Flow: the block flow graph with routine names in every block |
| `Saturn/ghidra_scripts/HP71SetupROM.java` | HP-71B: everything except the inferred names |
| `Saturn/ghidra_scripts/HP71LabelInferred.java` | HP-71B: applies the table of inferred names (version 2CDCC) |
| `Saturn/lib/Saturn.jar` | The Saturn data types (`saddr`, `hex5`, `sreal` ...), built from `Saturn/src/main/java` |
| `Saturn/data/typeinfo/saturn_rpl.gdt` | Data type archive with the HP48 RPL object structures |
| `examples/minehunt/` | MineHunt: a web version written from the decompiled ROM routines, and an outline of the ROM's code |
| `Saturn/dev/gen_fields.py` | Generates `saturn_fields.sinc` |
| `Saturn/dev/build_jar.sh` | Builds `Saturn.jar` against an installed Ghidra |
| `Saturn/dev/ExportRomptrs.java`, `romptr_list.py` | Export the ROM pointers of a set-up ROM and build the tables in `Saturn/data/romptr` |
| `Saturn/dev/Export71Keywords.java`, `keyword_list.py` | Export the BASIC keywords of a set-up HP-71B ROM and build the keyword list |
| `Saturn/dev/MakeRplArchive.java` | Writes `saturn_rpl.gdt` (headless) |

## Licence

MIT, see [`LICENSE`](LICENSE). The files in `Saturn/data/decomp48` are rs1n's, also under MIT, with their own
[licence file](Saturn/data/decomp48/LICENSE.txt). [`THIRD_PARTY.md`](THIRD_PARTY.md) has the details and lists
the other sources.

## Credits

- rs1n's [decomp48](https://github.com/rs1n/decomp48): the HP48 names, formats and comments, the
  strategy for walking the ROM, and the format syntax.
- Jim Donnelly's *An Introduction to HP 48 System RPL and Assembly Language Programming* and Mika
  Heiskanen's entry list: the behaviour of control words and the duplicate opcode encodings.
- Jazz 6.8 by Mika Heiskanen and Jan Brittenson: HP's supported HP48 entry list.
- HP's *HP71 Entry Points* list (`hp71ep.a`): the HP-71B names. A copy is published with J-F Garnier's Emu71
  at <https://www.jeffcalc.hp41.eu/emu71/files/hp71ep.txt>; its 1,856 symbols and addresses are identical
  to the list this project was built from.
- *HP-71 Software Internal Design Specification, Volume II: Entry Point and Poll Interfaces (1BBBB)*,
  Hewlett-Packard, December 1983, part 00071-90069: titles and the names of HP-71B routines that HP did
  not support. The scan was retrieved from [literature.hpcalc.org](https://literature.hpcalc.org/).
