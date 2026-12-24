# Third-party material

The MIT licence in `LICENSE` covers this project's own work. This file lists what it includes and builds on.

## decomp48, by rs1n

<https://github.com/rs1n/decomp48>

Licence: MIT. The project's licence file is included, unmodified, as
[`Saturn/data/decomp48/LICENSE.txt`](Saturn/data/decomp48/LICENSE.txt). Keep it with the files below when
you pass them on.

- `Saturn/data/decomp48/symbols.gx`, `formats.gx` and `comments.gx`: the HP48GX ROM names, formats and
  comments, copied unmodified from commit 8d6d6ee (20 December 2026).
- `Saturn/data/romptr/hp48gx_r_romptrs*.csv`: the ROM pointer names (`~xASR`, `~MFmain` ...) and most entry
  names are decomp48's, and so are the comments marked `decomp48`. The addresses, object kinds, summaries,
  library notes and command descriptions are this project's work.
- `Saturn/ghidra_scripts/HP48SetupROM.java`: the part that walks the ROM is a Java implementation
  modelled on decomp48's `engine.py`.

Notes:

- These files are rs1n's work, whatever name the copyright line of that licence file shows.
- rs1n's README says that some of the comments were taken from SADHP, an earlier HP48 disassembler.
  No separate licence for those is known here.
- The files describe ROM revision R and contain names and descriptions, not the ROM itself.

## Entry point names

Names and addresses in the scripts were taken from:

- *HP71 Entry Points* (`hp71ep.a`): HP's supported entry points, RAM and I/O locations of the HP-71B
  (also in `decomp48_hp71b/`). The same list is published with J-F Garnier's Emu71 at
  <https://www.jeffcalc.hp41.eu/emu71/files/hp71ep.txt>; checked identical (1,856 symbols, same names and
  addresses). From its non-entry symbols the scripts also use `uMODES` (#0BDB1), a ROM routine.
- HP's supported HP48 entry list, as shipped with Jazz 6.8 by Mika Heiskanen and Jan Brittenson
- Mika Heiskanen's sorted HP48 entry list
- Jim Donnelly, *An Introduction to HP 48 System RPL and Assembly Language Programming*
- *HP-71 Software Internal Design Specification, Volume II: Entry Point and Poll Interfaces (1BBBB)*,
  Hewlett-Packard, December 1983, part 00071-90069. The scan was retrieved from
  <https://literature.hpcalc.org/>. Only names and short titles are taken from it (in
  `Saturn/data/hp71b/hp71b_cdcc_ids_names.csv`); their addresses in version 2CDCC are this project's work.
  The document and its text are not included.

## ROM images

None are included. The calculator ROMs are copyrighted by their owners and are not covered by this licence.

HP, HP48 and HP-71B are names of their respective owner. This project is not affiliated with HP, the
NSA or the Ghidra project.
