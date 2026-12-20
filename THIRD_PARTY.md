# Third-party material

The MIT licence in `LICENSE` covers this project's own work. This file lists what it builds on.

## decomp48, by rs1n

<https://github.com/rs1n/decomp48>

- The HP48 ROM names, formats and comments (`symbols.gx`, `formats.gx`, `comments.gx`) are **not
  included here**. Download them from that project; its terms apply to them.
- The part of `HP48SetupROM.java` that walks the ROM is a Java implementation modelled on
  decomp48's `engine.py` (commit 66f47e3).

## Entry point names

Names and addresses in the scripts were taken from:

- *HP71 Entry Points* (`hp71ep.a`): HP's supported entry points, RAM and I/O locations of the HP-71B
- HP's supported HP48 entry list, as shipped with Jazz 6.8 by Mika Heiskanen and Jan Brittenson
- Mika Heiskanen's sorted HP48 entry list
- Jim Donnelly, *An Introduction to HP 48 System RPL and Assembly Language Programming*

## ROM images

None are included. The calculator ROMs are copyrighted by their owners and are not covered by this licence.

HP, HP48 and HP-71B are names of their respective owner. This project is not affiliated with HP, the
NSA or the Ghidra project.
