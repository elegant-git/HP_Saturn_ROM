# HP-71B files for decomp48

`symbols.gx`, `formats.gx` and `comments.gx` for rs1n's [decomp48](https://github.com/rs1n/decomp48),
describing the HP-71B operating system ROM, version 2CDCC (64 KB). The Ghidra extension does not need them.

```
python hp48walk.py dis 0 1FFFF --rom hp71.bin --db <this folder> -o hp71.txt
python hp48walk.py dis -e WRDSCN --rom hp71.bin --db <this folder>
```

This works with decomp48 as it is (tested with commit 8d6d6ee). The ROM is not included.

## Contents

| File | Entries |
|---|---|
| `symbols.gx` | `=` HP's 868 supported entry points; `,` names found by the Ghidra script, such as `kw_SIN`, `kw_COPY_parse`, `LEXTBL`, `MSGTBL`; `@` 202 system RAM and I/O locations |
| `formats.gx` | `c` for code, and a data format for every table and every stretch that is not known to be code |
| `comments.gx` | Keyword routines (`=`), and branch tables, poll numbers, error texts and table entries (`:`) |

All of it was exported from the result of `HP71SetupROM.java`. Names and addresses of `=` and `@` entries
come from HP's list *HP71 Entry Points* (`hp71ep.a`).

## Good to know

- **One optional change in `engine.py`:** `ins_text()` looks up 4-digit loads such as `D0=(4)` and
  `LC(4)` at `t + 0x80000`, where the HP48 has its RAM. The HP-71B's RAM is at 2xxxx, so `t + 0x20000`
  shows about 55 more RAM names there. A few `LC(4)` constants could then get a name by chance.
- **`PRO` in `rpl.py`** needs no change for `dis`: the ROM has no System RPL, and `formats.gx` says what
  everything is, so nothing is left to guess. That is why `c` appears again after every return or jump.
- About 15% of the ROM is not identified and is listed as plain hex (`x16`). Some of it is probably code.
- In some places the ROM jumps into the middle of an instruction. Such a target can't be shown on a line of
  its own, so `CMOSTV` (0168F) and `kw_MIN` (0E8C5) have no label in the listing.

Compared with the Ghidra result, the listing has the same 29,003 instructions at the same addresses.

## Licence

MIT, like the rest of this repository: see [`LICENSE`](../LICENSE) and [`THIRD_PARTY.md`](../THIRD_PARTY.md).
