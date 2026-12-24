# MineHunt: from the ROM to a web page

The HP48G/GX has a small game built in, **MINEHUNT**, in the UTILS menu of the Equation Library. This folder
holds a web version of it, [index.html](index.html), written from the decompiled ROM routines, and below an outline
of how the ROM's code works. Open `index.html` in any browser; it needs nothing else.

The game's rules and layout follow the ROM. The pictures, sprites and messages in the web page are new: the
ROM's bitmaps and its compressed message texts are not copied.

## The game

You start in the top-left cell of a 16 × 8 field and walk to the bottom-right cell. Some cells hide mines. You
cannot see them; the top line of the screen tells you how many mines are in the cells around you. Step on a mine
and the game ends; reach the corner and you win. The score is the number of different cells you stepped on.

## Where it is in the ROM

All addresses are for ROM revision R. The game is library **0E7** (the Equation Library utilities, which also
hold ZFACTOR, FXND and the others). Its routines are reached through ROM pointers, `ROMPTR 0E7 0nn`, named
`~MFxxx` in rs1n's decomp48 symbols.

| Routine | Address | ROMPTR | What it does |
|---|---|---|---|
| `xMINEHUNT` | C202D | | The user command: `CK0` (no arguments), then `~MFmain` |
| `MFmain` | CDC8E | 0E7 033 | Sets up the game and runs the key loop |
| `MFRclMHpar` / `MFStoMHpar` | CF029 / CEF4A | 057 / 056 | Resume a saved game / save it and quit |
| `MFKeys` | CE88D | 044 | Key handler |
| `MFup`, `MFdown`, `MFleft`, `MFright` | CEA40 ... CED7A | 046-04D | Moves, with `MFul`, `MFur`, `MFdl`, `MFdr` for diagonals |
| `MFSetCellXY` | CE639 | 040 | Marks the cell being left as visited |
| `MFCursorXY` | CE67D | 041 | Enters a cell: mine, new cell or the goal |
| `MFShowGrid` | CE4B4 | 03E | Counts the mines around you and writes the top line |
| `MFDoScore` | CE7AB | 043 | Adds the score and draws the top line |
| `MFIncrScore` | CE786 | 042 | Score + 1 |
| `MFCellToPix` | CE5F8 | 03F | Cell (x, y) to pixel position |
| `MFGetXYData` / `MFPutXYData` | CEDFC / CEE2F | 04F / 050 | Read / write one cell of the board |
| `MFShowMines` | CE42F | 03D | Draws a cross on every mine |
| `MFDeath` / `MFReward` | CE3D5 / CE371 | 03C / 03B | Lose / win: message, picture, mines shown |
| `MFAbort`, `MFattn` | CEA21, CEDDD | 045, 04E | Quit: set the exit flag |
| `~MFCross`, `~MFDest`, `~MFBang`, `~MFWin` | CEECA ... CEF2A | 052-055 | 6 × 6 grobs: mine, goal, explosion, win |

## State

`MFmain` binds five local variables. The routines read them through ROM pointers to the local names
(`~MFRclCellX` is the local name `'MF2`, so running it recalls that variable) and write them with `MFStoxxx`.

| Local | Holds | Start value | Read / write |
|---|---|---|---|
| `'MF1` | exit flag: true ends the key loop | false | `MFStoExtFlg` |
| `'MF2` | cursor column x, 1-16 | 1 | `~MFRclCellX`, `MFStoCellX` |
| `'MF3` | cursor row y, 1-8 | 1 | `~MFRclCellY`, `MFStoCellY` |
| `'MF4` | the board: a 128-character string | all `0` | `~MFRclData`, `MFStoData` |
| `'MF5` | score | 0 | `~MFRclScore`, `MFStoScore` |

The board holds one character per cell, row by row: cell (x, y) is character `(y-1)*16 + x`.
`0` (48) is an unvisited safe cell, `1` (49) a mine and `2` (50) a cell you stepped on.

## Program flow

```text
xMINEHUNT
 └─ CK0, ~MFmain
     MFmain
      ├─ save the user interface (POLSaveUI), bind 'MF1..'MF5
      ├─ MFRclMHpar: is there a saved game in variable MHpar?
      │   ├─ yes: restore board, score, y, x; put the saved screen back; purge MHpar
      │   └─ no:  new game
      │        ├─ draw the two side titles at (0,1) and (120,1)
      │        ├─ 9 horizontal lines, y = 7, 14 ... 63, from x = 9 to 120
      │        ├─ 17 vertical lines,  x = 9, 16 ... 121, from y = 7 to 63
      │        ├─ ~MFDest (goal picture) at (115,57)
      │        ├─ seed the random generator from the clock (CLKTICKS, DORANDOMIZE)
      │        ├─ mines: n = Nmines if it is a real (|n|, at most 64), else 20
      │        │    repeat n times: cell = floor(RAND × 124) + 2, again if already a mine; put '1'
      │        └─ if Nmines < 0: MFShowMines (the mines stay visible)
      ├─ MFCursorXY on cell (1,1): the start counts as a visited cell, score 1
      └─ key loop (ParOuterLoop) until 'MF1 is true:
           display: ~MFShowGrid   keys: MFKeys
           then restore the user interface

MFKeys (key code, plane)                      unshifted plane only
 ├─ 11 ▲ or 32 (8)  → MFup      16 ◄ or 36 (4) → MFleft
 ├─ 17 ▼ or 42 (2)  → MFdown    18 ► or 38 (6) → MFright
 ├─ 31 (7) → MFul   33 (9) → MFur   41 (1) → MFdl   43 (3) → MFdr
 ├─ 14 STO → MFStoMHpar         45 ON → MFAbort
 ├─ 35, 40 (shift keys) → passed on; right-shift ON is passed on too
 └─ anything else → error beep

MFup (and the other moves)
 ├─ MFSetCellXY: draw the cell being left as a filled 6×6 square
 ├─ y - 1; if that leaves the field: DEADKEY (nothing happens) else MFStoCellY
 └─ MFCursorXY

MFCursorXY
 ├─ cell holds '1' (mine)  → mark it, MFDeath
 ├─ cell holds '0' (new)   → MFIncrScore, mark it '2'
 ├─ draw the cursor (an inverted cross) at MFCellToPix
 └─ cell is (16,8)         → MFReward

MFShowGrid (every redisplay)
 ├─ count '1' in the 3×3 block around (x, y), clipped at the edges
 └─ message 0E701 + count + 0E702 (one mine) or 0E703 (more), then MFDoScore

MFDoScore
 └─ message 0E704 + score, as a grob at most 109 px wide, centred from x = 11 on line 0

MFDeath:  message 0E706, MFDoScore, ~MFBang at the cell, MFShowMines, MFattn
MFReward: message 0E705, MFDoScore, ~MFWin at (16,8),   MFShowMines, MFattn
MFStoMHpar: { screen x y score board } stored in variable MHpar as library data, then MFattn
MFattn: 'MF1 = true, so the key loop ends
```

## Geometry

The HP48 screen is 131 × 64 pixels. `MFCellToPix` turns cell (x, y) into the top-left pixel of the cell:

```text
px = (x - 1) × 7 + 10        py = (y - 1) × 7 + 8
```

Cells are 6 × 6 pixels inside a grid of 7-pixel squares. The top line (y = 0 to 5) is the message.

## The web version

[index.html](index.html) follows the outline above: the same field, board string, mine placement (cells 2 to
125, never the start or the last three), default and maximum mine count, neighbour count, scoring, moves and
keys (arrows or 8 4 2 6, diagonals 7 9 1 3, S for STO, Esc for ON). "Show the mines" does what a negative
`Nmines` does. Saving keeps the game in the browser, like `MHpar`, and the next visit offers to resume it.

The top-line messages are compressed in the ROM (`JstGETTHEMSG` with message numbers 0E701-0E706) and were
not decoded; the web page uses its own wording.
