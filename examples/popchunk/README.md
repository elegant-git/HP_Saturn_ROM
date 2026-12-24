# PopChunk: a commented listing

`PopChunk` (HP48GX ROM R, 6B5F6) is a System RPL secondary embedded in the parser's `GetToken`. It reads the next
word from the command line buffer and returns it with a flag.

- [PopChunk.txt](PopChunk.txt): address, nibbles as stored, RPL source and a stack comment on every line.
- The same routine in Ghidra after setup, Listing beside the Decompiler:

![PopChunk in Ghidra](PopChunk_Example.png)

The decompiled function runs on past PopChunk's own `;` (6B678) into the rest of `GetToken`: everything after
`LEN$ #- FALSE` belongs to `GetToken`. The listing in PopChunk.txt ends at the right place.
