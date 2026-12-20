#!/usr/bin/env python3
"""Packs Saturn/ with the licence files and the README into ghidra_Saturn.zip, the installable extension.

SPDX-License-Identifier: MIT
"""
import os
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "ghidra_Saturn.zip")
SKIP = (".sla", ".pyc")
WHEN = (2026, 12, 20, 0, 0, 0)      # fixed, so that the same sources give the same zip
TEXT = (".java", ".py", ".md", ".txt", ".csv", ".slaspec", ".sinc", ".ldefs", ".pspec", ".cspec", ".properties", ".manifest", "LICENSE")


def add(z, path, name):
    with open(path, "rb") as f:
        data = f.read()
    if name.endswith(TEXT):
        data = data.replace(b"\r\n", b"\n")
    info = zipfile.ZipInfo(name, WHEN)
    info.external_attr = 0o644 << 16
    z.writestr(info, data, zipfile.ZIP_DEFLATED)


with zipfile.ZipFile(OUT, "w") as z:
    os.chdir(HERE)
    for folder, subs, files in os.walk("Saturn"):
        subs[:] = sorted(s for s in subs if s != "__pycache__")
        folder = folder.replace(os.sep, "/")
        # Ghidra's installer fails without explicit folder entries
        info = zipfile.ZipInfo(folder + "/", WHEN)
        info.external_attr = 0o40755 << 16 | 0x10
        z.writestr(info, b"")
        if folder == "Saturn":
            for f in ("LICENSE", "README.md", "THIRD_PARTY.md"):
                add(z, f, "Saturn/" + f)
        for f in sorted(files):
            if not f.endswith(SKIP):
                add(z, folder + "/" + f, folder + "/" + f)
print("wrote", OUT)
