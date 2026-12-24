#!/bin/sh
# SPDX-License-Identifier: MIT
# Builds lib/Saturn.jar (the Saturn data types) from src/main/java.
# Usage: GHIDRA=/path/to/ghidra_12.2_PUBLIC sh dev/build_jar.sh     (run from the Saturn folder; needs JDK 21+)
set -e
CP=$(ls "$GHIDRA"/Ghidra/Framework/*/lib/*.jar | tr '\n' ':')
OUT=$(mktemp -d)
javac --release 21 -nowarn -d "$OUT" -cp "$CP" src/main/java/saturn/data/*.java
mkdir -p lib
(cd "$OUT" && jar --create --file "$OLDPWD/lib/Saturn.jar" --date=2026-12-20T00:00:00Z saturn)
rm -rf "$OUT"
echo "wrote lib/Saturn.jar"
