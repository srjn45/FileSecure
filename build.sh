#!/usr/bin/env bash
# Compiles src/ for Java 8 into out/classes and packages dist/secure.jar.
# Only the JDK is needed (javac --release 8 requires JDK 9 or later).
set -euo pipefail
cd "$(dirname "$0")"

MAIN_CLASS="code.srjn.filesecure3.Secure"

rm -rf out/classes
mkdir -p out/classes dist

find src -name '*.java' > out/sources.txt
javac --release 8 -encoding UTF-8 -Xlint:-options -d out/classes @out/sources.txt

rm -f dist/secure.jar
jar cfe dist/secure.jar "$MAIN_CLASS" -C out/classes .
echo "Built dist/secure.jar (main class $MAIN_CLASS)"
