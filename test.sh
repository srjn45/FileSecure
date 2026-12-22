#!/usr/bin/env bash
# Builds the project, compiles test/ and runs every *Test class with the plain-Java runner.
# Usage: ./test.sh [name-filter]   (runs only test classes whose name contains the filter)
set -euo pipefail
cd "$(dirname "$0")"

./build.sh

rm -rf out/test-classes
mkdir -p out/test-classes
find test -name '*.java' > out/test-sources.txt
javac --release 8 -encoding UTF-8 -Xlint:-options -cp out/classes -d out/test-classes @out/test-sources.txt

SEP=":"
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) SEP=";" ;; esac
java -cp "out/classes${SEP}out/test-classes" code.srjn.test.TestRunner out/test-classes "$@"
