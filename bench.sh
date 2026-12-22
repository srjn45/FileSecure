#!/usr/bin/env bash
# Times FileSecure 3 against FileSecure 4: 4,000 small files, and one 1 GB file.
# Usage: ./bench.sh [work-folder] [rounds] [small|big|all]     (default: out/bench 1 all)
# The work folder (default out/bench) must be on the disk to measure, with about 3 GB free; not a RAM
# disk, as /tmp often is. Everything happens in a new temporary folder inside it, deleted at the end.
set -euo pipefail
cd "$(dirname "$0")"

./build.sh
rm -rf out/test-classes
mkdir -p out/test-classes
find test -name '*.java' > out/test-sources.txt
javac --release 8 -encoding UTF-8 -Xlint:-options -cp out/classes -d out/test-classes @out/test-sources.txt

java -cp out/test-classes code.srjn.test.Benchmark "${1:-out/bench}" "${2:-1}" "${3:-all}"
