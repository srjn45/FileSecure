#!/usr/bin/env bash
# Builds a self-contained FileSecure bundle for the platform this runs on: the jar, a minimal Java runtime made
# with jlink (only the java.base module), a launcher and an install script. No Java is needed to run it.
#
#   ./bundle.sh <platform> [jar]      e.g. ./bundle.sh linux-x64        (jar: dist/secure.jar)
#
# Makes dist/FileSecure-<version>-<platform>.tar.gz (or .zip for windows-*), the version being the one stamped
# in the jar (FS_VERSION=4.1.0 ./build.sh). jlink makes a runtime only for the OS and CPU it runs on, so each
# platform's bundle is built on that platform (the release workflow does this on GitHub's runners).
# Needs a JDK 11 or later; the runtime is that JDK's version.
set -euo pipefail
cd "$(dirname "$0")"

platform="${1:?usage: ./bundle.sh <platform> [jar], e.g. linux-x64}"
jar="${2:-dist/secure.jar}"
case "$platform" in
    *[!a-z0-9-]*) echo "platform names use a-z, 0-9 and -: $platform" >&2; exit 1 ;;
esac
[ -f "$jar" ] || { echo "No $jar: run ./build.sh first" >&2; exit 1; }

# the JDK's tools from PATH; JAVA_HOME only if jlink isn't on PATH
bin=""
if ! command -v jlink >/dev/null 2>&1 && [ -n "${JAVA_HOME:-}" ]; then
    bin="$JAVA_HOME/bin/"
fi

version="$("${bin}java" -jar "$jar" --version | tr -d '\r')"
version="${version#FileSecure }"
name="FileSecure-$version-$platform"
work="out/bundle"
dir="$work/$name"
rm -rf "$work"
mkdir -p "$work" dist

echo "Making the runtime with $("${bin}java" -version 2>&1 | head -n 1)"
"${bin}jlink" --add-modules java.base \
    --strip-debug --no-header-files --no-man-pages --compress=zip-6 \
    --output "$dir/runtime"

cp "$jar" "$dir/secure.jar"
cp README.md LICENSE "$dir/"
case "$platform" in
    windows-*)
        cp install/bundle/secure.bat install/bundle/install.bat "$dir/"
        java_exe="$dir/runtime/bin/java.exe"
        launcher=("$java_exe" -jar "$dir/secure.jar")
        ;;
    *)
        cp install/bundle/secure install/bundle/install.sh "$dir/"
        chmod 755 "$dir/secure" "$dir/install.sh"
        launcher=("$dir/secure")
        ;;
esac

# smoke test with the bundled runtime only: version, then lock and unlock in a temporary folder
got="$("${launcher[@]}" --version | tr -d '\r')"
[ "$got" = "FileSecure $version" ] || { echo "The bundle says '$got', not 'FileSecure $version'" >&2; exit 1; }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
abs_launcher=("${launcher[@]}")
for i in "${!abs_launcher[@]}"; do
    case "${abs_launcher[$i]}" in
        "$dir"/*) abs_launcher[$i]="$PWD/${abs_launcher[$i]}" ;;
    esac
done
mkdir -p "$tmp/work/p/q"
printf 'smoke test\n' > "$tmp/work/p/a.txt"
head -c 300000 /dev/urandom > "$tmp/work/p/q/b.bin"
cp -R "$tmp/work/p" "$tmp/expected"
(cd "$tmp/work" && printf 'Smoke#1\nSmoke#1\n' | "${abs_launcher[@]}" lock --all > "$tmp/lock.log" 2>&1) \
    || { cat "$tmp/lock.log"; echo "lock failed" >&2; exit 1; }
[ ! -e "$tmp/work/p/a.txt" ] || { cat "$tmp/lock.log"; echo "lock left the original" >&2; exit 1; }
(cd "$tmp/work" && printf 'Smoke#1\n' | "${abs_launcher[@]}" unlock --all > "$tmp/unlock.log" 2>&1) \
    || { cat "$tmp/unlock.log"; echo "unlock failed" >&2; exit 1; }
cmp "$tmp/work/p/a.txt" "$tmp/expected/a.txt" && cmp "$tmp/work/p/q/b.bin" "$tmp/expected/q/b.bin" \
    || { echo "unlock did not restore the files" >&2; exit 1; }
echo "Smoke test passed: $got locked and unlocked with the bundled runtime"

case "$platform" in
    windows-*)
        archive="dist/$name.zip"
        rm -f "$archive"
        "${bin}jar" cfM "$archive" -C "$work" "$name"
        ;;
    *)
        archive="dist/$name.tar.gz"
        rm -f "$archive"
        tar -czf "$archive" -C "$work" "$name"
        ;;
esac
echo "Built $archive ($(du -h "$archive" | cut -f1); unpacked $(du -sh "$dir" | cut -f1))"
