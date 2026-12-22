#!/usr/bin/env bash
# Compiles src/ for Java 8 into out/classes and packages dist/secure.jar and dist/FileSecure4.zip.
# Only the JDK is needed (javac --release 8 requires JDK 9 or later).
# FS_VERSION=4.0.0 ./build.sh stamps the version (shown by `secure --version`); the release workflow sets it
# from the git tag. Without it the version is "dev".
set -euo pipefail
cd "$(dirname "$0")"

MAIN_CLASS="code.srjn.filesecure4.Secure"

rm -rf out/classes
mkdir -p out/classes dist

find src -name '*.java' > out/sources.txt
javac --release 8 -encoding UTF-8 -Xlint:-options -d out/classes @out/sources.txt

VERSION="${FS_VERSION:-dev}"
case "$VERSION" in
    *[!0-9A-Za-z.+-]*|"") echo "FS_VERSION has characters a version can't have: $VERSION" >&2; exit 1 ;;
esac
printf 'Implementation-Title: FileSecure\nImplementation-Version: %s\n' "$VERSION" > out/manifest.txt

rm -f dist/secure.jar
jar cfme dist/secure.jar out/manifest.txt "$MAIN_CLASS" -C out/classes .
echo "Built dist/secure.jar (main class $MAIN_CLASS, version $VERSION)"

# dist/FileSecure4.zip: the jar with the install scripts (made with the JDK's jar, so no zip is needed)
rm -rf out/release dist/FileSecure4.zip
mkdir -p out/release/FileSecure4
cp dist/secure.jar install/install.sh install/secure install/install.bat install/secure.bat README.md LICENSE \
    out/release/FileSecure4/
jar cfM dist/FileSecure4.zip -C out/release FileSecure4
echo "Built dist/FileSecure4.zip"
