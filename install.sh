#!/bin/sh
# Installs or updates FileSecure (the `secure` command) for the current user, with its own Java runtime:
#
#   curl -fsSL https://raw.githubusercontent.com/srjn45/FileSecure/master/install.sh | sh
#
# A version, or a reinstall of the one you have:
#
#   curl -fsSL https://raw.githubusercontent.com/srjn45/FileSecure/master/install.sh | sh -s -- --version 4.0.1
#   curl -fsSL https://raw.githubusercontent.com/srjn45/FileSecure/master/install.sh | sh -s -- --force
#
# It picks the release bundle for this computer (Linux x64/arm64, macOS Apple silicon/Intel), checks it against
# the release's SHA256SUMS, and runs the bundle's install.sh: ~/.local/share/filesecure and ~/.local/bin/secure.
# No root, no sudo, no Java needed. Run it again to update. Windows: see the README.
#
# Everything is inside main(), called on the last line, so a download cut off halfway runs nothing.

main() {
    set -eu
    REPO="srjn45/FileSecure"
    version=""
    force=0

    while [ $# -gt 0 ]; do
        case "$1" in
            --version|-v)
                [ $# -ge 2 ] || fail "--version needs a version, such as 4.0.1"
                version="${2#v}"
                shift 2
                ;;
            --version=*) version="${1#--version=}"; version="${version#v}"; shift ;;
            --force|-f) force=1; shift ;;
            --help|-h)
                echo "Usage: install.sh [--version X.Y.Z] [--force]"
                echo "Installs or updates FileSecure for this user. --force reinstalls the same version."
                return 0
                ;;
            *) fail "Unknown option: $1 (try --help)" ;;
        esac
    done
    version="${version:-${FILESECURE_VERSION:-}}"
    version="${version#v}"

    if [ "$(id -u)" = "0" ] && [ -z "${FILESECURE_ALLOW_ROOT:-}" ]; then
        fail "Run this as yourself, not as root or with sudo: FileSecure installs into your own home folder."
    fi

    platform="$(detect_platform)"
    need tar
    if have curl; then
        fetcher=curl
    elif have wget; then
        fetcher=wget
    else
        fail "Needs curl or wget."
    fi

    if [ -z "$version" ]; then
        say "Finding the latest release..."
        version="$(latest_version)"
        [ -n "$version" ] || fail "Could not find the latest release of $REPO."
    fi
    case "$version" in
        *[!0-9A-Za-z.+-]*|"") fail "Not a version: $version" ;;
    esac

    installed=""
    if [ -x "$HOME/.local/bin/secure" ]; then
        installed="$("$HOME/.local/bin/secure" --version 2>/dev/null | sed -n 's/^FileSecure //p' || true)"
    fi
    if [ "$installed" = "$version" ] && [ "$force" = 0 ]; then
        say "FileSecure $version is already installed and up to date. (--force reinstalls it.)"
        return 0
    fi

    asset="FileSecure-$version-$platform.tar.gz"
    base="https://github.com/$REPO/releases/download/v$version"
    tmp="$(mktemp -d 2>/dev/null || mktemp -d -t filesecure)"
    trap 'rm -rf "$tmp"' EXIT INT TERM

    say "Downloading FileSecure $version for $platform..."
    download "$base/SHA256SUMS" "$tmp/SHA256SUMS" \
        || fail "FileSecure $version has no release, or it has no checksums: see https://github.com/$REPO/releases"
    grep -q " $asset\$" "$tmp/SHA256SUMS" \
        || fail "FileSecure $version has no bundle for $platform. Releases from 4.0.1 on have one; see https://github.com/$REPO/releases"
    download "$base/$asset" "$tmp/$asset" || fail "Could not download $asset."

    say "Checking the download..."
    expected="$(grep " $asset\$" "$tmp/SHA256SUMS" | cut -d ' ' -f 1)"
    actual="$(sha256 "$tmp/$asset")"
    [ -n "$expected" ] && [ "$expected" = "$actual" ] \
        || fail "The download doesn't match the release's SHA256SUMS. Nothing was installed."

    tar -xzf "$tmp/$asset" -C "$tmp"
    dir="$tmp/FileSecure-$version-$platform"
    [ -f "$dir/install.sh" ] || fail "The bundle has no install.sh. Nothing was installed."

    if [ -n "$installed" ]; then
        say "Updating FileSecure $installed to $version..."
    else
        say "Installing FileSecure $version..."
    fi
    sh "$dir/install.sh"
    say "Done. Run 'secure --help' to get started."
}

say() {
    printf '%s\n' "$*"
}

fail() {
    printf 'install.sh: %s\n' "$*" >&2
    exit 1
}

have() {
    command -v "$1" >/dev/null 2>&1
}

need() {
    have "$1" || fail "Needs $1."
}

detect_platform() {
    os="$(uname -s)"
    cpu="$(uname -m)"
    case "$os" in
        Linux) os=linux ;;
        Darwin) os=macos ;;
        MINGW*|MSYS*|CYGWIN*) fail "On Windows, download the windows-x64 zip from https://github.com/$REPO/releases/latest and run install.bat." ;;
        *) fail "No FileSecure bundle for $os. With Java 8+ installed, use FileSecure-<version>.zip from https://github.com/$REPO/releases/latest" ;;
    esac
    case "$cpu" in
        x86_64|amd64) cpu=x64 ;;
        aarch64|arm64) cpu=arm64 ;;
        *) fail "No FileSecure bundle for $os on $cpu. With Java 8+ installed, use FileSecure-<version>.zip from https://github.com/$REPO/releases/latest" ;;
    esac
    # an x64 shell under Rosetta on an Apple silicon Mac: the native bundle is the better one
    if [ "$os" = macos ] && [ "$cpu" = x64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
        cpu=arm64
    fi
    printf '%s-%s\n' "$os" "$cpu"
}

# The tag github.com/<repo>/releases/latest redirects to (no API call, so no rate limit).
latest_version() {
    url="https://github.com/$REPO/releases/latest"
    if [ "$fetcher" = curl ]; then
        location="$(curl -fsSI "$url" | tr -d '\r' | sed -n 's/^[Ll]ocation: *//p' | tail -n 1)"
    else
        location="$(wget -S --max-redirect=0 -O /dev/null "$url" 2>&1 | tr -d '\r' | sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1)"
    fi
    case "$location" in
        */releases/tag/v*) printf '%s\n' "${location##*/releases/tag/v}" ;;
        *) printf '\n' ;;
    esac
}

download() {
    if [ "$fetcher" = curl ]; then
        curl -fsSL --retry 3 -o "$2" "$1"
    else
        wget -q --tries=3 -O "$2" "$1"
    fi
}

sha256() {
    if have sha256sum; then
        sha256sum "$1" | cut -d ' ' -f 1
    elif have shasum; then
        shasum -a 256 "$1" | cut -d ' ' -f 1
    else
        fail "Needs sha256sum or shasum to check the download."
    fi
}

main "$@"
