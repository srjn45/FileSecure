# FileSecure 4

A command line tool that keeps the files of a folder encrypted. Run it in a folder: the files you lock are
encrypted with AES-256-GCM into a `secure` subfolder and the originals are removed; unlocking puts them back.

> **If you forget the password, the files are gone.** There is no recovery code, no reset and no back door.
> Keep the password somewhere safe, and keep a backup of anything you can't lose.

- Works on Linux, macOS and Windows with Java 8 or later. No other dependencies, no network.
- Opens and converts lockers made by [every earlier release](#lockers-from-filesecure-1-2-and-3) (1, 2 and 3).
- Every encrypted file is written, flushed to disk and read back before its original is deleted.

## Install

**Linux and macOS, in one command** (also updates an installed FileSecure to the latest release):

    curl -fsSL https://raw.githubusercontent.com/srjn45/FileSecure/master/install.sh | sh

It picks the bundle for your computer, checks it against the release's `SHA256SUMS`, and installs it for you alone
(`~/.local/share/filesecure`, with the `secure` command in `~/.local/bin`): no `sudo`, and no Java needed. Add
`-s -- --version 4.0.1` after `sh` for a given version, or `-s -- --force` to reinstall. To see what it does first,
download [install.sh](install.sh) and read it.

**Or by hand**: download from the [latest release](https://github.com/srjn45/FileSecure/releases/latest). The bundles
include their own Java runtime, so nothing else needs to be installed:

| Your computer | Download |
|---|---|
| Linux (Intel/AMD) | `FileSecure-<version>-linux-x64.tar.gz` |
| Linux (ARM: Raspberry Pi 4/5, ARM servers) | `FileSecure-<version>-linux-arm64.tar.gz` |
| Mac with Apple silicon (M1 and later) | `FileSecure-<version>-macos-arm64.tar.gz` |
| Mac with Intel | `FileSecure-<version>-macos-x64.tar.gz` |
| Windows | `FileSecure-<version>-windows-x64.zip` |
| Anything with Java 8+ already installed | `FileSecure-<version>.zip` (much smaller) |

**Linux and macOS**, as yourself, without `sudo`:

    tar -xzf FileSecure-<version>-linux-x64.tar.gz
    sh FileSecure-<version>-linux-x64/install.sh

This installs the program in `~/.local/share/filesecure` and the `secure` command in `~/.local/bin`. If
`~/.local/bin` is not on your PATH, the script prints the line to add. Run the same steps with a newer bundle to
upgrade. On a Mac, the install script also clears the "downloaded from the internet" flag, which would otherwise
make macOS refuse to run the bundled Java (the bundles aren't signed by Apple).

**Windows**: unzip, run `install.bat` (no administrator rights needed), then add `%LOCALAPPDATA%\FileSecure` to your
PATH.

**With your own Java**: from `FileSecure-<version>.zip`, run `sh install.sh` or `install.bat` the same way; it needs
`java` (8 or later) on your PATH. Or skip installing and run `java -jar secure.jar` wherever this page says `secure`.

Check what you have with `secure --version`, and downloads against the release's `SHA256SUMS`.

**Upgrading from FileSecure 1-3?** The old install (`/opt/FileSecure`, or `C:\FileSecure`) is not removed. Take it
off your PATH, so that `secure` runs the new version. The old Linux script ran Java with `sudo`, so your old lockers
may belong to root; if FileSecure 4 can't write to one, take it back first: `sudo chown -R "$USER" <folder>`.

## Use

Go to the folder and run `secure` for a menu, or give a command:

    secure lock --all                 # encrypt every file in this folder and its subfolders
    secure lock report.pdf photos     # or only some files and folders
    secure list                       # what is in the locker: files and folders at the top
    secure list --path /photos        # look inside a folder
    secure list --all                 # every file, in all folders
    secure unlock --path /photos/2024 # restore a file, or a folder and everything below it
    secure unlock --all --keep        # restore everything, and keep the encrypted copies too
    secure passwd                     # change the password: quick, no file is rewritten
    secure migrate                    # convert a FileSecure 1-3 locker
    secure version                    # which version is installed

The first `lock` in a folder asks for a new password, twice. Each folder has its own locker and password.

| Option | |
|---|---|
| `--jobs N` | Work on N files at once. The default is 1, best for USB sticks and hard disks; try 4 on an SSD. |
| `--compress` | With `lock`: compress files before encrypting. Skips types that are already compressed (jpg, mp4, zip, pdf...) and files that don't shrink by at least 10%. |
| `--path P` | With `list` and `unlock`: a file or folder in the locker. `/` is the top of the locker, and the leading `/` is optional. Repeat it for several, or just name them: `secure unlock photos/2024 a.txt`. Whole names only: `/photo` doesn't match `photos`. |
| `--dry-run` | Show what would be done and change nothing. |
| `--keep` | With `unlock`: keep the encrypted copies. |

Good to know:

- An existing file is never overwritten. If a different file has the name of one being restored, that one is reported
  and stays in the locker. In the same way, you can't lock a second, different file under a name already in the locker.
- If a run is interrupted, run the same command again: it picks up where it stopped.
- Locking needs free space for one batch of extra copies: 256 MB, or the largest file if that is bigger (the N
  largest with `--jobs N`). Originals are deleted batch by batch, once their encrypted copies are on disk.
- `--all` skips symbolic links, and `.jar` files, `secure.sh`, `secure.bat` and `secure.cmd` at the top of the folder.
  You can still lock those files by naming them.
- With no terminal, the password is read as a line from standard input, so it works in scripts.
- Exit codes: 0 done, 1 some files failed, 2 the command could not run, 3 wrong password.

## Lockers from FileSecure 1, 2 and 3

FileSecure 4 reads the lockers of every earlier release, made on Windows or on Linux. You don't need the old jar.
Go to the folder that holds `records.ser` and do one of these:

- **`secure migrate`** converts the locker to FileSecure 4. It asks for the old key (version 3 only; each key once if
  you used several) and for a new password. Files go straight from the old format to the new one, never
  unencrypted on the disk, and each old file is deleted only after its new copy was checked. If it is interrupted, run
  it again.
- **`secure unlock --all`** (or with paths, or `--keep`) restores the files without converting them.

`secure lock` refuses to add files to an old locker until it is migrated.

After migrating:

- The old file list stays as `records.ser.migrated`. For a version 3 locker it **still holds your old key in plain
  text**: delete it once you have checked the new locker, and don't reuse that key as a password.
- Files have the date they were locked, because the old releases never stored the original one.
- If some encrypted files were already missing from the old locker, `migrate` names them, converts the rest and exits
  with code 1.

### What is compatible

| Locker made by | FileSecure 4 | Protection it had |
|---|---|---|
| FileSecure 1 (`secure-v2.1.jar`) | unlock, migrate | none: bytes reversed, no password |
| FileSecure 2 (`secure-v2.1.2.jar`) | unlock, migrate | none: bytes reversed in blocks, no password |
| FileSecure 3 (`secure-v3.1.jar`, and 3.2) | unlock, migrate | next to none: bytes reversed, key stored next to the files in plain text |
| FileSecure 4 | everything | AES-256-GCM |

It only works in that direction: **older releases can't open a FileSecure 4 locker.** They find no `records.ser`, say
there are no records, and change nothing. An old locker you only partly unlocked with FileSecure 4 still opens with the
release that made it.

## Security

- The password goes through PBKDF2-HMAC-SHA256 (600,000 rounds, random salt) to unlock a random 256-bit master key,
  kept encrypted in `secure/locker.fs4`. The password itself is never stored. Every file has its own key, derived from
  the master key.
- Contents, names, folders, dates and sizes are encrypted. Changed, cut off or reordered data is detected and refused.
- **`secure/locker.fs4` is as important as the password.** Without it no file in that locker can be decrypted, so back
  up the whole `secure` folder, not just parts of it.

What it does not do:

- It can't make a weak password strong. Someone with a copy of the locker can try passwords for as long as they like.
- It does not wipe the disk. Deleted originals can sometimes be recovered with forensic tools, above all on SSDs and
  USB sticks, and copies in backups or cloud folders are not touched. Encrypt the whole disk if that matters.
- The number of files, their approximate sizes and when they were locked can be seen.
- Changing the password does not help against someone who has both an old copy of `locker.fs4` and the old password. For
  that, unlock everything, delete the empty locker and lock again.
- Files are readable while unlocked, and anyone who controls your computer can see the password as you type it.

## Speed

Measured with `./bench.sh` on a 2017 laptop (Core i7-7700HQ, Samsung SATA SSD, ext4, Java 21), with random data.
Times are in seconds and run until all data is on the disk. "Released" is the FileSecure 3.1 jar; "fixed" is the
corrected version 3 code in this repository.

| | Plain copy | v3 released | v3 fixed | v4 | v4 `--jobs 4` |
|---|---|---|---|---|---|
| **4,000 files of 20 KB**: lock | 0.4 | 21.3 | 1.9 | 7.7 | 7.1 |
| **4,000 files of 20 KB**: unlock | | fails (1) | 1.6 | 7.5 | 3.2 |
| **One 1 GB file**: lock | 8.6 | 9.5 | 9.6 | 14.2 | |
| **One 1 GB file**: unlock | | not measured | 9.6 | 13.6 | |

(1) Version 3.1 restores only the first file when asked for all of them.

The 1 GB rows are the median of three runs; the small-file rows are a single run.

**Many small files are fast, without giving up crash safety.** Before deleting an original, FileSecure 4 makes the
disk confirm that the encrypted copy is really stored. Asking for that one file at a time costs a few milliseconds per
file, so it does it in batches: up to 256 files (or 256 MB) are written and checked, then flushed to disk all at once,
and only then are their originals deleted. A crash before a flush leaves the originals in place and only unfinished
`.part` files, which the next run removes. Version 3.1 is slower here even though it never waits for the disk, because
it rewrote its whole file list after every file.

With large files the disk sets the pace. FileSecure 4 takes about 1.5 times as long as version 3 because it also
encrypts the data and reads every file back to check it.

## Build

You need a JDK, 9 or later (the result runs on Java 8):

    ./build.sh      # dist/secure.jar and dist/FileSecure4.zip
    ./bundle.sh linux-x64   # dist/FileSecure-<version>-linux-x64.tar.gz: the jar plus a jlink runtime for this
                            # computer (made only for the OS and CPU it runs on), smoke-tested before packing
    ./test.sh       # builds, then runs all tests; ./test.sh Cli runs the classes with Cli in their name
    ./bench.sh      # the benchmark above

There is no build tool and nothing to download. `src/` has one package per major version: `filesecure`,
`filesecure2` and `filesecure3` are the old releases, kept because old lockers name their classes, and
`filesecure4` is the current one. The original zips of the old releases are in `build/`.

## Releases

Every release is on the [Releases page](https://github.com/srjn45/FileSecure/releases), with its zip, jar and
SHA-256 checksums. `secure --version` shows which one you have.

| Tag | What it is |
|---|---|
| `v4.x.x` | FileSecure 4: AES-GCM, no stored password; opens and migrates lockers from 1-3 |
| `v3.0.0` | FileSecure 3 (2017): secret key, stored in `records.ser` in plain text |
| `v2.0.0` | FileSecure 2 (2017): no password, files reversed in 10 MB chunks |
| `v1.0.0` | FileSecure 1 (2017): no password, whole files reversed |

To make a release, tag a commit on `master` with its version and push the tag:

    git tag -a v4.1.0 -m "FileSecure 4.1.0" -m "What changed, for the release notes."
    git push origin v4.1.0

The [release workflow](.github/workflows/release.yml) then runs the tests, builds with the version taken from the tag,
checks that `secure --version` says it, makes and smoke-tests a bundle with its own Java runtime on Linux (x64, ARM),
macOS (Apple silicon, Intel) and Windows, and publishes the release with those bundles, `FileSecure-4.1.0.zip`,
`secure-4.1.0.jar` and `SHA256SUMS`. To try it all without publishing, run the workflow by hand (Actions, Release,
Run workflow): the files are kept as that run's artifacts. The tag message (after its first line) goes first in the release notes, followed by the list of changes
since the previous release. A tag with a suffix, such as `v4.1.0-rc.1`, makes a pre-release. If the tests fail, nothing
is published: fix it, then delete the tag (`git push --delete origin v4.1.0`) and tag again.

## License

MIT, see [LICENSE](LICENSE).
