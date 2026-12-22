package code.srjn.filesecure4.cli;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** The parsed command line: {@code [command] [paths...] [options]}. */
public final class Options {

    public static final List<String> COMMANDS = Arrays.asList("lock", "unlock", "list", "passwd", "migrate",
            "help", "version");
    public static final int MAX_JOBS = 64;

    /** lock, unlock, list, passwd, migrate, help, version; null for the interactive menu. */
    public String command;
    public final List<String> paths = new ArrayList<>();
    public boolean all;
    public boolean keep;
    public boolean compress;
    public boolean dryRun;
    public int jobs = 1;

    public static Options parse(String... args) throws CliException {
        Options o = new Options();
        boolean onlyPaths = false;
        boolean pathOption = false;
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if (onlyPaths || !a.startsWith("-") || a.equals("-")) {
                if (o.command == null && !onlyPaths) {
                    if (!COMMANDS.contains(a)) {
                        throw new CliException("Unknown command: " + a, CliException.USAGE);
                    }
                    o.command = a;
                } else {
                    o.paths.add(a);
                }
                continue;
            }
            String value = null;
            int eq = a.indexOf('=');
            if (a.startsWith("--") && eq > 0) {
                value = a.substring(eq + 1);
                a = a.substring(0, eq);
            }
            if (value != null && !a.equals("--jobs") && !a.equals("--path")) {
                throw new CliException(a + " takes no value", CliException.USAGE);
            }
            switch (a) {
                case "--":
                    onlyPaths = true;
                    if (o.command == null) {
                        throw new CliException("Name a command before --", CliException.USAGE);
                    }
                    break;
                case "--all":
                    o.all = true;
                    break;
                case "--keep":
                    o.keep = true;
                    break;
                case "--compress":
                    o.compress = true;
                    break;
                case "--dry-run":
                    o.dryRun = true;
                    break;
                case "--path":
                    if (value == null && i + 1 < args.length) {
                        value = args[++i];
                    }
                    if (value == null || value.isEmpty()) { // empty would mean everything
                        throw new CliException("--path needs a file or folder, such as /photos/2024",
                                CliException.USAGE);
                    }
                    o.paths.add(value);
                    pathOption = true;
                    break;
                case "-j":
                case "--jobs":
                    if (value == null) {
                        if (i + 1 >= args.length) {
                            throw new CliException("--jobs needs a number", CliException.USAGE);
                        }
                        value = args[++i];
                    }
                    o.jobs = parseJobs(value);
                    break;
                case "-h":
                case "--help":
                    o.command = "help";
                    break;
                case "-V":
                case "--version":
                    o.command = "version";
                    break;
                default:
                    throw new CliException("Unknown option: " + a, CliException.USAGE);
            }
        }
        if (pathOption && !"list".equals(o.command) && !"unlock".equals(o.command)) {
            throw new CliException("--path only goes with list or unlock", CliException.USAGE);
        }
        o.check();
        return o;
    }

    private static int parseJobs(String v) throws CliException {
        try {
            int n = Integer.parseInt(v.trim());
            if (n >= 1 && n <= MAX_JOBS) {
                return n;
            }
        } catch (NumberFormatException e) {
            // fall through
        }
        throw new CliException("--jobs must be a number from 1 to " + MAX_JOBS + ": " + v, CliException.USAGE);
    }

    private void check() throws CliException {
        if (command == null || command.equals("help") || command.equals("version")) {
            if (!paths.isEmpty() || all || keep) {
                throw new CliException("Name a command (lock, unlock, ...) for these arguments", CliException.USAGE);
            }
            return;
        }
        if (keep && !command.equals("unlock")) {
            throw new CliException("--keep only goes with unlock", CliException.USAGE);
        }
        if (compress && !command.equals("lock")) {
            throw new CliException("--compress only goes with lock", CliException.USAGE);
        }
        if (all && !(command.equals("lock") || command.equals("unlock") || command.equals("list"))) {
            throw new CliException("--all only goes with lock, unlock or list", CliException.USAGE);
        }
        if (all && !paths.isEmpty() && !command.equals("list")) {
            throw new CliException("Give either paths or --all, not both", CliException.USAGE);
        }
        if ((command.equals("lock") || command.equals("unlock")) && !all && paths.isEmpty()) {
            throw new CliException("Name the files or folders to " + command + ", or use --all", CliException.USAGE);
        }
        if ((command.equals("passwd") || command.equals("migrate")) && !paths.isEmpty()) {
            throw new CliException(command + " takes no paths", CliException.USAGE);
        }
    }

    /**
     * The release version, stamped into the jar's manifest by build.sh from the git tag
     * (FS_VERSION=4.0.0 ./build.sh); "dev" for a build without one.
     */
    public static String version() {
        String v = Options.class.getPackage() != null ? Options.class.getPackage().getImplementationVersion() : null;
        return v != null && !v.isEmpty() ? v : "dev";
    }

    public static String usage() {
        return String.join(System.lineSeparator(),
                "FileSecure 4: keeps the files of this folder encrypted in ./secure",
                "",
                "Usage:",
                "  secure                                   interactive menu",
                "  secure lock   (paths... | --all)         encrypt files under the current folder",
                "  secure unlock (paths... | --all) [--keep] restore files; --keep keeps the encrypted copies",
                "                                           (also opens lockers made by FileSecure 1, 2 and 3)",
                "  secure list   [paths...] [--all]         list one folder of the locker: its files and subfolders",
                "                                           (--all: every file below it too)",
                "  secure passwd                            change the password (rewrites secure/locker.fs4 only)",
                "  secure migrate                           convert a FileSecure 1-3 locker to FileSecure 4",
                "  secure version                           show the version of FileSecure (also --version, -V)",
                "",
                "Options:",
                "  --path P     with list and unlock: a file, or a folder with all it holds; /photos is",
                "               the folder photos of the locker (same as giving P without --path)",
                "  --jobs N     process N files at once (default 1; 4 suits SSDs, 1 suits USB sticks and disks)",
                "  --compress   deflate before encrypting (skipped for already-compressed files)",
                "  --dry-run    show what would be done, change nothing",
                "",
                "There is no way to recover the files if the password is forgotten.");
    }
}
