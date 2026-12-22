package code.srjn.filesecure4.cli;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.DirectoryStream;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;
import java.util.zip.CRC32;
import java.util.zip.CheckedOutputStream;

import code.srjn.filesecure4.core.FileMetadata;
import code.srjn.filesecure4.core.Fs4Codec;
import code.srjn.filesecure4.core.LockerFile;
import code.srjn.filesecure4.core.MasterKey;
import code.srjn.filesecure4.core.WrongPasswordException;

/**
 * A folder protected by FileSecure 4: the folder itself (the root, whose files get locked) and its
 * {@code secure/} locker. Knows what kind of locker is there, asks for passwords, lists the protected
 * files and picks files to lock.
 */
public final class Workspace {

    /** What {@code secure/} holds. */
    public enum State {
        /** No locker yet (no secure folder, or an empty one, or only unfinished temp files). */
        NONE,
        /** A FileSecure 4 locker (secure/locker.fs4). */
        V4,
        /** A FileSecure 1, 2 or 3 locker (secure/records.ser). */
        LEGACY,
        /** Something this tool doesn't recognise: it is never touched. */
        UNKNOWN
    }

    public static final String SECURE_DIR = "secure";
    static final String RECORDS = "records.ser";
    private static final Pattern ENCRYPTED_NAME = Pattern.compile("[0-9a-f]{32}\\.fs4");
    /** Files at the top of the folder that belong to the tool itself and are never locked by --all. */
    private static final List<String> TOOL_FILES = Arrays.asList("secure.sh", "secure.bat", "secure.cmd");

    final Path root;
    final Path secureDir;
    final Terminal term;
    private int kdfIterations = LockerFile.DEFAULT_ITERATIONS;

    public Workspace(Path root, Terminal term) {
        this.root = root.toAbsolutePath().normalize();
        this.secureDir = this.root.resolve(SECURE_DIR);
        this.term = term;
    }

    /** PBKDF2 iterations for new lockers and password changes; tests lower it to run fast. */
    public void setKdfIterations(int iterations) {
        this.kdfIterations = iterations;
    }

    public Path root() {
        return root;
    }

    public Path lockerFile() {
        return LockerFile.path(secureDir);
    }

    public State state() throws IOException {
        if (Files.isRegularFile(lockerFile())) {
            return State.V4;
        }
        if (Files.exists(secureDir.resolve(RECORDS))) {
            return State.LEGACY;
        }
        if (!Files.exists(secureDir, LinkOption.NOFOLLOW_LINKS)) {
            return State.NONE;
        }
        if (!Files.isDirectory(secureDir, LinkOption.NOFOLLOW_LINKS)) {
            return State.UNKNOWN;
        }
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(secureDir)) {
            for (Path p : ds) {
                if (!(SafeIo.name(p).endsWith(Fs4Codec.EXTENSION + SafeIo.PART) && Files.isRegularFile(p))) {
                    return State.UNKNOWN;
                }
            }
        }
        return State.NONE;
    }

    /** Fails unless there is a FileSecure 4 locker here. */
    void requireV4() throws IOException, CliException {
        State s = state();
        if (s != State.V4) {
            throw new CliException(describe(s), CliException.LOCKER);
        }
    }

    /** Why a command that needs a v4 locker can't run in this state. */
    String describe(State s) {
        switch (s) {
            case NONE:
                return "There is no locker in " + root + " (lock some files first).";
            case LEGACY:
                return "This folder has a FileSecure 1-3 locker (secure/" + RECORDS + "). This build of "
                        + "FileSecure 4 can't open it yet: use the release that made it, or `secure migrate` "
                        + "once it is available. Nothing was changed.";
            case UNKNOWN:
            default:
                return "The folder " + secureDir + " holds files FileSecure doesn't recognise; it is left "
                        + "untouched.";
        }
    }

    /** Deletes .part files an interrupted run left in the locker. Returns how many. */
    int cleanStaleParts() throws IOException {
        if (!Files.isDirectory(secureDir, LinkOption.NOFOLLOW_LINKS)) {
            return 0;
        }
        int n = 0;
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(secureDir, "*" + Fs4Codec.EXTENSION + SafeIo.PART)) {
            for (Path p : ds) {
                if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS) && Files.deleteIfExists(p)) {
                    n++;
                }
            }
        }
        if (n > 0) {
            term.out().println("Removed " + n + " unfinished file" + (n == 1 ? "" : "s")
                    + " left in the locker by an interrupted run.");
        }
        return n;
    }

    // ------------------------------------------------------------------ passwords

    /** Asks for the password and opens the locker. */
    MasterKey unlock() throws IOException, CliException {
        LockerFile header = LockerFile.read(lockerFile());
        char[] pw = askPassword("Password: ");
        try {
            return header.unlock(pw);
        } catch (WrongPasswordException e) {
            throw new CliException("Wrong password.", CliException.PASSWORD);
        } finally {
            Arrays.fill(pw, '\0');
        }
    }

    /** Asks for a new password (twice) and creates the locker. */
    MasterKey createLocker() throws IOException, CliException {
        term.out().println("Creating a new locker in " + secureDir + ".");
        term.out().println("Choose a password. There is no way to recover the files if you forget it.");
        char[] pw = askNewPassword("New password: ");
        try {
            Files.createDirectories(secureDir);
            return LockerFile.create(lockerFile(), pw, kdfIterations);
        } finally {
            Arrays.fill(pw, '\0');
        }
    }

    /** Changes the password: only locker.fs4 is rewritten. With dryRun, only checks the old password. */
    void changePassword(boolean dryRun) throws IOException, CliException {
        requireV4();
        LockerFile header = LockerFile.read(lockerFile());
        char[] old = askPassword("Current password: ");
        char[] pw = null;
        try {
            try {
                header.unlock(old).destroy();
            } catch (WrongPasswordException e) {
                throw new CliException("Wrong password.", CliException.PASSWORD);
            }
            if (dryRun) {
                term.out().println("Dry run: the password is right; nothing was changed.");
                return;
            }
            pw = askNewPassword("New password: ");
            try {
                LockerFile.changePassword(lockerFile(), old, pw, kdfIterations).destroy();
            } catch (WrongPasswordException e) {
                throw new CliException("Wrong password.", CliException.PASSWORD);
            }
            term.out().println("Password changed. No file needed rewriting.");
        } finally {
            Arrays.fill(old, '\0');
            if (pw != null) {
                Arrays.fill(pw, '\0');
            }
        }
    }

    private char[] askPassword(String prompt) throws IOException, CliException {
        char[] pw = term.readPassword(prompt);
        if (pw == null) {
            throw new CliException("No password given.", CliException.USAGE);
        }
        if (pw.length == 0) {
            throw new CliException("The password must not be empty.", CliException.USAGE);
        }
        return pw;
    }

    private char[] askNewPassword(String prompt) throws IOException, CliException {
        char[] pw = askPassword(prompt);
        char[] again = term.readPassword("Repeat it: ");
        try {
            if (again == null || !Arrays.equals(pw, again)) {
                Arrays.fill(pw, '\0');
                throw new CliException("The passwords don't match.", CliException.USAGE);
            }
            return pw;
        } finally {
            if (again != null) {
                Arrays.fill(again, '\0');
            }
        }
    }

    // ------------------------------------------------------------------ the protected files

    /** The files in a locker: the readable ones, sorted by path, and the ones that failed to open. */
    public static final class Scan {
        public final List<Entry> entries = new ArrayList<>();
        public final Map<Path, String> damaged = new TreeMap<>();

        /** Entries by original path (more than one if an interrupted lock left a duplicate). */
        Map<String, List<Entry>> byPath() {
            Map<String, List<Entry>> m = new LinkedHashMap<>();
            for (Entry e : entries) {
                m.computeIfAbsent(e.path(), k -> new ArrayList<>()).add(e);
            }
            return m;
        }
    }

    /** Reads the metadata of every encrypted file (a few small reads each). */
    Scan scan(MasterKey master) throws IOException {
        Scan scan = new Scan();
        Fs4Codec codec = new Fs4Codec();
        List<Path> files = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(secureDir)) {
            for (Path p : ds) {
                if (ENCRYPTED_NAME.matcher(SafeIo.name(p)).matches()) {
                    files.add(p);
                }
            }
        }
        Collections.sort(files);
        for (Path p : files) {
            try (InputStream in = Files.newInputStream(p)) {
                scan.entries.add(new Entry(p, codec.readMetadata(master, in)));
            } catch (IOException e) {
                scan.damaged.put(p, e.getMessage());
            }
        }
        scan.entries.sort((a, b) -> {
            int c = a.path().compareTo(b.path());
            return c != 0 ? c : a.file.compareTo(b.file);
        });
        if (!scan.damaged.isEmpty()) {
            for (Map.Entry<Path, String> d : scan.damaged.entrySet()) {
                term.out().println("Warning: can't read " + SECURE_DIR + "/" + SafeIo.name(d.getKey()) + ": "
                        + d.getValue() + " (left untouched)");
            }
        }
        return scan;
    }

    /**
     * Decrypts an encrypted file fully, checking every segment, and returns the CRC-32 of its content.
     * Fails if it doesn't hold exactly what {@code expected} says.
     */
    static long contentCrc(Fs4Codec codec, MasterKey master, Path file, FileMetadata expected) throws IOException {
        CRC32 crc = new CRC32();
        try (InputStream in = Files.newInputStream(file)) {
            Fs4Codec.Decryption d = codec.open(master, in);
            FileMetadata m = d.metadata();
            if (!m.path().equals(expected.path()) || m.size() != expected.size()
                    || m.mtimeMillis() != expected.mtimeMillis()) {
                throw new IOException("its metadata changed: " + m);
            }
            d.decryptTo(new CheckedOutputStream(new SafeIo.NullOutput(), crc));
        }
        return crc.getValue();
    }

    /** Entries whose path is one of {@code selectors} or lies under one (a folder). */
    List<Entry> select(Scan scan, List<String> selectors, List<String> unmatched) throws CliException {
        if (selectors.isEmpty()) {
            return new ArrayList<>(scan.entries);
        }
        List<Entry> out = new ArrayList<>();
        boolean[] taken = new boolean[scan.entries.size()];
        for (String s : selectors) {
            String rel = relativeArg(s);
            boolean any = false;
            for (int i = 0; i < taken.length; i++) {
                String p = scan.entries.get(i).path();
                if (rel.isEmpty() || p.equals(rel) || p.startsWith(rel + "/")) {
                    any = true;
                    if (!taken[i]) {
                        taken[i] = true;
                        out.add(scan.entries.get(i));
                    }
                }
            }
            if (!any) {
                unmatched.add(s);
            }
        }
        out.sort((a, b) -> a.path().compareTo(b.path()));
        return out;
    }

    /** A path from the command line as a '/'-separated path relative to the root ("" for the root). */
    String relativeArg(String arg) throws CliException {
        Path p = root.resolve(arg).normalize();
        if (!p.startsWith(root)) {
            throw new CliException("Not inside " + root + ": " + arg, CliException.USAGE);
        }
        return relative(p);
    }

    /** {@code p} (under the root) as a '/'-separated relative path. */
    String relative(Path p) {
        Path r = root.relativize(p);
        StringBuilder sb = new StringBuilder();
        for (Path part : r) {
            if (sb.length() > 0) {
                sb.append('/');
            }
            sb.append(part.toString());
        }
        return sb.toString();
    }

    /** Where a file with this stored path is restored to. */
    Path target(String storedPath) throws IOException {
        Path t = root;
        for (String part : FileMetadata.normalizePath(storedPath).split("/")) {
            t = t.resolve(part);
        }
        t = t.normalize();
        if (!t.startsWith(root) || t.startsWith(secureDir)) {
            throw new IOException("refusing to restore to " + t);
        }
        return t;
    }

    boolean inLocker(Path p) {
        return p.startsWith(secureDir);
    }

    // ------------------------------------------------------------------ picking files to lock

    /**
     * The files to lock: every file under the root ({@code all}) or under the given paths, skipping the
     * locker, symbolic links and the tool's own files. Unfinished restores (*.fs4.part) found on the way
     * are removed: their encrypted copy is still in the locker. Sorted by path, no duplicates.
     */
    Map<String, Path> lockCandidates(List<String> args, boolean all) throws IOException, CliException {
        Map<String, Path> found = new TreeMap<>();
        List<String> stale = new ArrayList<>();
        if (all) {
            walk(root, found, stale);
        }
        for (String a : args) {
            Path p = root.resolve(a).normalize();
            if (!p.startsWith(root)) {
                throw new CliException("Not inside " + root + ": " + a, CliException.USAGE);
            }
            if (inLocker(p)) {
                throw new CliException("Files inside the locker can't be locked: " + a, CliException.USAGE);
            }
            if (!Files.exists(p, LinkOption.NOFOLLOW_LINKS)) {
                throw new CliException("No such file or folder: " + a, CliException.USAGE);
            }
            if (Files.isSymbolicLink(p)) {
                throw new CliException("Symbolic links are not locked: " + a, CliException.USAGE);
            }
            if (Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) {
                walk(p, found, stale);
            } else if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                if (p.equals(root)) {
                    continue;
                }
                found.put(relative(p), p);
            } else {
                throw new CliException("Not a regular file: " + a, CliException.USAGE);
            }
        }
        if (!stale.isEmpty()) {
            term.out().println("Removed " + stale.size() + " unfinished restore" + (stale.size() == 1 ? "" : "s")
                    + " (" + SafeIo.RESTORE_PART + ") left by an interrupted unlock.");
        }
        return found;
    }

    private void walk(Path start, Map<String, Path> found, List<String> stale) throws IOException {
        Files.walkFileTree(start, new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                return inLocker(dir) ? FileVisitResult.SKIP_SUBTREE : FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                if (!attrs.isRegularFile()) {
                    return FileVisitResult.CONTINUE; // symbolic links, devices
                }
                String name = SafeIo.name(file);
                if (name.endsWith(SafeIo.RESTORE_PART)) {
                    if (Files.deleteIfExists(file)) {
                        stale.add(relative(file));
                    }
                    return FileVisitResult.CONTINUE;
                }
                if (file.getParent().equals(root) && (TOOL_FILES.contains(name)
                        || name.toLowerCase(Locale.ROOT).endsWith(".jar"))) {
                    return FileVisitResult.CONTINUE;
                }
                found.put(relative(file), file);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFileFailed(Path file, IOException exc) {
                term.out().println("Skipped (can't read): " + relative(file) + ": " + exc.getMessage());
                return FileVisitResult.CONTINUE;
            }
        });
    }
}
