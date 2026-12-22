package code.srjn.filesecure4.cli;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

import code.srjn.filesecure4.core.MasterKey;
import code.srjn.filesecure4.legacy.LegacyReader;
import code.srjn.filesecure4.legacy.LegacyRecord;

/** Runs one command line, or the interactive menu when no command is given. */
public final class Cli {

    private final Workspace ws;
    private final Terminal term;
    private final PrintStream out;

    public Cli(Path root, Terminal term) {
        this.ws = new Workspace(root, term);
        this.term = term;
        this.out = term.out();
    }

    /** PBKDF2 iterations for new lockers and password changes (tests use fewer). */
    public Cli kdfIterations(int n) {
        ws.setKdfIterations(n);
        return this;
    }

    /** Runs the command and returns the exit code: 0 ok, 1 some files failed, 2 can't run, 3 wrong password. */
    public int run(String... args) {
        Options o;
        try {
            o = Options.parse(args);
        } catch (CliException e) {
            out.println(e.getMessage());
            out.println("Run `secure --help` for usage.");
            return e.exitCode();
        }
        try {
            if (o.command == null) {
                return menu(o);
            }
            return command(o);
        } catch (CliException e) {
            out.println(e.getMessage());
            return e.exitCode();
        } catch (IOException | RuntimeException e) {
            out.println("Error: " + (e.getMessage() != null ? e.getMessage() : e.toString()));
            return CliException.LOCKER;
        }
    }

    private int command(Options o) throws IOException, CliException {
        Operations ops = new Operations(ws, o.jobs);
        switch (o.command) {
            case "help":
                out.println(Options.usage());
                return 0;
            case "version":
                out.println("FileSecure " + Options.version());
                return 0;
            case "lock":
                return ops.lock(ws.lockCandidates(o.paths, o.all), o.compress, o.dryRun);
            case "unlock":
                return unlock(ops, o.all ? Collections.<String>emptyList() : o.paths, o.keep, o.dryRun);
            case "list":
                return list(ops, o.paths, o.all);
            case "passwd":
                ws.changePassword(o.dryRun);
                return 0;
            case "migrate":
                return migrate(ops, o.dryRun);
            default:
                throw new CliException("Unknown command: " + o.command, CliException.USAGE);
        }
    }

    /**
     * Restores from whatever locker is here: v4, v1-v3, or both when a migration was cut off (then each
     * file from the one that holds it).
     */
    private int unlock(Operations ops, List<String> selectors, boolean keep, boolean dryRun)
            throws IOException, CliException {
        Workspace.State state = ws.state();
        LegacyReader legacy = ws.legacy(state);
        if (legacy == null) {
            ws.requireV4();
        }
        int code = 0;
        List<LegacyRecord> old = Collections.emptyList();
        List<String> unmatched = new ArrayList<>();
        if (legacy != null) {
            // next to a v4 locker, a record without its file was already migrated
            old = ws.select(state == Workspace.State.V4 ? LegacyOperations.present(legacy) : legacy.listRecords(),
                    LegacyRecord::path, selectors, unmatched);
        }
        if (state == Workspace.State.V4) {
            MasterKey master = ws.unlock();
            try {
                Workspace.Scan scan = ws.scan(master);
                List<String> notInV4 = new ArrayList<>();
                List<Entry> chosen = ws.select(scan, selectors, notInV4);
                if (legacy == null) {
                    unmatched = notInV4;
                } else {
                    unmatched.retainAll(notInV4);
                }
                code = scan.damaged.isEmpty() ? 0 : 1;
                if (!chosen.isEmpty() || old.isEmpty()) {
                    code = Math.max(code, ops.unlock(master, chosen, keep, dryRun));
                }
            } finally {
                master.destroy();
            }
        }
        for (String u : unmatched) {
            out.println("Not in the locker: " + u);
        }
        if (!old.isEmpty() || state == Workspace.State.LEGACY) {
            code = Math.max(code, new LegacyOperations(ws, ops, legacy).unlock(old, keep, dryRun));
        }
        return unmatched.isEmpty() ? code : Math.max(code, 1);
    }

    private int migrate(Operations ops, boolean dryRun) throws IOException, CliException {
        Workspace.State state = ws.state();
        LegacyReader legacy = ws.legacy(state);
        if (legacy != null) {
            return new LegacyOperations(ws, ops, legacy).migrate(state, dryRun);
        }
        if (state == Workspace.State.V4) {
            out.println("This is already a FileSecure 4 locker: nothing to migrate.");
            return 0;
        }
        if (state == Workspace.State.NONE) {
            throw new CliException("There is no FileSecure 1-3 locker in " + ws.root() + ": nothing to migrate.",
                    CliException.LOCKER);
        }
        throw new CliException(ws.describe(state), CliException.LOCKER);
    }

    /** Says so when files next to the v4 locker still wait to be migrated. */
    private void noteUnmigrated() throws IOException {
        int left = ws.unmigrated(ws.state());
        if (left > 0) {
            out.println("Note: " + Workspace.unfinished(left) + ".");
        }
    }

    /** Lists one level of each selected folder (the top without selectors), or with {@code all} everything below. */
    private int list(Operations ops, List<String> selectors, boolean all) throws IOException, CliException {
        ws.requireV4();
        MasterKey master = ws.unlock();
        try {
            Workspace.Scan scan = ws.scan(master);
            List<String> unmatched = new ArrayList<>();
            if (all) {
                ops.list(ws.select(scan, selectors, unmatched));
            } else {
                for (String s : selectors.isEmpty() ? Collections.singletonList("") : selectors) {
                    listFolder(ops, scan, s, unmatched);
                }
            }
            noteUnmigrated();
            for (String u : unmatched) {
                out.println("Not in the locker: " + u);
            }
            return unmatched.isEmpty() && scan.damaged.isEmpty() ? 0 : 1;
        } finally {
            master.destroy();
        }
    }

    private void listFolder(Operations ops, Workspace.Scan scan, String selector, List<String> unmatched)
            throws CliException {
        String folder = ws.relativeArg(selector);
        List<Entry> below = ws.select(scan, Collections.singletonList(selector), unmatched);
        if (!below.isEmpty() || folder.isEmpty()) {
            ops.listFolder(folder, below);
        }
    }

    // ------------------------------------------------------------------ interactive menu

    private int menu(Options o) throws IOException {
        Operations ops = new Operations(ws, o.jobs);
        while (true) {
            out.println();
            out.println("************ FILE SECURE 4 ************");
            out.println("1. Lock files");
            out.println("2. Unlock files (keep the encrypted copies)");
            out.println("3. Unlock files");
            out.println("4. List locked files");
            out.println("5. Change password");
            out.println("6. Exit");
            boolean old = hasLegacy();
            if (old) {
                out.println("7. Convert the FileSecure 1-3 locker here to FileSecure 4");
            }
            String line = term.readLine("> ");
            if (line == null) {
                out.println();
                return 0;
            }
            try {
                switch (line.trim()) {
                    case "1":
                        menuLock(ops, o);
                        break;
                    case "2":
                    case "3":
                        menuUnlock(ops, line.trim().equals("2"));
                        break;
                    case "4":
                        menuList(ops);
                        break;
                    case "5":
                        ws.changePassword(false);
                        break;
                    case "6":
                        return 0;
                    case "7":
                        if (old) {
                            migrate(ops, false);
                            break;
                        }
                        // fall through
                    default:
                        out.println("Please type a number from 1 to " + (old ? 7 : 6) + ".");
                }
            } catch (CliException e) {
                out.println(e.getMessage());
            } catch (IOException | RuntimeException e) {
                out.println("Error: " + (e.getMessage() != null ? e.getMessage() : e.toString()));
            }
        }
    }

    private boolean hasLegacy() {
        try {
            return ws.legacy(ws.state()) != null;
        } catch (IOException e) {
            return false; // unreadable; lock and unlock say why
        }
    }

    private void menuLock(Operations ops, Options o) throws IOException, CliException {
        ws.requireLockable(ws.state());
        Map<String, java.nio.file.Path> all = ws.lockCandidates(Collections.<String>emptyList(), true);
        if (all.isEmpty()) {
            out.println("No files to lock.");
            return;
        }
        List<String> names = new ArrayList<>(all.keySet());
        for (int i = 0; i < names.size(); i++) {
            out.println((i + 1) + ". " + names.get(i));
        }
        List<Integer> picked = pick(names);
        if (picked == null) {
            return;
        }
        Map<String, java.nio.file.Path> chosen = new LinkedHashMap<>();
        for (int i : picked) {
            chosen.put(names.get(i), all.get(names.get(i)));
        }
        ops.lock(chosen, o.compress, false);
    }

    /** Shows the top of the locker, then any folder asked for, until an empty answer. */
    private void menuList(Operations ops) throws IOException, CliException {
        ws.requireV4();
        MasterKey master = ws.unlock();
        Workspace.Scan scan;
        try {
            scan = ws.scan(master);
        } finally {
            master.destroy();
        }
        noteUnmigrated();
        String folder = "/";
        while (folder != null && !folder.trim().isEmpty()) {
            List<String> unmatched = new ArrayList<>();
            try {
                listFolder(ops, scan, folder.trim(), unmatched);
            } catch (CliException e) {
                out.println(e.getMessage());
            }
            for (String u : unmatched) {
                out.println("Not in the locker: " + u);
            }
            if (scan.entries.isEmpty()) {
                return;
            }
            folder = term.readLine("Folder to list (e.g. /photos/2024, / for the top), Enter to go back: ");
        }
    }

    private void menuUnlock(Operations ops, boolean keep) throws IOException, CliException {
        Workspace.State state = ws.state();
        if (state == Workspace.State.LEGACY) {
            LegacyReader legacy = ws.legacy(state);
            List<LegacyRecord> records = legacy.listRecords();
            List<String> names = new ArrayList<>();
            for (LegacyRecord r : records) {
                names.add(r.path());
                out.println(names.size() + ". " + r.path());
            }
            List<Integer> picked = pick(names);
            if (picked != null) {
                List<LegacyRecord> chosen = new ArrayList<>();
                for (int i : picked) {
                    chosen.add(records.get(i));
                }
                new LegacyOperations(ws, ops, legacy).unlock(chosen, keep, false);
            }
            return;
        }
        ws.requireV4();
        noteUnmigrated();
        MasterKey master = ws.unlock();
        try {
            Workspace.Scan scan = ws.scan(master);
            if (scan.entries.isEmpty()) {
                out.println("The locker is empty.");
                return;
            }
            List<String> names = new ArrayList<>();
            for (Entry e : scan.entries) {
                names.add(e.path());
                out.println(names.size() + ". " + e.path());
            }
            List<Integer> picked = pick(names);
            if (picked == null) {
                return;
            }
            List<Entry> chosen = new ArrayList<>();
            for (int i : picked) {
                chosen.add(scan.entries.get(i));
            }
            ops.unlock(master, chosen, keep, false);
        } finally {
            master.destroy();
        }
    }

    /**
     * Asks which of the listed files to use: numbers separated by spaces or commas, ranges like 3-7, a file
     * or folder as {@code /path}, 0 for all, or -1 (or nothing) to go back. Returns 0-based indexes, or null
     * to go back.
     */
    private List<Integer> pick(List<String> names) throws IOException, CliException {
        int n = names.size();
        while (true) {
            String line = term.readLine("Numbers (e.g. 1 3 5-7) or a folder (e.g. /photos/2024), 0 for all, "
                    + "-1 to go back: ");
            if (line == null) {
                return null;
            }
            if (line.trim().startsWith("/")) {
                List<Integer> indexes = new ArrayList<>();
                for (int i = 0; i < n; i++) {
                    indexes.add(i);
                }
                List<Integer> under = ws.select(indexes, names::get, Collections.singletonList(line.trim()),
                        new ArrayList<>());
                if (!under.isEmpty()) {
                    return under;
                }
                out.println("No file or folder in the list is called " + line.trim() + ".");
                continue;
            }
            List<Integer> picked = parsePick(line, n);
            if (picked == null) {
                out.println("Please type numbers from 1 to " + n + ", 0 for all or -1 to go back.");
                continue;
            }
            return picked.isEmpty() ? null : picked;
        }
    }

    /** The parsing for {@link #pick}: null when invalid, empty to go back. */
    public static List<Integer> parsePick(String line, int n) {
        String s = line.trim();
        if (s.isEmpty() || s.equals("-1")) {
            return Collections.emptyList();
        }
        TreeSet<Integer> set = new TreeSet<>();
        for (String tok : s.split("[\\s,]+")) {
            try {
                int dash = tok.indexOf('-', 1);
                int a;
                int b;
                if (dash > 0) {
                    a = Integer.parseInt(tok.substring(0, dash));
                    b = Integer.parseInt(tok.substring(dash + 1));
                } else {
                    a = b = Integer.parseInt(tok);
                }
                if (a == 0 && b == 0) {
                    for (int i = 0; i < n; i++) {
                        set.add(i);
                    }
                    continue;
                }
                if (a < 1 || b > n || a > b) {
                    return null;
                }
                for (int i = a; i <= b; i++) {
                    set.add(i - 1);
                }
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return new ArrayList<>(set);
    }
}
