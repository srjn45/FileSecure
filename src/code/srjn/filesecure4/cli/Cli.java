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
            case "lock":
                return ops.lock(ws.lockCandidates(o.paths, o.all), o.compress, o.dryRun);
            case "unlock":
                return unlock(ops, o.all ? Collections.<String>emptyList() : o.paths, o.keep, o.dryRun);
            case "list":
                return list(ops, o.paths);
            case "passwd":
                ws.changePassword(o.dryRun);
                return 0;
            case "migrate":
                throw new CliException(
                        "`secure migrate` (FileSecure 1-3 lockers to FileSecure 4) is not in this build yet.",
                        CliException.LOCKER);
            default:
                throw new CliException("Unknown command: " + o.command, CliException.USAGE);
        }
    }

    private int unlock(Operations ops, List<String> selectors, boolean keep, boolean dryRun)
            throws IOException, CliException {
        ws.requireV4();
        MasterKey master = ws.unlock();
        try {
            Workspace.Scan scan = ws.scan(master);
            List<String> unmatched = new ArrayList<>();
            List<Entry> chosen = ws.select(scan, selectors, unmatched);
            for (String u : unmatched) {
                out.println("Not in the locker: " + u);
            }
            int code = ops.unlock(master, chosen, keep, dryRun);
            return unmatched.isEmpty() && scan.damaged.isEmpty() ? code : Math.max(code, 1);
        } finally {
            master.destroy();
        }
    }

    private int list(Operations ops, List<String> selectors) throws IOException, CliException {
        ws.requireV4();
        MasterKey master = ws.unlock();
        try {
            Workspace.Scan scan = ws.scan(master);
            List<String> unmatched = new ArrayList<>();
            ops.list(ws.select(scan, selectors, unmatched));
            for (String u : unmatched) {
                out.println("Not in the locker: " + u);
            }
            return unmatched.isEmpty() && scan.damaged.isEmpty() ? 0 : 1;
        } finally {
            master.destroy();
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
                        list(ops, Collections.<String>emptyList());
                        break;
                    case "5":
                        ws.changePassword(false);
                        break;
                    case "6":
                        return 0;
                    default:
                        out.println("Please type a number from 1 to 6.");
                }
            } catch (CliException e) {
                out.println(e.getMessage());
            } catch (IOException | RuntimeException e) {
                out.println("Error: " + (e.getMessage() != null ? e.getMessage() : e.toString()));
            }
        }
    }

    private void menuLock(Operations ops, Options o) throws IOException, CliException {
        Workspace.State state = ws.state();
        if (state == Workspace.State.LEGACY || state == Workspace.State.UNKNOWN) {
            throw new CliException(ws.describe(state), CliException.LOCKER);
        }
        Map<String, java.nio.file.Path> all = ws.lockCandidates(Collections.<String>emptyList(), true);
        if (all.isEmpty()) {
            out.println("No files to lock.");
            return;
        }
        List<String> names = new ArrayList<>(all.keySet());
        for (int i = 0; i < names.size(); i++) {
            out.println((i + 1) + ". " + names.get(i));
        }
        List<Integer> picked = pick(names.size());
        if (picked == null) {
            return;
        }
        Map<String, java.nio.file.Path> chosen = new LinkedHashMap<>();
        for (int i : picked) {
            chosen.put(names.get(i), all.get(names.get(i)));
        }
        ops.lock(chosen, o.compress, false);
    }

    private void menuUnlock(Operations ops, boolean keep) throws IOException, CliException {
        ws.requireV4();
        MasterKey master = ws.unlock();
        try {
            Workspace.Scan scan = ws.scan(master);
            if (scan.entries.isEmpty()) {
                out.println("The locker is empty.");
                return;
            }
            for (int i = 0; i < scan.entries.size(); i++) {
                out.println((i + 1) + ". " + scan.entries.get(i).path());
            }
            List<Integer> picked = pick(scan.entries.size());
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
     * Asks which of {@code n} listed items to use: numbers separated by spaces or commas, ranges like 3-7,
     * 0 for all, or -1 (or nothing) to go back. Returns 0-based indexes, or null to go back.
     */
    private List<Integer> pick(int n) throws IOException {
        while (true) {
            String line = term.readLine("Numbers (e.g. 1 3 5-7), 0 for all, -1 to go back: ");
            if (line == null) {
                return null;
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
