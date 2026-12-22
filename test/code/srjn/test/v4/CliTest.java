package code.srjn.test.v4;

import static code.srjn.test.Assert.assertArrayEquals;
import static code.srjn.test.Assert.assertEquals;
import static code.srjn.test.Assert.assertFalse;
import static code.srjn.test.Assert.assertThrows;
import static code.srjn.test.Assert.assertTrue;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import code.srjn.filesecure4.cli.Cli;
import code.srjn.filesecure4.cli.CliException;
import code.srjn.filesecure4.cli.Options;
import code.srjn.filesecure4.cli.Progress;
import code.srjn.test.TestFiles;

/** The v4 command line and menu, run in temporary folders with a scripted terminal. */
public class CliTest {

    static final int FAST = 1000; // PBKDF2 iterations, so tests run fast
    static final long MTIME = 1_600_000_000_000L;

    interface Body {
        void run(Path dir) throws Exception;
    }

    static void inTemp(Body body) throws Exception {
        Path dir = TestFiles.tempDir("cli");
        try {
            body.run(dir);
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    static final class Run {
        final int code;
        final String output;
        final int unanswered;

        Run(int code, String output, int unanswered) {
            this.code = code;
            this.output = output;
            this.unanswered = unanswered;
        }

        @Override
        public String toString() {
            return "exit " + code + ":\n" + output;
        }
    }

    /** Runs one command line with the given answers to its prompts. */
    static Run run(Path root, List<String> answers, String... args) {
        ScriptedTerminal t = new ScriptedTerminal(answers.toArray(new String[0]));
        int code = new Cli(root, t).kdfIterations(FAST).run(args);
        return new Run(code, t.output(), t.unanswered());
    }

    static List<String> answers(String... a) {
        return Arrays.asList(a);
    }

    static void write(Path root, String rel, byte[] data) throws IOException {
        Path p = root.resolve(rel);
        Files.createDirectories(p.getParent());
        Files.write(p, data);
        Files.setLastModifiedTime(p, FileTime.fromMillis(MTIME));
    }

    /** Every file outside secure/, by '/'-separated relative path. */
    static Map<String, byte[]> plainFiles(Path root) throws IOException {
        Map<String, byte[]> m = new TreeMap<>();
        try (Stream<Path> s = Files.walk(root)) {
            for (Path p : s.collect(Collectors.toList())) {
                if (Files.isRegularFile(p) && !p.startsWith(root.resolve("secure"))) {
                    m.put(root.relativize(p).toString().replace('\\', '/'), Files.readAllBytes(p));
                }
            }
        }
        return m;
    }

    static List<String> lockerNames(Path root) throws IOException {
        List<String> names = new ArrayList<>();
        Path dir = root.resolve("secure");
        if (Files.isDirectory(dir)) {
            try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir)) {
                for (Path p : ds) {
                    names.add(p.getFileName().toString());
                }
            }
        }
        Collections.sort(names);
        return names;
    }

    static int countFs4(Path root) throws IOException {
        int n = 0;
        for (String s : lockerNames(root)) {
            if (s.matches("[0-9a-f]{32}\\.fs4")) {
                n++;
            }
        }
        return n;
    }

    /** A small tree of files: nested, unicode, empty, 1 MiB + 1, and text that compresses. */
    static Map<String, byte[]> fixture(Path root) throws IOException {
        Map<String, byte[]> m = new TreeMap<>();
        m.put("a.txt", "hello".getBytes(StandardCharsets.UTF_8));
        m.put("empty.dat", new byte[0]);
        m.put("docs/Ünïcødé ✓ name.txt", "unicode".getBytes(StandardCharsets.UTF_8));
        m.put("docs/deep/er/big.bin", TestFiles.randomBytes((1 << 20) + 1, 7));
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 20000; i++) {
            sb.append("line ").append(i % 10).append('\n');
        }
        m.put("logs/app.log", sb.toString().getBytes(StandardCharsets.UTF_8));
        for (Map.Entry<String, byte[]> e : m.entrySet()) {
            write(root, e.getKey(), e.getValue());
        }
        return m;
    }

    static void assertSameFiles(Map<String, byte[]> expected, Map<String, byte[]> actual) {
        assertEquals(expected.keySet(), actual.keySet(), "file names");
        for (String k : expected.keySet()) {
            assertArrayEquals(expected.get(k), actual.get(k), "content of " + k);
        }
    }

    // ------------------------------------------------------------------ options

    public void testOptionsParse() throws Exception {
        Options o = Options.parse("lock", "a", "b/c", "--jobs", "4", "--compress", "--dry-run");
        assertEquals("lock", o.command, "command");
        assertEquals(Arrays.asList("a", "b/c"), o.paths, "paths");
        assertEquals(4, o.jobs, "jobs");
        assertTrue(o.compress && o.dryRun && !o.all, "flags");
        o = Options.parse("unlock", "--all", "--keep", "--jobs=2");
        assertTrue(o.all && o.keep, "unlock flags");
        assertEquals(2, o.jobs, "--jobs=2");
        assertEquals(null, Options.parse().command, "no command: menu");
        assertEquals(3, Options.parse("-j", "3").jobs, "menu with -j");
        assertEquals("help", Options.parse("--help").command, "help");
        assertEquals("version", Options.parse("--version").command, "--version");
        assertEquals("version", Options.parse("-V").command, "-V");
        assertEquals("version", Options.parse("version").command, "version command");
        assertEquals(Arrays.asList("--weird"), Options.parse("lock", "--", "--weird").paths, "-- ends options");
        assertEquals(1, Options.parse("list").jobs, "default jobs");
        assertEquals(Arrays.asList("/a b", "c"), Options.parse("unlock", "--path", "/a b", "--path=c").paths, "--path");
        assertTrue(Options.parse("list", "--all", "--path", "/a").all, "list --all below a path");
    }

    public void testOptionsRejectBadInput() {
        String[][] bad = { { "frobnicate" }, { "lock" }, { "unlock" }, { "lock", "--all", "x" },
                { "lock", "--keep", "--all" }, { "unlock", "--all", "--compress" }, { "passwd", "--all" },
                { "lock", "--all", "--jobs" }, { "lock", "--all", "--jobs", "0" }, { "lock", "--all", "--jobs", "x" },
                { "lock", "--all", "--jobs", "65" }, { "lock", "--all", "--nope" }, { "passwd", "x" },
                { "lock", "--all=1" }, { "a.txt" }, { "list", "--path" }, { "unlock", "--path=" },
                { "unlock", "--path", "" }, { "unlock", "--all", "--path", "/a" }, { "lock", "--path", "/a" },
                { "migrate", "--path", "/a" }, { "--path", "/a" } };
        for (String[] args : bad) {
            CliException e = assertThrows(CliException.class, () -> Options.parse(args), Arrays.toString(args));
            assertEquals(CliException.USAGE, e.exitCode(), "usage exit code for " + Arrays.toString(args));
        }
    }

    public void testUsageErrorExitCode() throws Exception {
        inTemp(dir -> {
            Run r = run(dir, answers(), "lock");
            assertEquals(2, r.code, "exit code");
            assertTrue(r.output.contains("--all"), r.toString());
            Run h = run(dir, answers(), "help");
            assertEquals(0, h.code, "help");
            assertTrue(h.output.contains("secure unlock"), h.toString());
            Run v = run(dir, answers(), "--version");
            assertEquals(0, v.code, "version");
            assertTrue(v.output.startsWith("FileSecure "), v.toString());
            assertTrue(Files.notExists(dir.resolve("secure")), "--version touches nothing");
        });
    }

    // ------------------------------------------------------------------ lock / list / unlock

    public void testLockListUnlockRoundTrip() throws Exception {
        inTemp(dir -> {
            Map<String, byte[]> files = fixture(dir);
            write(dir, "secure.jar", new byte[] { 1, 2, 3 }); // the tool itself is never locked by --all

            Run lock = run(dir, answers("pw", "pw"), "lock", "--all");
            assertEquals(0, lock.code, lock.toString());
            assertEquals(0, lock.unanswered, "asked for the new password twice");
            assertTrue(lock.output.contains("Locked 5 files"), lock.toString());
            assertEquals(Collections.singleton("secure.jar"), plainFiles(dir).keySet(), "originals gone");
            assertEquals(5, countFs4(dir), "one .fs4 per file");
            assertTrue(lockerNames(dir).contains("locker.fs4"), "locker header");
            for (String n : lockerNames(dir)) {
                assertFalse(n.endsWith(".part"), "no .part left: " + n);
            }
            // names leak nothing
            for (Path p : Files.newDirectoryStream(dir.resolve("secure"))) {
                String content = new String(Files.readAllBytes(p), StandardCharsets.ISO_8859_1);
                assertFalse(content.contains("hello") || content.contains("app.log"), "plaintext in " + p);
            }

            Run list = run(dir, answers("pw"), "list", "--all");
            assertEquals(0, list.code, list.toString());
            for (String k : files.keySet()) {
                assertTrue(list.output.contains(k), "listed: " + k + "\n" + list);
            }
            assertTrue(list.output.contains("5 files"), list.toString());

            Run unlock = run(dir, answers("pw"), "unlock", "--all");
            assertEquals(0, unlock.code, unlock.toString());
            Map<String, byte[]> after = plainFiles(dir);
            after.remove("secure.jar");
            assertSameFiles(files, after);
            for (String k : files.keySet()) {
                assertEquals(MTIME, Files.getLastModifiedTime(dir.resolve(k)).toMillis(), "mtime of " + k);
            }
            assertEquals(Collections.singletonList("locker.fs4"), lockerNames(dir), "locker emptied");
        });
    }

    /** More files than one flush batch holds (256), one at a time and with 4 jobs. */
    public void testManySmallFilesAcrossBatches() throws Exception {
        for (String jobs : new String[] { "1", "4" }) {
            inTemp(dir -> {
                Map<String, byte[]> files = new TreeMap<>();
                for (int i = 0; i < 600; i++) {
                    files.put("d" + (i % 7) + "/f" + i + ".bin", TestFiles.randomBytes(1 + i * 13, i));
                }
                for (Map.Entry<String, byte[]> e : files.entrySet()) {
                    write(dir, e.getKey(), e.getValue());
                }

                Run lock = run(dir, answers("pw", "pw"), "lock", "--all", "--jobs", jobs);
                assertEquals(0, lock.code, lock.toString());
                assertTrue(lock.output.contains("Locked 600 files"), lock.toString());
                assertTrue(plainFiles(dir).isEmpty(), "originals gone (jobs " + jobs + ")");
                assertEquals(600, countFs4(dir), "one .fs4 per file");
                for (String n : lockerNames(dir)) {
                    assertFalse(n.endsWith(".part"), "no .part left: " + n);
                }

                Run unlock = run(dir, answers("pw"), "unlock", "--all", "--jobs", jobs);
                assertEquals(0, unlock.code, unlock.toString());
                assertTrue(unlock.output.contains("Unlocked 600 files"), unlock.toString());
                assertSameFiles(files, plainFiles(dir));
                assertEquals(Collections.singletonList("locker.fs4"), lockerNames(dir), "locker emptied");
            });
        }
    }

    public void testLockAddsToExistingLockerWithSamePassword() throws Exception {
        inTemp(dir -> {
            write(dir, "one.txt", "1".getBytes(StandardCharsets.UTF_8));
            assertEquals(0, run(dir, answers("pw", "pw"), "lock", "one.txt").code, "first lock");
            write(dir, "two.txt", "2".getBytes(StandardCharsets.UTF_8));
            Run wrong = run(dir, answers("nope"), "lock", "two.txt");
            assertEquals(3, wrong.code, wrong.toString());
            assertTrue(Files.exists(dir.resolve("two.txt")), "untouched after a wrong password");
            Run second = run(dir, answers("pw"), "lock", "two.txt");
            assertEquals(0, second.code, second.toString());
            assertEquals(0, second.unanswered, "asked once (existing locker)");
            assertEquals(2, countFs4(dir), "two files");
        });
    }

    public void testUnlockSelectedPathsAndFolders() throws Exception {
        inTemp(dir -> {
            Map<String, byte[]> files = fixture(dir);
            assertEquals(0, run(dir, answers("pw", "pw"), "lock", "--all").code, "lock");
            Run r = run(dir, answers("pw"), "unlock", "docs", "a.txt", "nothing/here");
            assertEquals(1, r.code, "1 because one selector matched nothing\n" + r);
            assertTrue(r.output.contains("Not in the locker: nothing/here"), r.toString());
            assertEquals(new java.util.TreeSet<>(Arrays.asList("a.txt", "docs/deep/er/big.bin", "docs/Ünïcødé ✓ name.txt")),
                    plainFiles(dir).keySet(), "restored only the selection");
            assertArrayEquals(files.get("docs/deep/er/big.bin"), Files.readAllBytes(dir.resolve("docs/deep/er/big.bin")),
                    "big file");
            assertEquals(2, countFs4(dir), "the rest stays locked");
        });
    }

    public void testListShowsOneLevel() throws Exception {
        inTemp(dir -> {
            fixture(dir);
            write(dir, "docs2/x.txt", new byte[] { 1 });
            assertEquals(0, run(dir, answers("pw", "pw"), "lock", "--all").code, "lock");
            for (String[] args : new String[][] { { "list" }, { "list", "--path", "/" } }) {
                Run top = run(dir, answers("pw"), args);
                assertEquals(0, top.code, top.toString());
                assertTrue(top.output.matches("(?s).* 2 files +docs/\\R.* 1 file +docs2/\\R.* 1 file +logs/\\R.*  a\\.txt\\R.*"),
                        top.toString());
                assertFalse(top.output.contains("big.bin") || top.output.contains("app.log"), top.toString());
                assertTrue(top.output.contains("6 files, "), "total counts everything below\n" + top);
            }
            for (String p : new String[] { "/docs", "docs/", dir.resolve("docs").toString() }) {
                Run docs = run(dir, answers("pw"), "list", "--path", p);
                assertEquals(0, docs.code, docs.toString());
                assertTrue(docs.output.matches("(?s).* 1 file +docs/deep/\\R.*docs/Ünïcødé ✓ name\\.txt\\R.*2 files, .*"),
                        docs.toString());
                assertFalse(docs.output.contains("docs2") || docs.output.contains("big.bin"), docs.toString());
            }
            Run all = run(dir, answers("pw"), "list", "--all", "--path", "/docs");
            assertTrue(all.output.contains("docs/deep/er/big.bin") && !all.output.contains("a.txt"), all.toString());
            Run file = run(dir, answers("pw"), "list", "--path", "/logs/app.log");
            assertTrue(file.output.contains("  logs/app.log") && file.output.contains("1 file, "), file.toString());
            Run none = run(dir, answers("pw"), "list", "--path", "/doc");
            assertEquals(1, none.code, "part of a name matches nothing\n" + none);
            assertTrue(none.output.contains("Not in the locker: /doc"), none.toString());
            assertEquals(2, run(dir, answers("pw"), "list", "--path", "/../x").code, "outside the locker");
        });
    }

    public void testUnlockPath() throws Exception {
        inTemp(dir -> {
            fixture(dir);
            write(dir, "docs2/x.txt", new byte[] { 1 });
            assertEquals(0, run(dir, answers("pw", "pw"), "lock", "--all").code, "lock");
            assertEquals(1, run(dir, answers("pw"), "unlock", "--path", "/doc").code, "part of a name");
            assertEquals(0, plainFiles(dir).size(), "nothing restored");
            Run r = run(dir, answers("pw"), "unlock", "--path", "/docs", "--path", "/a.txt");
            assertEquals(0, r.code, r.toString());
            assertEquals(new java.util.TreeSet<>(Arrays.asList("a.txt", "docs/deep/er/big.bin", "docs/Ünïcødé ✓ name.txt")),
                    plainFiles(dir).keySet(), "the folder with its subfolders, and the file");
            assertEquals(3, countFs4(dir), "the rest stays locked");
        });
    }

    public void testUnlockKeepThenUnlockAgain() throws Exception {
        inTemp(dir -> {
            Map<String, byte[]> files = fixture(dir);
            assertEquals(0, run(dir, answers("pw", "pw"), "lock", "--all").code, "lock");
            Run keep = run(dir, answers("pw"), "unlock", "--all", "--keep");
            assertEquals(0, keep.code, keep.toString());
            assertSameFiles(files, plainFiles(dir));
            assertEquals(5, countFs4(dir), "encrypted copies kept");

            // the files are already there and identical: unlocking again just removes the encrypted copies
            Run again = run(dir, answers("pw"), "unlock", "--all");
            assertEquals(0, again.code, again.toString());
            assertTrue(again.output.contains("already there"), again.toString());
            assertEquals(0, countFs4(dir), "encrypted copies removed");
            assertSameFiles(files, plainFiles(dir));
        });
    }

    public void testUnlockNeverOverwritesADifferentFile() throws Exception {
        inTemp(dir -> {
            write(dir, "a.txt", "original".getBytes(StandardCharsets.UTF_8));
            assertEquals(0, run(dir, answers("pw", "pw"), "lock", "a.txt").code, "lock");
            write(dir, "a.txt", "new and different".getBytes(StandardCharsets.UTF_8));
            Run r = run(dir, answers("pw"), "unlock", "--all");
            assertEquals(1, r.code, r.toString());
            assertTrue(r.output.contains("not overwritten"), r.toString());
            assertEquals("new and different", new String(Files.readAllBytes(dir.resolve("a.txt")),
                    StandardCharsets.UTF_8), "kept");
            assertEquals(1, countFs4(dir), "encrypted copy kept");
            // and locking the new file is refused while the old one is in the locker
            Run lock = run(dir, answers("pw"), "lock", "a.txt");
            assertEquals(1, lock.code, lock.toString());
            assertTrue(lock.output.contains("already in the locker"), lock.toString());
            assertTrue(Files.exists(dir.resolve("a.txt")), "not deleted");
            assertEquals(1, countFs4(dir), "no second copy");
        });
    }

    public void testWrongPasswordChangesNothing() throws Exception {
        inTemp(dir -> {
            fixture(dir);
            assertEquals(0, run(dir, answers("pw", "pw"), "lock", "--all").code, "lock");
            List<String> before = lockerNames(dir);
            for (String cmd : new String[] { "unlock", "list" }) {
                Run r = cmd.equals("unlock") ? run(dir, answers("PW"), cmd, "--all") : run(dir, answers("PW"), cmd);
                assertEquals(3, r.code, r.toString());
                assertTrue(r.output.contains("Wrong password"), r.toString());
            }
            assertEquals(before, lockerNames(dir), "locker unchanged");
            assertTrue(plainFiles(dir).isEmpty(), "nothing restored");
            Run empty = run(dir, answers(""), "list");
            assertEquals(2, empty.code, empty.toString());
            Run eof = run(dir, answers(), "list");
            assertEquals(2, eof.code, eof.toString());
        });
    }

    public void testNewPasswordMustMatchAndNotBeEmpty() throws Exception {
        inTemp(dir -> {
            write(dir, "a.txt", new byte[] { 1 });
            Run mismatch = run(dir, answers("pw", "pW"), "lock", "--all");
            assertEquals(2, mismatch.code, mismatch.toString());
            Run empty = run(dir, answers("", ""), "lock", "--all");
            assertEquals(2, empty.code, empty.toString());
            assertFalse(Files.exists(dir.resolve("secure/locker.fs4")), "no locker created");
            assertTrue(Files.exists(dir.resolve("a.txt")), "file untouched");
        });
    }

    public void testPasswd() throws Exception {
        inTemp(dir -> {
            Map<String, byte[]> files = fixture(dir);
            assertEquals(0, run(dir, answers("old", "old"), "lock", "--all").code, "lock");
            Map<String, byte[]> encrypted = new TreeMap<>();
            for (String n : lockerNames(dir)) {
                if (!n.equals("locker.fs4")) {
                    encrypted.put(n, Files.readAllBytes(dir.resolve("secure").resolve(n)));
                }
            }
            assertEquals(3, run(dir, answers("wrong", "new", "new"), "passwd").code, "wrong old password");
            Run dry = run(dir, answers("old"), "passwd", "--dry-run");
            assertEquals(0, dry.code, dry.toString());
            assertEquals(0, run(dir, answers("old"), "list").code, "dry run kept the old password");
            Run ok = run(dir, answers("old", "new", "new"), "passwd");
            assertEquals(0, ok.code, ok.toString());
            assertEquals(3, run(dir, answers("old"), "list").code, "old password no longer works");
            for (Map.Entry<String, byte[]> e : encrypted.entrySet()) {
                assertArrayEquals(e.getValue(), Files.readAllBytes(dir.resolve("secure").resolve(e.getKey())),
                        "files not rewritten: " + e.getKey());
            }
            assertEquals(0, run(dir, answers("new"), "unlock", "--all").code, "unlock with the new password");
            assertSameFiles(files, plainFiles(dir));
        });
    }

    public void testPasswdNeedsALocker() throws Exception {
        inTemp(dir -> {
            Run r = run(dir, answers("a", "b", "b"), "passwd");
            assertEquals(2, r.code, r.toString());
            assertTrue(r.output.contains("no locker"), r.toString());
            assertFalse(Files.exists(dir.resolve("secure")), "nothing created");
        });
    }

    public void testDryRunChangesNothing() throws Exception {
        inTemp(dir -> {
            Map<String, byte[]> files = fixture(dir);
            Run dry = run(dir, answers(), "lock", "--all", "--dry-run");
            assertEquals(0, dry.code, dry.toString());
            assertTrue(dry.output.contains("would lock  logs/app.log"), dry.toString());
            assertFalse(Files.exists(dir.resolve("secure")), "no locker created, no password asked");
            assertSameFiles(files, plainFiles(dir));

            assertEquals(0, run(dir, answers("pw", "pw"), "lock", "--all").code, "lock");
            List<String> locker = lockerNames(dir);
            Run dryUnlock = run(dir, answers("pw"), "unlock", "--all", "--dry-run");
            assertEquals(0, dryUnlock.code, dryUnlock.toString());
            assertTrue(dryUnlock.output.contains("would unlock  a.txt"), dryUnlock.toString());
            assertEquals(locker, lockerNames(dir), "locker unchanged");
            assertTrue(plainFiles(dir).isEmpty(), "nothing restored");
        });
    }

    public void testParallelJobs() throws Exception {
        inTemp(dir -> {
            Map<String, byte[]> files = new TreeMap<>();
            for (int i = 0; i < 60; i++) {
                String rel = "d" + (i % 5) + "/f" + i + ".bin";
                byte[] data = TestFiles.randomBytes(i * 997 % 70000, i);
                files.put(rel, data);
                write(dir, rel, data);
            }
            Run lock = run(dir, answers("pw", "pw"), "lock", "--all", "--jobs", "4");
            assertEquals(0, lock.code, lock.toString());
            assertEquals(60, countFs4(dir), "all locked");
            assertTrue(plainFiles(dir).isEmpty(), "originals gone");
            Run unlock = run(dir, answers("pw"), "unlock", "--all", "--jobs", "4");
            assertEquals(0, unlock.code, unlock.toString());
            assertSameFiles(files, plainFiles(dir));
            assertEquals(0, countFs4(dir), "locker emptied");
        });
    }

    public void testCompress() throws Exception {
        inTemp(dir -> {
            Map<String, byte[]> files = fixture(dir);
            write(dir, "photo.jpg", files.get("logs/app.log")); // compressible, but a skipped type
            files.put("photo.jpg", files.get("logs/app.log"));
            Run lock = run(dir, answers("pw", "pw"), "lock", "--all", "--compress");
            assertEquals(0, lock.code, lock.toString());
            assertTrue(lock.output.contains("Locked      logs/app.log (compressed)"), lock.toString());
            assertFalse(lock.output.contains("photo.jpg (compressed)"), "skipped type not compressed");
            assertFalse(lock.output.contains("big.bin (compressed)"), "random data not compressed");
            long total = 0;
            for (String n : lockerNames(dir)) {
                total += Files.size(dir.resolve("secure").resolve(n));
            }
            assertTrue(total < (1 << 20) + 200_000, "compression saved space: " + total);
            Run list = run(dir, answers("pw"), "list", "--path", "/logs");
            assertTrue(list.output.matches("(?s).* z  logs/app\\.log.*"), list.toString());
            assertEquals(0, run(dir, answers("pw"), "unlock", "--all").code, "unlock");
            assertSameFiles(files, plainFiles(dir));
        });
    }

    public void testLockPathsMustBeInsideTheFolder() throws Exception {
        inTemp(dir -> {
            Path root = dir.resolve("root");
            write(root, "a.txt", new byte[] { 1 });
            write(dir, "outside.txt", new byte[] { 2 });
            assertEquals(2, run(root, answers("pw", "pw"), "lock", "../outside.txt").code, "outside");
            assertEquals(2, run(root, answers("pw", "pw"), "lock", "missing.txt").code, "missing");
            assertEquals(0, run(root, answers("pw", "pw"), "lock", "a.txt").code, "lock");
            Run inLocker = run(root, answers("pw"), "lock", "secure/locker.fs4");
            assertEquals(2, inLocker.code, inLocker.toString());
            assertTrue(Files.exists(dir.resolve("outside.txt")), "outside untouched");
        });
    }

    // ------------------------------------------------------------------ crash safety

    public void testStalePartFilesAreCleanedUp() throws Exception {
        inTemp(dir -> {
            Map<String, byte[]> files = fixture(dir);
            assertEquals(0, run(dir, answers("pw", "pw"), "lock", "a.txt").code, "make a locker");
            files.remove("a.txt");
            // what an interrupted lock and an interrupted unlock leave behind
            Files.write(dir.resolve("secure/0123456789abcdef0123456789abcdef.fs4.part"), new byte[100]);
            Files.write(dir.resolve("docs/half.txt.fs4.part"), new byte[] { 9, 9 });
            Run lock = run(dir, answers("pw"), "lock", "--all");
            assertEquals(0, lock.code, lock.toString());
            assertTrue(lock.output.contains("interrupted"), lock.toString());
            assertFalse(Files.exists(dir.resolve("docs/half.txt.fs4.part")), "stale restore removed, not locked");
            assertEquals(5, countFs4(dir), "5 files locked, the .part ones not among them");
            for (String n : lockerNames(dir)) {
                assertFalse(n.endsWith(".part"), "stale part removed: " + n);
            }
            Files.write(dir.resolve("secure/fedcba9876543210fedcba9876543210.fs4.part"), new byte[100]);
            Run unlock = run(dir, answers("pw"), "unlock", "--all");
            assertEquals(0, unlock.code, unlock.toString());
            assertEquals(Collections.singletonList("locker.fs4"), lockerNames(dir), "unlock cleaned up too");
        });
    }

    public void testInterruptedLockIsCompletedNotDuplicated() throws Exception {
        inTemp(dir -> {
            byte[] data = TestFiles.randomBytes(5000, 3);
            write(dir, "a.bin", data);
            assertEquals(0, run(dir, answers("pw", "pw"), "lock", "a.bin").code, "lock");
            // a crash after the rename but before the original was deleted leaves both
            write(dir, "a.bin", data);
            Run again = run(dir, answers("pw"), "lock", "--all");
            assertEquals(0, again.code, again.toString());
            assertTrue(again.output.contains("already in the locker"), again.toString());
            assertFalse(Files.exists(dir.resolve("a.bin")), "original removed");
            assertEquals(1, countFs4(dir), "no duplicate");
        });
    }

    public void testFileWithNoLockerIsRecognisedAsEmpty() throws Exception {
        inTemp(dir -> {
            // an interrupted creation leaves only locker.fs4.part
            Files.createDirectories(dir.resolve("secure"));
            Files.write(dir.resolve("secure/locker.fs4.part"), new byte[10]);
            write(dir, "a.txt", new byte[] { 1 });
            Run r = run(dir, answers("pw", "pw"), "lock", "--all");
            assertEquals(0, r.code, r.toString());
            assertTrue(Files.exists(dir.resolve("secure/locker.fs4")), "locker created");
            assertFalse(Files.exists(dir.resolve("secure/locker.fs4.part")), "part removed");
        });
    }

    public void testDamagedFileIsReportedAndKept() throws Exception {
        inTemp(dir -> {
            fixture(dir);
            assertEquals(0, run(dir, answers("pw", "pw"), "lock", "--all").code, "lock");
            Path victim = null;
            for (String n : lockerNames(dir)) {
                if (!n.equals("locker.fs4")) {
                    victim = dir.resolve("secure").resolve(n);
                    break;
                }
            }
            try (RandomAccessFile f = new RandomAccessFile(victim.toFile(), "rw")) {
                f.seek(40);
                int b = f.read();
                f.seek(40);
                f.write(b ^ 1);
            }
            Run list = run(dir, answers("pw"), "list");
            assertEquals(1, list.code, list.toString());
            assertTrue(list.output.contains("can't read"), list.toString());
            assertTrue(list.output.contains("4 files"), list.toString());
            Run unlock = run(dir, answers("pw"), "unlock", "--all");
            assertEquals(1, unlock.code, unlock.toString());
            assertEquals(4, plainFiles(dir).size(), "the others restored");
            assertTrue(Files.exists(victim), "damaged file left untouched");
        });
    }

    public void testOldAndUnknownLockersAreNotTouched() throws Exception {
        inTemp(dir -> {
            write(dir, "a.txt", new byte[] { 1 });
            write(dir, "records.ser", new byte[] { 1, 2, 3 }); // an old locker we can't read
            write(dir, "secure/123.encrypt", new byte[] { 4 });
            for (String[] args : new String[][] { { "lock", "--all" }, { "unlock", "--all" }, { "list" },
                    { "passwd" }, { "migrate" } }) {
                Run r = run(dir, answers("pw", "pw", "pw"), args);
                assertEquals(2, r.code, Arrays.toString(args) + " " + r);
                assertEquals(3, r.unanswered, "no password asked for " + Arrays.toString(args));
            }
            assertEquals(Arrays.asList("123.encrypt"), lockerNames(dir), "old locker untouched");
            assertArrayEquals(new byte[] { 1, 2, 3 }, Files.readAllBytes(dir.resolve("records.ser")), "records untouched");
            assertTrue(Files.exists(dir.resolve("a.txt")), "file untouched");

            Files.delete(dir.resolve("records.ser"));
            Run unknown = run(dir, answers("pw", "pw"), "lock", "--all");
            assertEquals(2, unknown.code, unknown.toString());
            assertTrue(unknown.output.contains("doesn't recognise"), unknown.toString());
            assertEquals(Arrays.asList("123.encrypt"), lockerNames(dir), "unknown locker untouched");
        });
    }

    // ------------------------------------------------------------------ menu

    public void testMenu() throws Exception {
        inTemp(dir -> {
            Map<String, byte[]> files = fixture(dir);
            List<String> script = answers(
                    "abc", // invalid: menu again
                    "1", "99", "0", "pw", "pw", // lock all (after one bad pick)
                    "4", "pw", "/docs", "/nope", "", // list the top, a folder, a wrong name, back
                    "2", "pw", "1", // unlock the first (a.txt), keep the copy
                    "3", "pw", "0", // unlock all
                    "6");
            ScriptedTerminal t = new ScriptedTerminal(script.toArray(new String[0]));
            int code = new Cli(dir, t).kdfIterations(FAST).run();
            String out = t.output();
            assertEquals(0, code, out);
            assertEquals(0, t.unanswered(), "every answer used\n" + out);
            assertTrue(out.contains("Please type a number from 1 to 6"), out);
            assertTrue(out.contains("Please type numbers from 1 to 5"), out);
            assertTrue(out.contains("Locked 5 files"), out);
            assertTrue(out.contains("5 files, "), out);
            assertTrue(out.contains("docs/deep/\n"), out);
            assertTrue(out.contains("Not in the locker: /nope"), out);
            assertTrue(out.contains("(it was already there)"), out);
            assertSameFiles(files, plainFiles(dir));
            assertEquals(Collections.singletonList("locker.fs4"), lockerNames(dir), "locker emptied");
        });
    }

    public void testMenuUnlocksAFolder() throws Exception {
        inTemp(dir -> {
            fixture(dir);
            assertEquals(0, run(dir, answers("pw", "pw"), "lock", "--all").code, "lock");
            ScriptedTerminal t = new ScriptedTerminal("3", "pw", "/doc", "/docs/deep", "6");
            assertEquals(0, new Cli(dir, t).kdfIterations(FAST).run(), t.output());
            assertEquals(0, t.unanswered(), t.output());
            assertTrue(t.output().contains("No file or folder in the list is called /doc."), t.output());
            assertEquals(Collections.singleton("docs/deep/er/big.bin"), plainFiles(dir).keySet(), "only that folder");
            assertEquals(4, countFs4(dir), "the rest stays locked");
        });
    }

    public void testMenuEndsAtEndOfInput() throws Exception {
        inTemp(dir -> {
            ScriptedTerminal t = new ScriptedTerminal("5");
            int code = new Cli(dir, t).kdfIterations(FAST).run();
            assertEquals(0, code, t.output());
            assertTrue(t.output().contains("no locker"), t.output());
        });
    }

    public void testParsePick() {
        assertEquals(Arrays.asList(0, 2, 3, 4), Cli.parsePick("1 3-5", 5), "list and range");
        assertEquals(Arrays.asList(0, 1, 2), Cli.parsePick("0", 3), "all");
        assertEquals(Arrays.asList(1), Cli.parsePick(" 2,2 ", 3), "dedupe");
        assertEquals(Collections.<Integer>emptyList(), Cli.parsePick("-1", 3), "back");
        assertEquals(Collections.<Integer>emptyList(), Cli.parsePick("", 3), "back on empty");
        assertEquals(null, Cli.parsePick("4", 3), "too big");
        assertEquals(null, Cli.parsePick("x", 3), "not a number");
        assertEquals(null, Cli.parsePick("3-1", 3), "backwards range");
    }

    // ------------------------------------------------------------------ progress

    public void testProgressLine() {
        assertEquals("0 B", Progress.size(0), "0");
        assertEquals("999 B", Progress.size(999), "999");
        assertEquals("1.5 KB", Progress.size(1500), "KB");
        assertEquals("3.4 GB", Progress.size(3_400_000_000L), "GB");
        assertEquals("1.0 MB", Progress.size(999_999), "rounds up a unit");
        assertEquals("0:07", Progress.duration(7.2), "seconds");
        assertEquals("1:02:03", Progress.duration(3723), "hours");
        assertEquals("12/400 files  1.0 GB of 3.0 GB  50.0 MB/s  0:40 left",
                Progress.line(12, 400, 1_000_000_000L, 3_000_000_000L, 20), "line");
        assertEquals("400/400 files  3.0 GB of 3.0 GB  50.0 MB/s",
                Progress.line(400, 400, 3_000_000_000L, 3_000_000_000L, 60), "done: no time left");
    }

    // ------------------------------------------------------------------ the real program, no console

    public void testMainReadsPasswordFromStdin() throws Exception {
        inTemp(dir -> {
            byte[] data = TestFiles.randomBytes(100_000, 11);
            write(dir, "sub/file.bin", data);
            V4Process.Result lock = V4Process.run(dir, "secret\nsecret\n", "lock", "--all");
            assertEquals(0, lock.exitCode, lock.output);
            assertFalse(Files.exists(dir.resolve("sub/file.bin")), "locked\n" + lock.output);
            V4Process.Result wrong = V4Process.run(dir, "nope\n", "list");
            assertEquals(3, wrong.exitCode, wrong.output);
            V4Process.Result unlock = V4Process.run(dir, "secret\n", "unlock", "--all");
            assertEquals(0, unlock.exitCode, unlock.output);
            assertArrayEquals(data, Files.readAllBytes(dir.resolve("sub/file.bin")), "restored");
        });
    }
}
