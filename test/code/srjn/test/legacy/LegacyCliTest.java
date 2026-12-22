package code.srjn.test.legacy;

import static code.srjn.test.Assert.assertArrayEquals;
import static code.srjn.test.Assert.assertEquals;
import static code.srjn.test.Assert.assertFalse;
import static code.srjn.test.Assert.assertTrue;

import code.srjn.filesecure4.cli.Cli;
import code.srjn.filesecure4.legacy.LegacyLockers;
import code.srjn.filesecure4.legacy.LegacyReader;
import code.srjn.filesecure4.legacy.LegacyRecord;
import code.srjn.filesecure4.legacy.LegacyVersion;
import code.srjn.test.TestFiles;
import code.srjn.test.v4.ScriptedTerminal;

import java.io.File;
import java.io.ObjectOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * {@code secure unlock} and {@code secure migrate} on old lockers: made by the release jars where the
 * format matters, and written with the v2 Record class for odd states (duplicates, missing files, crashes).
 */
public class LegacyCliTest {

    private static final int MIB = 1024 * 1024;

    private interface Body {
        void run(Path tmp, Path dir) throws Exception;
    }

    /** Runs with a scratch folder and a locker folder in it. */
    private static void inTemp(Body body) throws Exception {
        Path tmp = TestFiles.tempDir("legacycli");
        try {
            body.run(tmp, Files.createDirectories(tmp.resolve("locker")));
        } finally {
            TestFiles.deleteRecursively(tmp);
        }
    }

    /** Runs a command that must exit with {@code code} and use up every answer; returns its output. */
    private static String run(int code, Path dir, String[] answers, String... args) {
        ScriptedTerminal t = new ScriptedTerminal(answers);
        int got = new Cli(dir, t).kdfIterations(1000).run(args);
        assertEquals(code, got, Arrays.toString(args) + " exit code; output:\n" + t.output());
        assertEquals(0, t.unanswered(), Arrays.toString(args) + " unused answers; output:\n" + t.output());
        return t.output();
    }

    private static String[] a(String... answers) {
        return answers;
    }

    private static void contains(String output, String text) {
        assertTrue(output.contains(text), "expected '" + text + "' in:\n" + output);
    }

    private static void create(Path dir, Map<String, byte[]> files) throws Exception {
        for (Map.Entry<String, byte[]> e : files.entrySet()) {
            Path p = dir.resolve(e.getKey());
            Files.createDirectories(p.getParent());
            Files.write(p, e.getValue());
        }
    }

    /** Every file outside secure/ except the record lists. */
    private static Map<String, byte[]> plain(Path dir) throws Exception {
        Map<String, byte[]> m = new TreeMap<>();
        for (Map.Entry<String, byte[]> e : snapshot(dir).entrySet()) {
            if (!e.getKey().startsWith("secure/") && !e.getKey().startsWith("records.ser")) {
                m.put(e.getKey(), e.getValue());
            }
        }
        return m;
    }

    private static Map<String, byte[]> snapshot(Path dir) throws Exception {
        Map<String, byte[]> m = new TreeMap<>();
        try (Stream<Path> s = Files.walk(dir)) {
            for (Path p : s.collect(Collectors.toList())) {
                if (Files.isRegularFile(p)) {
                    m.put(dir.relativize(p).toString().replace('\\', '/'), Files.readAllBytes(p));
                }
            }
        }
        return m;
    }

    private static void same(Map<String, byte[]> expected, Map<String, byte[]> actual, String message) {
        assertEquals(expected.keySet().toString(), actual.keySet().toString(), message);
        for (String k : expected.keySet()) {
            assertArrayEquals(expected.get(k), actual.get(k), message + ": " + k);
        }
    }

    private static long count(Path dir, String suffix) throws Exception {
        return snapshot(dir).keySet().stream().filter(n -> n.startsWith("secure/") && n.endsWith(suffix)).count();
    }

    private static void copyDir(Path from, Path to) throws Exception {
        create(Files.createDirectories(to), snapshot(from));
    }

    private static Map<String, byte[]> bigFixture() {
        Map<String, byte[]> files = new TreeMap<>();
        files.put("small.txt", TestFiles.randomBytes(3000, 1));
        files.put("empty.dat", new byte[0]);
        files.put("sub/nested/mid.bin", TestFiles.randomBytes(10 * MIB, 2));
        files.put("big.bin", TestFiles.randomBytes(12 * MIB + 321, 3));
        return files;
    }

    // ------------------------------------------------------------------ lockers made by the release jars

    public void testUnlockAndMigrateV1Release() throws Exception {
        unlockAndMigrate(ReleaseJars.V1_ZIP, LegacyVersion.V1);
    }

    public void testUnlockAndMigrateV2Release() throws Exception {
        unlockAndMigrate(ReleaseJars.V2_ZIP, LegacyVersion.V2);
    }

    private static void unlockAndMigrate(String zip, LegacyVersion version) throws Exception {
        inTemp((tmp, dir) -> {
            File jar = ReleaseJars.extractJar(zip, tmp);
            Map<String, byte[]> files = bigFixture();
            create(dir, files);
            ReleaseJars.lockAllV1V2(jar, dir.toFile());
            assertEquals(0, plain(dir).size(), "everything locked by the release");
            Path other = tmp.resolve("other");
            copyDir(dir, other);
            ReleaseJars.runDriver(jar, other.toFile(), "windows-paths", version.recordClassName());

            // unlock directly: --keep first, then for good
            String kept = run(0, dir, a(), "unlock", "--all", "--keep");
            contains(kept, "had no password");
            contains(kept, "secure migrate");
            same(files, plain(dir), "unlock --keep");
            assertEquals(4, count(dir, ".encrypt"), "encrypted copies kept");
            run(0, dir, a(), "unlock", "--all");
            same(files, plain(dir), "unlocked");
            assertEquals(0, count(dir, ".encrypt"), "encrypted copies removed");
            assertEquals(0, LegacyLockers.open(dir.toFile()).listRecords().size(), "no records left");

            // the emptied old locker doesn't stand in the way of a new one, and its record list isn't locked
            run(0, dir, a("pw", "pw"), "lock", "--all");
            assertEquals(4, count(dir, ".fs4") - 1, "only the four files were locked");
            assertTrue(Files.exists(dir.resolve("records.ser")), "the old record list is left alone");

            // migrate the copy, whose paths look like Windows made it, with two jobs
            String out = run(0, other, a("new", "new"), "migrate", "--jobs", "2");
            contains(out, "had no password");
            contains(out, "Migrated 4 files");
            assertEquals(0, plain(other).size(), "no plaintext on disk");
            assertEquals(0, count(other, ".encrypt"), "old files deleted");
            assertEquals(5, count(other, ".fs4"), "locker.fs4 and four files");
            assertFalse(Files.exists(other.resolve("records.ser")), "records.ser renamed");
            assertTrue(Files.exists(other.resolve("records.ser.migrated")), "records.ser.migrated");
            contains(run(0, other, a(), "migrate"), "nothing to migrate");
            run(0, other, a("new"), "unlock", "--all");
            same(files, plain(other), "migrated, then unlocked");
        });
    }

    public void testV3ReleaseSeveralKeys() throws Exception {
        inTemp((tmp, dir) -> {
            File jar = ReleaseJars.extractJar(ReleaseJars.V3_ZIP, tmp);
            Map<String, byte[]> first = new TreeMap<>();
            first.put("a.txt", TestFiles.randomBytes(5000, 1));
            first.put("sub/big.bin", TestFiles.randomBytes(11 * MIB + 3, 2));
            Map<String, byte[]> second = new TreeMap<>();
            second.put("b.bin", TestFiles.randomBytes(300 * 1024 + 1, 3));
            second.put("sub/e.dat", new byte[0]);
            create(dir, first);
            ReleaseJars.lockAllV3(jar, dir.toFile(), "ab");
            create(dir, second);
            ReleaseJars.lockAllV3(jar, dir.toFile(), "Zq9!");
            Map<String, byte[]> all = new TreeMap<>(first);
            all.putAll(second);
            Map<String, byte[]> before = snapshot(dir);

            // wrong keys change nothing, even when the first one was right
            contains(run(3, dir, a("nope"), "unlock", "--all"), "Wrong key");
            contains(run(3, dir, a("ab", "ab"), "migrate"), "Wrong key");
            run(2, dir, a("ab"), "unlock", "--all"); // end of input
            contains(run(2, dir, a(), "lock", "--all"), "secure migrate");
            contains(run(2, dir, a(), "list"), "secure migrate");
            run(0, dir, a(), "unlock", "--all", "--dry-run");
            contains(run(0, dir, a(), "migrate", "--dry-run"), "4 files");
            same(before, snapshot(dir), "nothing changed");

            Path other = tmp.resolve("other");
            copyDir(dir, other);

            // unlocking one file asks only for its key, and v3.1 still reads the rest
            run(1, dir, a("Zq9!"), "unlock", "b.bin", "no-such-file");
            assertEquals("[b.bin]", plain(dir).keySet().toString(), "one file restored");
            ReleaseJars.runDriver(jar, dir.toFile(), "windows-paths", LegacyVersion.V3.recordClassName());
            assertEquals(3, LegacyLockers.open(dir.toFile()).listRecords().size(), "three records left");
            run(0, dir, a("ab", "Zq9!"), "unlock", "--all");
            same(all, plain(dir), "all unlocked");

            // migrate, giving the keys in the other order
            String out = run(0, other, a("Zq9!", "ab", "new", "new"), "migrate");
            contains(out, "2 different keys");
            contains(out, "plain text: delete it");
            assertEquals(0, plain(other).size(), "no plaintext on disk");
            run(0, other, a("new"), "unlock", "--all");
            same(all, plain(other), "migrated, then unlocked");
        });
    }

    /** A migration cut off with one file done, one saved but its old copy not deleted yet, two not started. */
    public void testMigrationResumes() throws Exception {
        inTemp((tmp, dir) -> {
            File jar = ReleaseJars.extractJar(ReleaseJars.V3_ZIP, tmp);
            Map<String, byte[]> files = new TreeMap<>();
            for (int i = 0; i < 4; i++) {
                files.put("f" + i + ".bin", TestFiles.randomBytes(200_000 + i, i));
            }
            create(dir, files);
            ReleaseJars.lockAllV3(jar, dir.toFile(), "key");
            Path old = tmp.resolve("old");
            copyDir(dir, old);
            // two files fail (their encrypted copies can't be found), so take them away and put them back
            Map<String, String> enc = new TreeMap<>();
            for (LegacyRecord r : LegacyLockers.open(dir.toFile()).listRecords()) {
                enc.put(r.path(), "secure/" + r.encryptedName());
            }
            Files.delete(dir.resolve(enc.get("f2.bin")));
            Files.delete(dir.resolve(enc.get("f3.bin")));
            contains(run(1, dir, a("key", "new", "new"), "migrate"), "MISSING f2.bin");
            Files.move(dir.resolve("records.ser.migrated"), dir.resolve("records.ser"));
            for (String f : new String[] { "f1.bin", "f2.bin", "f3.bin" }) {
                Files.copy(old.resolve(enc.get(f)), dir.resolve(enc.get(f)));
            }
            Files.write(dir.resolve("secure/0123456789abcdef0123456789abcdef.fs4.part"), new byte[10]);

            Path copy = tmp.resolve("copy");
            copyDir(dir, copy);

            // half-way: no new files are locked, list says so, and unlock takes each file from where it is
            create(copy, java.util.Collections.singletonMap("new.txt", new byte[] { 1 }));
            contains(run(2, copy, a(), "lock", "--all"), "3 files are still in the old");
            Files.delete(copy.resolve("new.txt"));
            contains(run(0, copy, a("new"), "list"), "3 files are still in the old");
            run(0, copy, a("new", "key"), "unlock", "--all");
            same(files, plain(copy), "unlocked from both lockers");
            assertEquals(0, count(copy, ".encrypt"), "no old copies left");

            run(3, dir, a("key", "wrong"), "migrate");
            String out = run(0, dir, a("key", "new"), "migrate");
            contains(out, "f1.bin (it was already in the new locker)");
            contains(out, "Migrated 3 files");
            assertEquals(5, count(dir, ".fs4"), "no duplicates");
            assertEquals(0, count(dir, ".encrypt") + count(dir, ".part"), "nothing left over");
            assertTrue(Files.exists(dir.resolve("records.ser.migrated")), "finished");
            run(0, dir, a("new"), "unlock", "--all");
            same(files, plain(dir), "all four files");
        });
    }

    // ------------------------------------------------------------------ odd states, on hand-made v2 lockers

    private static byte[] text(String s) {
        return s.getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    /** A v2 locker of small files: path, content, path, content, ... */
    private static void v2Locker(Path dir, String... pathsAndContents) throws Exception {
        List<Object> records = new ArrayList<>();
        Files.createDirectories(dir.resolve("secure"));
        for (int i = 0; i < pathsAndContents.length; i += 2) {
            String name = (1000 + i / 2) + ".encrypt";
            Files.write(dir.resolve("secure").resolve(name),
                    text(new StringBuilder(pathsAndContents[i + 1]).reverse().toString()));
            Files.setLastModifiedTime(dir.resolve("secure").resolve(name),
                    java.nio.file.attribute.FileTime.fromMillis(1_500_000_000_000L + i * 1000L));
            records.add(new code.srjn.filesecure2.bean.Record("./" + pathsAndContents[i], name,
                    new code.srjn.filesecure2.secure.impl.RevertFileSecure()));
        }
        try (ObjectOutputStream out = new ObjectOutputStream(Files.newOutputStream(dir.resolve("records.ser")))) {
            out.writeObject(records);
        }
    }

    private static String read(Path p) throws Exception {
        return new String(Files.readAllBytes(p), java.nio.charset.StandardCharsets.UTF_8);
    }

    /** The old releases could lock two files under one path; neither may be lost. */
    public void testSamePathTwiceKeepsBoth() throws Exception {
        inTemp((tmp, dir) -> {
            v2Locker(dir, "a.txt", "older", "a.txt", "newer!");
            Path other = tmp.resolve("other");
            copyDir(dir, other);
            for (Path p : new Path[] { dir, other }) {
                for (int i = 0; i < 2; i++) { // copyDir doesn't keep times
                    Files.setLastModifiedTime(p.resolve("secure/" + (1000 + i) + ".encrypt"),
                            java.nio.file.attribute.FileTime.fromMillis(1_500_000_000_000L + i * 5000L));
                }
            }
            contains(run(1, dir, a(), "unlock", "--all"), "not overwritten");
            assertEquals("newer!", read(dir.resolve("a.txt")), "the newest is restored");
            Files.move(dir.resolve("a.txt"), dir.resolve("kept.txt"));
            run(0, dir, a(), "unlock", "--all");
            assertEquals("older", read(dir.resolve("a.txt")), "then the older one");

            contains(run(0, other, a("p", "p"), "migrate"), "Migrated 2 files");
            run(1, other, a("p"), "unlock", "--all");
            assertEquals("newer!", read(other.resolve("a.txt")), "the newest is restored");
            Files.delete(other.resolve("a.txt"));
            run(0, other, a("p"), "unlock", "--all");
            assertEquals("older", read(other.resolve("a.txt")), "then the older one");
        });
    }

    public void testUnlockNeverOverwritesAndFinishesACutOffRun() throws Exception {
        inTemp((tmp, dir) -> {
            v2Locker(dir, "clash.txt", "mine", "done.txt", "done", "lost.txt", "lost", "ok.txt", "fine");
            Files.write(dir.resolve("clash.txt"), text("something else"));
            // cut off after restoring done.txt, before records.ser was updated
            Files.write(dir.resolve("done.txt"), text("done"));
            Files.delete(dir.resolve("secure/1001.encrypt"));
            Files.delete(dir.resolve("secure/1002.encrypt"));
            String out = run(1, dir, a(), "unlock", "--all");
            contains(out, "FAILED clash.txt");
            contains(out, "FAILED lost.txt");
            contains(out, "done.txt (it was already restored)");
            assertEquals("something else", read(dir.resolve("clash.txt")), "not overwritten");
            assertEquals("fine", read(dir.resolve("ok.txt")), "the good one restored");
            LegacyReader left = LegacyLockers.open(dir.toFile());
            assertEquals("[clash.txt, lost.txt]", left.listRecords().stream().map(LegacyRecord::path)
                    .collect(Collectors.toList()).toString(), "only the failed ones stay on the list");
            assertEquals(1, count(dir, ".encrypt"), "clash.txt's encrypted copy is kept");
        });
    }

    public void testMigrateRefusesPathsV4CannotHoldAndCanFinishLater() throws Exception {
        inTemp((tmp, dir) -> {
            v2Locker(dir, "secure/notes.txt", "inside", "ok.txt", "fine");
            String out = run(1, dir, a("p", "p"), "migrate");
            contains(out, "FAILED secure/notes.txt");
            contains(out, "not finished");
            assertTrue(Files.exists(dir.resolve("secure/1000.encrypt")), "the failed file is kept");
            assertTrue(Files.exists(dir.resolve("records.ser")), "not finished, so not renamed");
            run(0, dir, a("p"), "unlock", "secure/notes.txt");
            assertEquals("inside", read(dir.resolve("secure/notes.txt")), "restored from the old locker");
            run(0, dir, a("p"), "migrate");
            assertTrue(Files.exists(dir.resolve("records.ser.migrated")), "finished");
        });
    }

    public void testMigrateNeedsAnOldLockerWithItsFiles() throws Exception {
        inTemp((tmp, dir) -> {
            contains(run(2, dir, a(), "migrate"), "nothing to migrate");
            v2Locker(dir, "a.txt", "gone");
            Files.delete(dir.resolve("secure/1000.encrypt"));
            contains(run(2, dir, a(), "migrate"), "None of this locker's encrypted files");
            assertTrue(Files.exists(dir.resolve("records.ser")), "left as it was");
            assertEquals(0, count(dir, ".fs4"), "no new locker");
        });
    }

    /** A user's own file that happens to be called records.ser is a file like any other. */
    public void testUnrelatedRecordsSerIsLocked() throws Exception {
        inTemp((tmp, dir) -> {
            Files.write(dir.resolve("records.ser"), text("my own data"));
            run(0, dir, a("p", "p"), "lock", "--all");
            assertFalse(Files.exists(dir.resolve("records.ser")), "locked");
            run(0, dir, a("p"), "unlock", "--all");
            assertEquals("my own data", read(dir.resolve("records.ser")), "restored");
        });
    }

    public void testUnlockAFolder() throws Exception {
        inTemp((tmp, dir) -> {
            v2Locker(dir, "a.txt", "one", "sub/b.txt", "two", "sub/deep/c.txt", "three", "sub2/d.txt", "four");
            run(0, dir, a(), "unlock", "--path", "/sub/deep");
            assertEquals("three", read(dir.resolve("sub/deep/c.txt")), "c.txt restored");
            assertTrue(Files.notExists(dir.resolve("sub/b.txt")), "b.txt stays locked");
            run(0, dir, a("3", "/sub", "6")); // the menu
            assertEquals("two", read(dir.resolve("sub/b.txt")), "b.txt restored");
            assertTrue(Files.notExists(dir.resolve("a.txt")) && Files.notExists(dir.resolve("sub2/d.txt")),
                    "the others stay locked");
        });
    }

    public void testMenu() throws Exception {
        inTemp((tmp, dir) -> {
            v2Locker(dir, "a.txt", "one", "b.txt", "two");
            String out = run(0, dir, a("1", "2", "1", "3", "2", "7", "p", "p", "7", "6"));
            contains(out, "7. Convert the FileSecure 1-3 locker");
            contains(out, "Migrated 1 file ");
            contains(out, "Please type a number from 1 to 6."); // 7 is gone once migrated
            assertEquals("one", read(dir.resolve("a.txt")), "a.txt restored with a copy kept");
            assertEquals("two", read(dir.resolve("b.txt")), "b.txt restored");
            assertEquals(2, count(dir, ".fs4"), "a.txt's kept copy was migrated");
        });
    }
}
