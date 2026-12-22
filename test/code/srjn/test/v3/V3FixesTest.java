package code.srjn.test.v3;

import static code.srjn.test.Assert.assertArrayEquals;
import static code.srjn.test.Assert.assertEquals;
import static code.srjn.test.Assert.assertFalse;
import static code.srjn.test.Assert.assertTrue;

import code.srjn.filesecure3.menuaction.ChunkedTransform;
import code.srjn.filesecure3.secure.impl.PrivateKeyFileSecure;
import code.srjn.filesecure3.secure.impl.RevertFileSecure;
import code.srjn.test.TestFiles;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/** Tests for the Phase 1 fixes to v3 (package code.srjn.filesecure3); the on-disk format is unchanged. */
public class V3FixesTest {

    private static final String SEP = File.separator;
    private static final String MAIN = V3FixesMain.class.getName();

    // ---- helpers -------------------------------------------------------------------------------

    private static V3Process.Result run(Path dir, String... args) throws Exception {
        V3Process.Result r = V3Process.run(dir.toFile(), V3Process.classPath(), null, MAIN, args);
        assertEquals(0, r.exitCode, "exit code of " + Arrays.toString(args) + "; output:\n" + r.output);
        return r;
    }

    private static V3Process.Result menu(Path dir, String stdin) throws Exception {
        return V3Process.run(dir.toFile(), V3Process.classPath(), stdin, "code.srjn.filesecure3.Secure");
    }

    /** Writes {@code count} files a0.bin, a1.bin... with different sizes; returns their contents. */
    private static List<byte[]> writeFiles(Path dir, int count, int baseSize) throws IOException {
        List<byte[]> out = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            byte[] data = TestFiles.randomBytes(baseSize + i * 777, 100 + i);
            Files.write(dir.resolve("a" + i + ".bin"), data);
            out.add(data);
        }
        return out;
    }

    private static String[] encryptArgs(String key, int count) {
        String[] args = new String[count + 2];
        args[0] = "encrypt";
        args[1] = key;
        for (int i = 0; i < count; i++) {
            args[i + 2] = "." + SEP + "a" + i + ".bin";
        }
        return args;
    }

    private static List<String> records(Path dir) throws Exception {
        List<String> out = new ArrayList<>();
        for (String line : run(dir, "list").output.split("\\R")) {
            if (!line.trim().isEmpty()) {
                out.add(line.trim());
            }
        }
        return out;
    }

    private static List<Path> filesIn(Path dir, String glob) throws IOException {
        List<Path> out = new ArrayList<>();
        if (!Files.isDirectory(dir)) {
            return out;
        }
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir, glob)) {
            for (Path p : ds) {
                out.add(p);
            }
        }
        return out;
    }

    /** The v3 scrambling as the release did it: reverse each chunk of (key char x 1 KiB), cycling. */
    private static byte[] referenceScramble(byte[] data, char[] key) {
        byte[] out = data.clone();
        int pos = 0;
        int i = 0;
        while (pos < out.length) {
            int len = Math.min(1024 * key[i], out.length - pos);
            for (int a = pos, b = pos + len - 1; a < b; a++, b--) {
                byte t = out[a];
                out[a] = out[b];
                out[b] = t;
            }
            pos += len;
            i = (i + 1) % key.length;
        }
        return out;
    }

    // ---- restore -------------------------------------------------------------------------------

    public void testSingleRecordRestoreKeepsOtherRecords() throws Exception {
        Path dir = TestFiles.tempDir("v3single");
        try {
            List<byte[]> data = writeFiles(dir, 3, 5000);
            run(dir, encryptArgs("ab", 3));
            assertEquals(3, records(dir).size(), "records after encrypt");

            String out = run(dir, "decrypt", "ab", "2", "true").output;
            assertTrue(out.contains("restored=1"), "one file restored; output:\n" + out);
            assertArrayEquals(data.get(1), Files.readAllBytes(dir.resolve("a1.bin")), "restored a1.bin");
            assertFalse(Files.exists(dir.resolve("a0.bin")), "a0.bin still secured");
            assertFalse(Files.exists(dir.resolve("a2.bin")), "a2.bin still secured");

            List<String> left = records(dir);
            assertEquals(2, left.size(), "other records kept; records:\n" + left);
            assertTrue(left.get(0).contains("a0.bin") && left.get(1).contains("a2.bin"), "kept records: " + left);
            assertEquals(2, filesIn(dir.resolve("secure"), "*.encrypt").size(), ".encrypt files kept");

            // The kept records still restore.
            run(dir, "decrypt", "ab", "0", "true");
            assertArrayEquals(data.get(0), Files.readAllBytes(dir.resolve("a0.bin")), "restored a0.bin");
            assertArrayEquals(data.get(2), Files.readAllBytes(dir.resolve("a2.bin")), "restored a2.bin");
            assertEquals(0, records(dir).size(), "records left");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    public void testRestoreAllRestoresEveryRecord() throws Exception {
        Path dir = TestFiles.tempDir("v3all");
        try {
            List<byte[]> data = writeFiles(dir, 4, 3000);
            run(dir, encryptArgs("xyz", 4));
            String out = run(dir, "decrypt", "xyz", "0", "true").output;
            assertTrue(out.contains("restored=4"), "all restored; output:\n" + out);
            for (int i = 0; i < 4; i++) {
                assertArrayEquals(data.get(i), Files.readAllBytes(dir.resolve("a" + i + ".bin")), "a" + i);
            }
            assertEquals(0, records(dir).size(), "records left");
            assertEquals(0, filesIn(dir.resolve("secure"), "*").size(), "files left in secure/");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    public void testRetrieveAllWithoutRemoveKeepsEveryRecord() throws Exception {
        Path dir = TestFiles.tempDir("v3keep");
        try {
            List<byte[]> data = writeFiles(dir, 3, 2000);
            run(dir, encryptArgs("k", 3));
            String out = run(dir, "decrypt", "k", "0", "false").output;
            assertTrue(out.contains("restored=3"), "all restored; output:\n" + out);
            for (int i = 0; i < 3; i++) {
                assertArrayEquals(data.get(i), Files.readAllBytes(dir.resolve("a" + i + ".bin")), "a" + i);
            }
            assertEquals(3, records(dir).size(), "records kept");
            assertEquals(3, filesIn(dir.resolve("secure"), "*.encrypt").size(), ".encrypt files kept");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    public void testWrongKeyKeepsRecordAndRestoresOthers() throws Exception {
        Path dir = TestFiles.tempDir("v3keys");
        try {
            List<byte[]> data = writeFiles(dir, 2, 2000);
            run(dir, "encrypt", "one", "." + SEP + "a0.bin");
            run(dir, "encrypt", "two", "." + SEP + "a1.bin");
            String out = run(dir, "decrypt", "two", "0", "true").output;
            assertTrue(out.contains("Incorrect Key") && out.contains("restored=1"), "output:\n" + out);
            assertArrayEquals(data.get(1), Files.readAllBytes(dir.resolve("a1.bin")), "a1 restored");
            assertFalse(Files.exists(dir.resolve("a0.bin")), "a0 not restored with the wrong key");
            List<String> left = records(dir);
            assertEquals(1, left.size(), "record for the other key kept");
            assertTrue(left.get(0).contains("a0.bin"), "kept record: " + left);
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    // ---- keys ----------------------------------------------------------------------------------

    public void testEmptyKeyRejected() throws Exception {
        Path dir = TestFiles.tempDir("v3empty");
        try {
            byte[] data = TestFiles.randomBytes(4000, 7);
            Files.write(dir.resolve("data.bin"), data);
            String out = run(dir, "empty-key").output;
            assertTrue(out.contains("encrypt rejected"), "encrypt with empty key; output:\n" + out);
            assertTrue(out.contains("decrypt rejected"), "decrypt with empty key; output:\n" + out);
            assertArrayEquals(data, Files.readAllBytes(dir.resolve("data.bin")), "file untouched");
            assertEquals(0, records(dir).size(), "no record written");

            assertThrowsIae(() -> ChunkedTransform.checkKey(null));
            assertThrowsIae(() -> ChunkedTransform.checkKey(new char[] { 'a', 0 }));
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    private static void assertThrowsIae(code.srjn.test.Assert.ThrowingRunnable r) {
        code.srjn.test.Assert.assertThrows(IllegalArgumentException.class, r, "bad key");
    }

    public void testEmptyKeyRejectedInMenu() throws Exception {
        Path dir = TestFiles.tempDir("v3emptymenu");
        try {
            byte[] data = TestFiles.randomBytes(4000, 8);
            Files.write(dir.resolve("data.bin"), data);
            V3Process.Result r = menu(dir, "1\n0\n\n4\n");
            assertEquals(0, r.exitCode, "exit code; output:\n" + r.output);
            assertTrue(r.output.contains("must not be empty"), "message; output:\n" + r.output);
            assertFalse(r.output.contains("Exception"), "no exception; output:\n" + r.output);
            assertArrayEquals(data, Files.readAllBytes(dir.resolve("data.bin")), "file untouched");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    // ---- paths ---------------------------------------------------------------------------------

    public void testWindowsStylePathsRestore() throws Exception {
        Path dir = TestFiles.tempDir("v3win");
        try {
            Files.createDirectories(dir.resolve("sub").resolve("deeper"));
            byte[] nested = TestFiles.randomBytes(9000, 11);
            byte[] top = TestFiles.randomBytes(3000, 12);
            byte[] bare = TestFiles.randomBytes(2500, 13);
            Files.write(dir.resolve("sub").resolve("deeper").resolve("n.bin"), nested);
            Files.write(dir.resolve("top.bin"), top);
            Files.write(dir.resolve("bare.bin"), bare);
            run(dir, "encrypt", "ab", "." + SEP + "sub" + SEP + "deeper" + SEP + "n.bin", "." + SEP + "top.bin",
                    "." + SEP + "bare.bin");
            Files.delete(dir.resolve("sub").resolve("deeper"));
            Files.delete(dir.resolve("sub"));

            // As a Windows-made locker stores them; and a path with no folder at all.
            run(dir, "set-path", "1", ".\\sub\\deeper\\n.bin");
            run(dir, "set-path", "2", ".\\top.bin");
            run(dir, "set-path", "3", "bare.bin");

            String out = run(dir, "decrypt", "ab", "0", "true").output;
            assertTrue(out.contains("restored=3"), "all restored; output:\n" + out);
            assertArrayEquals(nested, Files.readAllBytes(dir.resolve("sub").resolve("deeper").resolve("n.bin")),
                    "nested file");
            assertArrayEquals(top, Files.readAllBytes(dir.resolve("top.bin")), "top-level file");
            assertArrayEquals(bare, Files.readAllBytes(dir.resolve("bare.bin")), "file with no folder");
            assertEquals(0, filesIn(dir, "*\\\\*").size(), "no file named with a backslash");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    public void testNormalizePath() {
        String expected = "." + SEP + "a" + SEP + "b.txt";
        assertEquals(expected, ChunkedTransform.normalizePath(".\\a\\b.txt"), "windows path");
        assertEquals(expected, ChunkedTransform.normalizePath("./a/b.txt"), "unix path");
        assertEquals(expected, ChunkedTransform.normalizePath(".\\a/b.txt"), "mixed path");
    }

    // ---- menu ----------------------------------------------------------------------------------

    public void testBadMenuInputDoesNotCrash() throws Exception {
        Path dir = TestFiles.tempDir("v3menu");
        try {
            Files.write(dir.resolve("data.bin"), TestFiles.randomBytes(100, 1));
            // Junk at the main menu, junk and out-of-range ids in the sub-menus, then exit.
            V3Process.Result r = menu(dir, "abc\n\n9\n1\nxyz\n1\n99\n2\n3\n4\n");
            assertEquals(0, r.exitCode, "exit code; output:\n" + r.output);
            assertTrue(r.output.contains("Invalid Input"), "invalid input reported; output:\n" + r.output);
            assertFalse(r.output.contains("Exception"), "no exception; output:\n" + r.output);
            assertTrue(r.output.split("FILE SECURE", -1).length - 1 >= 7, "menu shown again; output:\n" + r.output);
            assertTrue(Files.exists(dir.resolve("data.bin")), "nothing secured");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    public void testMenuEndOfInputExitsCleanly() throws Exception {
        Path dir = TestFiles.tempDir("v3eof");
        try {
            V3Process.Result r = menu(dir, "1\n");
            assertEquals(0, r.exitCode, "exit code; output:\n" + r.output);
            assertFalse(r.output.contains("Exception"), "no exception; output:\n" + r.output);
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    /** With no console (stdin is a pipe), the key is read from stdin instead of exiting. */
    public void testMenuRoundTripWithoutConsole() throws Exception {
        Path dir = TestFiles.tempDir("v3nocon");
        try {
            byte[] data = TestFiles.randomBytes(50000, 21);
            Files.write(dir.resolve("data.bin"), data);
            V3Process.Result enc = menu(dir, "1\n0\nsecret\n4\n");
            assertEquals(0, enc.exitCode, "exit code; output:\n" + enc.output);
            assertFalse(enc.output.contains("Console not available"), "no console needed; output:\n" + enc.output);
            assertFalse(Files.exists(dir.resolve("data.bin")), "file secured; output:\n" + enc.output);

            V3Process.Result dec = menu(dir, "3\n0\nsecret\n4\n");
            assertEquals(0, dec.exitCode, "exit code; output:\n" + dec.output);
            assertArrayEquals(data, Files.readAllBytes(dir.resolve("data.bin")), "restored");
            assertEquals(0, records(dir).size(), "records left");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    // ---- .part then rename ---------------------------------------------------------------------

    public void testNoPartFilesLeftAndExistingTargetReplaced() throws Exception {
        Path dir = TestFiles.tempDir("v3part");
        try {
            byte[] data = TestFiles.randomBytes(20000, 31);
            Files.write(dir.resolve("a0.bin"), data);
            run(dir, encryptArgs("ab", 1));
            assertEquals(0, filesIn(dir.resolve("secure"), "*.part").size(), ".part left in secure/");
            assertEquals(0, filesIn(dir, "*.part").size(), ".part left in the folder");

            // A longer file now sits at the original path, plus a stale .part from a crashed restore.
            Files.write(dir.resolve("a0.bin"), TestFiles.randomBytes(90000, 32));
            Files.write(dir.resolve("a0.bin.part"), TestFiles.randomBytes(123, 33));
            run(dir, "decrypt", "ab", "0", "true");
            assertArrayEquals(data, Files.readAllBytes(dir.resolve("a0.bin")), "restored, not mixed with old bytes");
            assertFalse(Files.exists(dir.resolve("a0.bin.part")), ".part renamed away");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    public void testFailedRestoreLeavesNoPartAndKeepsRecord() throws Exception {
        Path dir = TestFiles.tempDir("v3fail");
        try {
            writeFiles(dir, 1, 4000);
            run(dir, encryptArgs("ab", 1));
            for (Path p : filesIn(dir.resolve("secure"), "*.encrypt")) {
                Files.delete(p); // the restore will fail to read it
            }
            String out = run(dir, "decrypt", "ab", "0", "true").output;
            assertTrue(out.contains("Could not restore") && out.contains("restored=0"), "output:\n" + out);
            assertFalse(Files.exists(dir.resolve("a0.bin")), "no target created");
            assertFalse(Files.exists(dir.resolve("a0.bin.part")), "no .part left");
            assertEquals(1, records(dir).size(), "record kept");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    public void testInterruptedPartFilesAreNotSecured() throws Exception {
        Path dir = TestFiles.tempDir("v3stale");
        try {
            byte[] data = TestFiles.randomBytes(3000, 41);
            Files.write(dir.resolve("data.bin"), data);
            Files.createDirectories(dir.resolve("secure"));
            Files.write(dir.resolve("secure").resolve("123.encrypt.part"), new byte[] { 1, 2, 3 });
            Files.write(dir.resolve("records.ser.part"), new byte[] { 4, 5 });
            run(dir, "encrypt-all", "ab");
            List<String> recs = records(dir);
            assertEquals(1, recs.size(), "only the real file secured: " + recs);
            assertTrue(recs.get(0).contains("data.bin"), "record: " + recs);
            run(dir, "decrypt", "ab", "0", "true");
            assertArrayEquals(data, Files.readAllBytes(dir.resolve("data.bin")), "restored");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    // ---- speed / bookkeeping -------------------------------------------------------------------

    /** 250 files: unique names without sleeping, records written in batches, all restore. */
    public void testManyFilesUniqueNamesAndBatchedRecords() throws Exception {
        Path dir = TestFiles.tempDir("v3many");
        try {
            int n = 250;
            List<byte[]> data = writeFiles(dir, n, 10);
            long t0 = System.nanoTime();
            run(dir, encryptArgs("ab", n));
            long ms = (System.nanoTime() - t0) / 1_000_000;
            List<String> recs = records(dir);
            assertEquals(n, recs.size(), "records");
            Set<String> names = new HashSet<>();
            for (String r : recs) {
                names.add(r.substring(r.lastIndexOf('|') + 1));
            }
            assertEquals(n, names.size(), "unique encrypted names");
            assertEquals(n, filesIn(dir.resolve("secure"), "*.encrypt").size(), ".encrypt files");
            run(dir, "decrypt", "ab", "0", "true");
            for (int i = 0; i < n; i++) {
                assertArrayEquals(data.get(i), Files.readAllBytes(dir.resolve("a" + i + ".bin")), "a" + i);
            }
            System.out.println("      (encrypted " + n + " files in " + ms + " ms, including JVM start)");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    // ---- format unchanged ----------------------------------------------------------------------

    public void testScramblingMatchesReleaseFormat() throws Exception {
        Path dir = TestFiles.tempDir("v3format");
        try {
            char[][] keys = { "ab".toCharArray(), "\u00e9z".toCharArray(), "q".toCharArray() };
            int[] sizes = { 0, 1, 97 * 1024, 97 * 1024 + 1, 195 * 1024, 300 * 1024 + 123 };
            for (char[] key : keys) {
                byte[] buffer = ChunkedTransform.newBuffer(key);
                for (int size : sizes) {
                    byte[] data = TestFiles.randomBytes(size, size);
                    Path src = dir.resolve("in.bin");
                    Path enc = dir.resolve("out.encrypt");
                    Path back = dir.resolve("back.bin");
                    Files.write(src, data);
                    ChunkedTransform.transform(src, enc, key, new RevertFileSecure(), true, buffer);
                    assertArrayEquals(referenceScramble(data, key), Files.readAllBytes(enc),
                            "scrambled, key " + new String(key) + " size " + size);
                    ChunkedTransform.transform(enc, back, key, new RevertFileSecure(), false, buffer);
                    assertArrayEquals(data, Files.readAllBytes(back), "round trip size " + size);
                }
            }
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    public void testInPlaceRangeMethodsMatchArrayMethods() {
        byte[] data = TestFiles.randomBytes(1000, 5);
        PrivateKeyFileSecure pk = new PrivateKeyFileSecure("k3y".toCharArray());
        RevertFileSecure rv = new RevertFileSecure();
        byte[] buf = new byte[1100];
        System.arraycopy(data, 0, buf, 50, 1000);
        pk.encrypt(buf, 50, 1000);
        assertArrayEquals(pk.encrypt(data.clone()), Arrays.copyOfRange(buf, 50, 1050), "private key encrypt");
        pk.decrypt(buf, 50, 1000);
        assertArrayEquals(data, Arrays.copyOfRange(buf, 50, 1050), "private key decrypt");
        rv.encrypt(buf, 50, 1000);
        assertArrayEquals(rv.encrypt(data.clone()), Arrays.copyOfRange(buf, 50, 1050), "revert encrypt");
    }

    /** The released v3.1 jar restores a locker written by the fixed code, and the other way round. */
    public void testCompatibleWithReleasedV31Jar() throws Exception {
        Path dir = TestFiles.tempDir("v3release");
        Path jarDir = TestFiles.tempDir("v3jar");
        try {
            Path jar = extractV31Jar(jarDir);
            String oldCp = jar.toAbsolutePath() + File.pathSeparator + V3Process.testClassesDir();

            // Fixed code secures; the release restores.
            byte[] a = TestFiles.randomBytes(250 * 1024 + 7, 51);
            Files.write(dir.resolve("a0.bin"), a);
            run(dir, encryptArgs("ab", 1));
            V3Process.Result r = V3Process.run(dir.toFile(), oldCp, null, OldV3Main.class.getName(), "decrypt", "ab");
            assertEquals(0, r.exitCode, "release decrypt; output:\n" + r.output);
            assertArrayEquals(a, Files.readAllBytes(dir.resolve("a0.bin")), "restored by the release");
            Files.delete(dir.resolve("records.ser"));
            TestFiles.deleteRecursively(dir.resolve("secure"));

            // The release secures; the fixed code restores.
            byte[] b = TestFiles.randomBytes(180 * 1024 + 3, 52);
            Files.write(dir.resolve("b.bin"), b);
            r = V3Process.run(dir.toFile(), oldCp, null, OldV3Main.class.getName(), "encrypt", "xy",
                    "." + SEP + "b.bin", "1513000000000.encrypt");
            assertEquals(0, r.exitCode, "release encrypt; output:\n" + r.output);
            assertFalse(Files.exists(dir.resolve("b.bin")), "secured by the release");
            String out = run(dir, "decrypt", "xy", "0", "true").output;
            assertTrue(out.contains("restored=1"), "output:\n" + out);
            assertArrayEquals(b, Files.readAllBytes(dir.resolve("b.bin")), "restored by the fixed code");
        } finally {
            TestFiles.deleteRecursively(dir);
            TestFiles.deleteRecursively(jarDir);
        }
    }

    private static Path extractV31Jar(Path into) throws IOException {
        Path zip = new File("build" + SEP + "FileSecure3.zip").toPath();
        try (ZipInputStream zin = new ZipInputStream(Files.newInputStream(zip))) {
            ZipEntry e;
            while ((e = zin.getNextEntry()) != null) {
                if (e.getName().endsWith("secure-v3.1.jar")) {
                    Path jar = into.resolve("secure-v3.1.jar");
                    Files.copy((InputStream) zin, jar, StandardCopyOption.REPLACE_EXISTING);
                    return jar;
                }
            }
        }
        throw new AssertionError("secure-v3.1.jar not found in " + zip);
    }
}
