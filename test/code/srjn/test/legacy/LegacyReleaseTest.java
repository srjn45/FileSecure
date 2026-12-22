package code.srjn.test.legacy;

import static code.srjn.test.Assert.assertArrayEquals;
import static code.srjn.test.Assert.assertEquals;
import static code.srjn.test.Assert.assertFalse;
import static code.srjn.test.Assert.assertNotNull;
import static code.srjn.test.Assert.assertThrows;
import static code.srjn.test.Assert.assertTrue;

import code.srjn.filesecure4.legacy.LegacyFormatException;
import code.srjn.filesecure4.legacy.LegacyKeyException;
import code.srjn.filesecure4.legacy.LegacyLockers;
import code.srjn.filesecure4.legacy.LegacyReader;
import code.srjn.filesecure4.legacy.LegacyRecord;
import code.srjn.filesecure4.legacy.LegacyVersion;
import code.srjn.test.TestFiles;
import code.srjn.test.TestFiles.RunResult;
import code.srjn.test.v3.V3SmokeMain;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Lockers made by the real release jars from build/*.zip, driven through their menus in a temporary
 * folder, then read back with the v4 legacy readers and compared byte for byte.
 */
public class LegacyReleaseTest {

    private static final int MIB = 1024 * 1024;

    public void testV1Release() throws Exception {
        Path tmp = TestFiles.tempDir("v1rel");
        try {
            File jar = ReleaseJars.extractJar(ReleaseJars.V1_ZIP, tmp);
            File locker = mkdir(tmp.resolve("locker"));
            Map<String, byte[]> files = new LinkedHashMap<String, byte[]>();
            files.put("small.txt", TestFiles.randomBytes(3000, 1));
            files.put("empty.dat", new byte[0]);
            files.put("sub/nested/mid.bin", TestFiles.randomBytes(3 * MIB + 5, 2));
            files.put("big.bin", TestFiles.randomBytes(12 * MIB + 321, 3)); // over v2's 10 MiB chunk
            create(locker, files);
            ReleaseJars.lockAllV1V2(jar, locker);
            assertNoPlainFiles(locker, files);

            LegacyReader reader = LegacyLockers.open(locker);
            assertEquals(LegacyVersion.V1, reader.version(), "version");
            assertFalse(reader.needsKey(), "v1 has no key");
            verify(reader, files, null);
            // v1 reversed whole files: the scrambled big file is exactly the reversed original.
            LegacyRecord big = find(reader, "big.bin");
            assertArrayEquals(reversed(files.get("big.bin")), Files.readAllBytes(reader.encryptedFile(big).toPath()),
                    "v1 scrambling is a whole-file reversal");

            windowsPaths(jar, locker, LegacyVersion.V1, files, null);
            tamperedPathsRejected(jar, locker, LegacyVersion.V1);
        } finally {
            TestFiles.deleteRecursively(tmp);
        }
    }

    public void testV2Release() throws Exception {
        Path tmp = TestFiles.tempDir("v2rel");
        try {
            File jar = ReleaseJars.extractJar(ReleaseJars.V2_ZIP, tmp);
            File locker = mkdir(tmp.resolve("locker"));
            Map<String, byte[]> files = new LinkedHashMap<String, byte[]>();
            files.put("small.txt", TestFiles.randomBytes(3000, 11));
            files.put("empty.dat", new byte[0]);
            files.put("sub/under.bin", TestFiles.randomBytes(10 * MIB - 1, 12));
            files.put("exact.bin", TestFiles.randomBytes(10 * MIB, 13));
            files.put("over.bin", TestFiles.randomBytes(10 * MIB + 1, 14));
            files.put("sub/two/big.bin", TestFiles.randomBytes(23 * MIB + 77, 15));
            create(locker, files);
            ReleaseJars.lockAllV1V2(jar, locker);
            assertNoPlainFiles(locker, files);

            LegacyReader reader = LegacyLockers.open(locker);
            assertEquals(LegacyVersion.V2, reader.version(), "version");
            assertFalse(reader.needsKey(), "v2 has no key");
            verify(reader, files, null);
            // Over 10 MiB, v2 is not a whole-file reversal: the chunk boundary matters.
            LegacyRecord over = find(reader, "sub/two/big.bin");
            assertFalse(Arrays.equals(reversed(files.get("sub/two/big.bin")),
                    Files.readAllBytes(reader.encryptedFile(over).toPath())), "v2 reverses 10 MiB chunks, not the file");

            windowsPaths(jar, locker, LegacyVersion.V2, files, null);
        } finally {
            TestFiles.deleteRecursively(tmp);
        }
    }

    public void testV3ReleaseWithSeveralKeys() throws Exception {
        boolean viaMenu = ReleaseJars.scriptAvailable();
        System.out.println("      v3.1 fixture made " + (viaMenu ? "through its menu under script"
                : "by calling the jar's encryptFile (no script here)"));
        Path tmp = TestFiles.tempDir("v3rel");
        try {
            File jar = ReleaseJars.extractJar(ReleaseJars.V3_ZIP, tmp);
            File locker = mkdir(tmp.resolve("locker"));
            Map<String, byte[]> all = new LinkedHashMap<String, byte[]>();
            Map<String, String> keyOf = new HashMap<String, String>();

            // Three menu sessions; "ab" is used twice, so there are two distinct keys.
            String[][] sessions = { { "ab", "a.txt", "sub/big.bin" }, { "Zq9!", "b.bin", "sub/c.txt", "e.dat" },
                    { "ab", "d.bin" } };
            int[] sizes = { 5000, 11 * MIB + 3, 300 * 1024 + 1, 1, 0, 2048 };
            int n = 0;
            for (String[] s : sessions) {
                Map<String, byte[]> batch = new LinkedHashMap<String, byte[]>();
                for (int i = 1; i < s.length; i++) {
                    batch.put(s[i], TestFiles.randomBytes(sizes[n], 100 + n));
                    keyOf.put(s[i], s[0]);
                    n++;
                }
                create(locker, batch);
                ReleaseJars.lockAllV3(jar, locker, s[0], viaMenu);
                assertNoPlainFiles(locker, batch);
                all.putAll(batch);
            }

            LegacyReader reader = LegacyLockers.open(locker);
            assertEquals(LegacyVersion.V3, reader.version(), "version");
            assertTrue(reader.needsKey(), "v3 needs a key");
            assertEquals(2, reader.keyGroupCount(), "distinct keys");
            verify(reader, all, keyOf);
            for (LegacyRecord r : reader.listRecords()) {
                String key = keyOf.get(r.path());
                assertEquals(key.equals("ab") ? 1 : 2, r.keyGroup(), "key group of " + r.path());
                assertFalse(reader.keyMatches(r, "wrong".toCharArray()), "wrong key must not match");
                final LegacyRecord rec = r;
                assertThrows(LegacyKeyException.class, () -> reader.openDecrypted(rec, "wrong".toCharArray()),
                        "wrong key rejected");
                assertThrows(LegacyKeyException.class, () -> reader.openDecrypted(rec, null), "missing key rejected");
                String other = key.equals("ab") ? "Zq9!" : "ab";
                assertThrows(LegacyKeyException.class, () -> reader.openDecrypted(rec, other.toCharArray()),
                        "the locker's other key does not open " + r.path());
            }

            windowsPaths(jar, locker, LegacyVersion.V3, all, keyOf);
        } finally {
            TestFiles.deleteRecursively(tmp);
        }
    }

    /** The fallback used where there is no script: the v3.1 jar's own encryptFile, called directly. */
    public void testV3ReleaseDirectCall() throws Exception {
        Path tmp = TestFiles.tempDir("v3direct");
        try {
            File jar = ReleaseJars.extractJar(ReleaseJars.V3_ZIP, tmp);
            File locker = mkdir(tmp.resolve("locker"));
            Map<String, byte[]> files = new LinkedHashMap<String, byte[]>();
            files.put("x.bin", TestFiles.randomBytes(500 * 1024 + 3, 21));
            files.put("sub/y.txt", TestFiles.randomBytes(10, 22));
            create(locker, files);
            ReleaseJars.lockAllV3(jar, locker, "k\u00e9y", false);
            assertNoPlainFiles(locker, files);
            LegacyReader reader = LegacyLockers.open(locker);
            assertEquals(LegacyVersion.V3, reader.version(), "version");
            Map<String, String> keyOf = new HashMap<String, String>();
            keyOf.put("x.bin", "k\u00e9y");
            keyOf.put("sub/y.txt", "k\u00e9y");
            verify(reader, files, keyOf);
        } finally {
            TestFiles.deleteRecursively(tmp);
        }
    }

    /** v3.2 (today's filesecure3 source) writes the same format as v3.1. */
    public void testV3CurrentSource() throws Exception {
        Path dir = TestFiles.tempDir("v3cur");
        try {
            Map<String, byte[]> files = new LinkedHashMap<String, byte[]>();
            files.put("one.bin", TestFiles.randomBytes(400 * 1024 + 9, 7));
            files.put("sub/two.txt", TestFiles.randomBytes(77, 8));
            create(dir.toFile(), files);
            RunResult enc = TestFiles.runJava(dir.toFile(), V3SmokeMain.class.getName(), "encrypt", "xy",
                    "." + File.separator + "one.bin", "." + File.separator + "sub" + File.separator + "two.txt");
            assertEquals(0, enc.exitCode, "encrypt exit code; output:\n" + enc.output);
            LegacyReader reader = LegacyLockers.open(dir.toFile());
            assertEquals(LegacyVersion.V3, reader.version(), "version");
            Map<String, String> keyOf = new HashMap<String, String>();
            keyOf.put("one.bin", "xy");
            keyOf.put("sub/two.txt", "xy");
            verify(reader, files, keyOf);
            assertEquals(1, reader.keyGroupCount(), "one key");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    /** Rewrites the stored paths as Windows stored them (with the release's own Record class) and reads again. */
    private static void windowsPaths(File jar, File locker, LegacyVersion v, Map<String, byte[]> files,
            Map<String, String> keyOf) throws Exception {
        ReleaseJars.runDriver(jar, locker, "windows-paths", v.recordClassName());
        LegacyReader reader = LegacyLockers.open(locker);
        assertEquals(v, reader.version(), "version after rewrite");
        for (LegacyRecord r : reader.listRecords()) {
            assertTrue(r.storedPath().startsWith(".\\"), "stored Windows path: " + r.storedPath());
            assertFalse(r.storedPath().contains("/"), "no / left in " + r.storedPath());
        }
        verify(reader, files, keyOf);
    }

    private static void tamperedPathsRejected(File jar, File locker, LegacyVersion v) throws Exception {
        String cls = v.recordClassName();
        ReleaseJars.runDriver(jar, locker, "set-path", cls, "0", "../outside.txt");
        assertThrows(LegacyFormatException.class, () -> LegacyLockers.open(locker), "path leaving the locker");
        ReleaseJars.runDriver(jar, locker, "set-path", cls, "0", "/etc/outside.txt");
        assertThrows(LegacyFormatException.class, () -> LegacyLockers.open(locker), "absolute path");
        ReleaseJars.runDriver(jar, locker, "set-path", cls, "0", "./fine.txt");
        ReleaseJars.runDriver(jar, locker, "set-name", cls, "0", "../x.encrypt");
        assertThrows(LegacyFormatException.class, () -> LegacyLockers.open(locker), "encrypted name with a folder");
    }

    /** Every record decrypts to the original bytes; the records are exactly the files that were locked. */
    private static void verify(LegacyReader reader, Map<String, byte[]> files, Map<String, String> keyOf)
            throws Exception {
        assertEquals(files.size(), reader.listRecords().size(), "record count");
        for (LegacyRecord r : reader.listRecords()) {
            byte[] expected = files.get(r.path());
            assertNotNull(expected, "unexpected record path " + r.path() + " (stored " + r.storedPath() + ")");
            File enc = reader.encryptedFile(r);
            assertTrue(enc.isFile(), "encrypted file exists: " + enc);
            assertEquals(expected.length, enc.length(), "encrypted size of " + r.path());
            char[] key = keyOf == null ? null : keyOf.get(r.path()).toCharArray();
            assertTrue(reader.keyMatches(r, key), "key matches " + r.path());
            assertArrayEquals(expected, readAll(reader.openDecrypted(r, key)), "decrypted " + r.path());
        }
    }

    private static LegacyRecord find(LegacyReader reader, String path) {
        for (LegacyRecord r : reader.listRecords()) {
            if (r.path().equals(path)) {
                return r;
            }
        }
        throw new AssertionError("no record for " + path);
    }

    private static void create(File root, Map<String, byte[]> files) throws Exception {
        for (Map.Entry<String, byte[]> e : files.entrySet()) {
            Path p = root.toPath().resolve(e.getKey());
            Files.createDirectories(p.getParent());
            Files.write(p, e.getValue());
        }
    }

    private static void assertNoPlainFiles(File root, Map<String, byte[]> files) {
        for (String rel : files.keySet()) {
            assertFalse(root.toPath().resolve(rel).toFile().exists(), "the release should have removed " + rel);
        }
    }

    private static File mkdir(Path p) throws Exception {
        return Files.createDirectories(p).toFile();
    }

    private static byte[] reversed(byte[] b) {
        byte[] out = new byte[b.length];
        for (int i = 0; i < b.length; i++) {
            out[i] = b[b.length - 1 - i];
        }
        return out;
    }

    private static byte[] readAll(InputStream in) throws Exception {
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }
}
