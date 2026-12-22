package code.srjn.test.v4;

import static code.srjn.test.Assert.assertArrayEquals;
import static code.srjn.test.Assert.assertEquals;
import static code.srjn.test.Assert.assertFalse;
import static code.srjn.test.Assert.assertThrows;
import static code.srjn.test.Assert.assertTrue;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;

import code.srjn.filesecure4.core.Compression;
import code.srjn.filesecure4.core.CorruptFileException;
import code.srjn.filesecure4.core.FileMetadata;
import code.srjn.filesecure4.core.Fs4Codec;
import code.srjn.filesecure4.core.LockerFile;
import code.srjn.filesecure4.core.MasterKey;
import code.srjn.filesecure4.core.UnsupportedFormatException;
import code.srjn.test.TestFiles;

/** The .fs4 format: round trips, compression rules, and detection of tampering, truncation and reordering. */
public class Fs4CodecTest {

    static final int MIB = 1 << 20;
    static final int SEG_CT = MIB + 16; // ciphertext size of a full segment

    private static MasterKey newMasterKey() throws Exception {
        Path dir = TestFiles.tempDir("fs4key");
        try {
            return LockerFile.create(LockerFile.path(dir), "pw".toCharArray(), 1000);
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    private final Fs4Codec codec = new Fs4Codec();
    private final MasterKey key;

    public Fs4CodecTest() throws Exception {
        key = newMasterKey();
    }

    private byte[] encrypt(String path, byte[] data, boolean compress) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(data.length + 1024);
        codec.encrypt(key, Fs4Codec.newFileId(), new FileMetadata(path, data.length, 1234567890123L, false),
                new ByteArrayInputStream(data), compress, out);
        return out.toByteArray();
    }

    private byte[] decrypt(byte[] enc) throws IOException {
        return decrypt(key, enc);
    }

    private byte[] decrypt(MasterKey k, byte[] enc) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        codec.open(k, new ByteArrayInputStream(enc)).decryptTo(out);
        return out.toByteArray();
    }

    /** Decrypts through content() in small reads, the way a streaming consumer would. */
    private byte[] decryptStreaming(byte[] enc) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        InputStream in = codec.open(key, new ByteArrayInputStream(enc)).content();
        byte[] buf = new byte[7777];
        int n;
        while ((n = in.read(buf)) != -1) {
            out.write(buf, 0, n);
        }
        assertEquals(-1, in.read(), "stays at end");
        return out.toByteArray();
    }

    /** Offset of the first data segment. */
    private static int dataStart(byte[] enc) {
        int metaLen = ((enc[25] & 0xff) << 24) | ((enc[26] & 0xff) << 16) | ((enc[27] & 0xff) << 8) | (enc[28] & 0xff);
        return 29 + metaLen;
    }

    private void assertCorrupt(byte[] enc, String what) {
        assertThrows(CorruptFileException.class, () -> decrypt(enc), what + " (decryptTo)");
        assertThrows(CorruptFileException.class, () -> decryptStreaming(enc), what + " (content stream)");
    }

    // ------------------------------------------------------------------ round trips

    public void testRoundTripSizes() throws Exception {
        int[] sizes = { 0, 1, 15, 16, 17, MIB - 1, MIB, MIB + 1, 2 * MIB, 3 * MIB + 5 };
        for (int size : sizes) {
            byte[] data = TestFiles.randomBytes(size, size);
            for (boolean compress : new boolean[] { false, true }) {
                byte[] enc = encrypt("dir/file.bin", data, compress);
                int segments = Math.max(1, (size + MIB - 1) / MIB);
                assertEquals((long) dataStart(enc) + size + 16L * segments, enc.length,
                        "ciphertext length for " + size + " (random data is never compressed)");
                assertArrayEquals(data, decrypt(enc), "decryptTo, size " + size + " compress " + compress);
                assertArrayEquals(data, decryptStreaming(enc), "stream, size " + size + " compress " + compress);
            }
        }
    }

    public void testExactlyOneMiBIsOneSegment() throws Exception {
        byte[] enc = encrypt("a", TestFiles.randomBytes(MIB, 9), false);
        assertEquals((long) dataStart(enc) + SEG_CT, enc.length, "one full last segment, no empty extra one");
    }

    public void testMetadataRoundTripUnicodeAndNestedPaths() throws Exception {
        String[] paths = { "a.txt", "deep/er/still/deeper/x.y.z", "Fotos/Ñandú 🦤/日本語 ファイル.txt",
                "with space/and,comma;semi'quote\"dbl.txt" };
        for (String p : paths) {
            byte[] data = p.getBytes(StandardCharsets.UTF_8);
            byte[] enc = encrypt(p, data, false);
            Fs4Codec.Decryption d = codec.open(key, new ByteArrayInputStream(enc));
            assertEquals(p, d.metadata().path(), "path");
            assertEquals(data.length, d.metadata().size(), "size");
            assertEquals(1234567890123L, d.metadata().mtimeMillis(), "mtime");
            assertFalse(d.metadata().compressed(), "not compressed");
            assertArrayEquals(data, decrypt(enc), "data for " + p);
        }
    }

    public void testWindowsPathIsNormalized() throws Exception {
        byte[] enc = encrypt("Docs\\2020\\tax.txt", new byte[] { 1, 2, 3 }, false);
        assertEquals("Docs/2020/tax.txt", codec.readMetadata(key, new ByteArrayInputStream(enc)).path(), "path");
    }

    public void testUnsafePathsRejected() {
        String[] bad = { "", "/etc/passwd", "../x", "a/../../x", "a//b", "a/./b", "C:/x", "c:\\x", "a/", "\\\\server\\s",
                "nul\0byte" };
        for (String p : bad) {
            assertThrows(IllegalArgumentException.class, () -> new FileMetadata(p, 0, 0, false), "path '" + p + "'");
        }
        assertEquals("x/y", FileMetadata.normalizePath("./x/y"), "leading ./ dropped");
    }

    public void testReadMetadataWithoutData() throws Exception {
        byte[] enc = encrypt("big/one.bin", TestFiles.randomBytes(3 * MIB, 3), false);
        // only header + metadata are needed: cut the data off entirely
        byte[] head = Arrays.copyOf(enc, dataStart(enc));
        FileMetadata m = codec.readMetadata(key, new ByteArrayInputStream(head));
        assertEquals("big/one.bin", m.path(), "path");
        assertEquals(3L * MIB, m.size(), "size");
    }

    public void testFileNamesAreRandomHex() {
        byte[] a = Fs4Codec.newFileId();
        byte[] b = Fs4Codec.newFileId();
        assertFalse(Arrays.equals(a, b), "ids differ");
        String name = Fs4Codec.fileName(a);
        assertTrue(name.matches("[0-9a-f]{32}\\.fs4"), "name " + name);
    }

    public void testSameInputGivesDifferentCiphertext() throws Exception {
        byte[] data = TestFiles.randomBytes(1000, 5);
        byte[] a = encrypt("x", data, false);
        byte[] b = encrypt("x", data, false);
        assertFalse(Arrays.equals(Arrays.copyOfRange(a, 29, a.length), Arrays.copyOfRange(b, 29, b.length)),
                "per-file keys");
    }

    public void testFiftyMiBThroughFiles() throws Exception {
        Path dir = TestFiles.tempDir("fs4big");
        try {
            Path src = dir.resolve("big.bin");
            MessageDigest srcHash = MessageDigest.getInstance("SHA-256");
            byte[] block = new byte[MIB];
            java.util.Random r = new java.util.Random(50);
            int size = 50 * MIB;
            try (OutputStream o = Files.newOutputStream(src)) {
                for (int i = 0; i < 50; i++) {
                    r.nextBytes(block);
                    srcHash.update(block);
                    o.write(block);
                }
            }
            byte[] id = Fs4Codec.newFileId();
            Path enc = dir.resolve(Fs4Codec.fileName(id));
            long t0 = System.nanoTime();
            try (InputStream in = Files.newInputStream(src);
                    OutputStream out = new BufferedOutputStream(Files.newOutputStream(enc), 1 << 16)) {
                codec.encrypt(key, id, new FileMetadata("big.bin", size, Files.getLastModifiedTime(src).toMillis(),
                        false), in, false, out);
            }
            long t1 = System.nanoTime();
            assertEquals(29L + (dataStart(Files.readAllBytes(enc)) - 29) + size + 50L * 16, Files.size(enc), "size");
            MessageDigest outHash = MessageDigest.getInstance("SHA-256");
            try (InputStream in = new BufferedInputStream(Files.newInputStream(enc), 1 << 16)) {
                codec.open(key, in).decryptTo(new OutputStream() {
                    @Override
                    public void write(int b) {
                        outHash.update((byte) b);
                    }

                    @Override
                    public void write(byte[] b, int off, int len) {
                        outHash.update(b, off, len);
                    }
                });
            }
            long t2 = System.nanoTime();
            assertArrayEquals(srcHash.digest(), outHash.digest(), "50 MiB round trip");
            System.out.printf("      50 MiB: encrypt %d ms, decrypt %d ms%n", (t1 - t0) / 1_000_000,
                    (t2 - t1) / 1_000_000);
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    // ------------------------------------------------------------------ compression

    private static byte[] text(int size) {
        StringBuilder sb = new StringBuilder();
        int i = 0;
        while (sb.length() < size) {
            sb.append("line ").append(i++).append(": the quick brown fox jumps over the lazy dog\n");
        }
        return Arrays.copyOf(sb.toString().getBytes(StandardCharsets.US_ASCII), size);
    }

    public void testCompressionShrinksText() throws Exception {
        for (int size : new int[] { 100, MIB, 3 * MIB + 7 }) {
            byte[] data = text(size);
            byte[] enc = encrypt("notes/log.txt", data, true);
            FileMetadata m = codec.readMetadata(key, new ByteArrayInputStream(enc));
            assertTrue(m.compressed(), "compressed flag for " + size);
            assertEquals(size, m.size(), "original size kept");
            if (size >= MIB) {
                assertTrue(enc.length < size / 2, "much smaller: " + enc.length + " for " + size);
            }
            assertArrayEquals(data, decrypt(enc), "decryptTo " + size);
            assertArrayEquals(data, decryptStreaming(enc), "stream " + size);
        }
    }

    public void testCompressionOnlyWhenAsked() throws Exception {
        byte[] enc = encrypt("log.txt", text(10000), false);
        assertFalse(codec.readMetadata(key, new ByteArrayInputStream(enc)).compressed(), "not asked");
    }

    public void testCompressionSkipRules() throws Exception {
        byte[] compressible = text(200000);
        for (String p : new String[] { "a.jpg", "b/c.PNG", "movie.mp4", "x.mkv", "a.zip", "a.tar.gz", "s.7z",
                "r.rar", "doc.pdf", "w.docx" }) {
            assertTrue(Compression.isSkippedType(p), "skipped type " + p);
            byte[] enc = encrypt(p, compressible, true);
            assertFalse(codec.readMetadata(key, new ByteArrayInputStream(enc)).compressed(), "not compressed: " + p);
            assertArrayEquals(compressible, decrypt(enc), "round trip " + p);
        }
        for (String p : new String[] { "a.txt", "noext", "dir.jpg/file", "trailingdot." }) {
            assertFalse(Compression.isSkippedType(p), "not skipped: " + p);
        }
        // random data saves nothing: skipped after the trial on the first MiB
        byte[] enc = encrypt("random.bin", TestFiles.randomBytes(2 * MIB, 77), true);
        assertFalse(codec.readMetadata(key, new ByteArrayInputStream(enc)).compressed(), "random not compressed");
        // empty file: nothing to compress
        enc = encrypt("empty.txt", new byte[0], true);
        assertFalse(codec.readMetadata(key, new ByteArrayInputStream(enc)).compressed(), "empty not compressed");
    }

    public void testFirstMiBDecides() throws Exception {
        // compressible first MiB, random after: compressed as a whole (rule looks at the first MiB only)
        byte[] data = new byte[3 * MIB];
        System.arraycopy(text(MIB), 0, data, 0, MIB);
        System.arraycopy(TestFiles.randomBytes(2 * MIB, 4), 0, data, MIB, 2 * MIB);
        byte[] enc = encrypt("mixed.dat", data, true);
        assertTrue(codec.readMetadata(key, new ByteArrayInputStream(enc)).compressed(), "compressed");
        assertArrayEquals(data, decrypt(enc), "round trip");
        // random first MiB, compressible after: not compressed
        byte[] data2 = new byte[2 * MIB];
        System.arraycopy(TestFiles.randomBytes(MIB, 5), 0, data2, 0, MIB);
        System.arraycopy(text(MIB), 0, data2, MIB, MIB);
        enc = encrypt("mixed2.dat", data2, true);
        assertFalse(codec.readMetadata(key, new ByteArrayInputStream(enc)).compressed(), "not compressed");
        assertArrayEquals(data2, decrypt(enc), "round trip 2");
    }

    public void testCodecReuseAcrossFiles() throws Exception {
        // one codec, buffers reused: alternate compressed, plain, big and small files
        for (int i = 0; i < 6; i++) {
            byte[] data = i % 2 == 0 ? text(MIB + 1000 * i) : TestFiles.randomBytes(MIB / 3 + i, i);
            byte[] enc = encrypt("f" + i + ".txt", data, true);
            assertArrayEquals(data, decrypt(enc), "file " + i);
        }
    }

    // ------------------------------------------------------------------ keys and sizes

    public void testWrongMasterKeyRejected() throws Exception {
        byte[] enc = encrypt("a.txt", TestFiles.randomBytes(1000, 1), false);
        MasterKey other = newMasterKey();
        assertThrows(CorruptFileException.class, () -> decrypt(other, enc), "other locker's key");
    }

    public void testSourceSizeMismatchRejected() {
        byte[] data = TestFiles.randomBytes(5000, 2);
        assertThrows(IOException.class, () -> codec.encrypt(key, Fs4Codec.newFileId(),
                new FileMetadata("a", 4000, 0, false), new ByteArrayInputStream(data), false,
                new ByteArrayOutputStream()), "source longer than declared");
        assertThrows(IOException.class, () -> codec.encrypt(key, Fs4Codec.newFileId(),
                new FileMetadata("a", 6000, 0, false), new ByteArrayInputStream(data), true,
                new ByteArrayOutputStream()), "source shorter than declared");
    }

    public void testNotFs4Rejected() {
        assertThrows(UnsupportedFormatException.class,
                () -> decrypt("hello world, not encrypted".getBytes(StandardCharsets.US_ASCII)), "plain text");
        assertThrows(UnsupportedFormatException.class, () -> decrypt(new byte[0]), "empty");
    }

    public void testUnknownVersionRejected() throws Exception {
        byte[] enc = encrypt("a", new byte[10], false);
        enc[4] = 2;
        assertThrows(UnsupportedFormatException.class, () -> decrypt(enc), "version 2");
    }

    // ------------------------------------------------------------------ tampering

    public void testFlipByteAnywhereDetected() throws Exception {
        byte[] enc = encrypt("dir/file.bin", TestFiles.randomBytes(2 * MIB + 100, 8), false);
        int ds = dataStart(enc);
        int[] positions = { 5, 12, 20, 21, 24, // file id, segment size
                25, 28, // metadata length
                29, ds - 17, ds - 1, // metadata ciphertext and tag
                ds, ds + 1000, ds + SEG_CT - 1, // first segment (incl. its tag)
                ds + SEG_CT, ds + 2 * SEG_CT - 1, // second
                ds + 2 * SEG_CT, enc.length - 17, enc.length - 1 }; // last, partial
        for (int p : positions) {
            byte[] bad = enc.clone();
            bad[p] ^= 0x40;
            assertCorrupt(bad, "flipped byte at " + p);
        }
    }

    public void testFlipByteInCompressedDataDetected() throws Exception {
        byte[] enc = encrypt("a.txt", text(3 * MIB), true);
        int ds = dataStart(enc);
        for (int p : new int[] { ds, ds + (enc.length - ds) / 2, enc.length - 1 }) {
            byte[] bad = enc.clone();
            bad[p] ^= 1;
            assertCorrupt(bad, "compressed, flipped byte at " + p);
        }
    }

    public void testTruncationDetected() throws Exception {
        byte[] enc = encrypt("a.bin", TestFiles.randomBytes(3 * MIB + 10, 9), false);
        int ds = dataStart(enc);
        int[] lengths = { enc.length - 1, enc.length - 16, enc.length - 26, // inside the last segment
                ds + 3 * SEG_CT, // whole last segment removed: cut exactly at a segment boundary
                ds + 2 * SEG_CT, ds + SEG_CT, // more segments removed
                ds + SEG_CT + 5, ds + 10, // mid-segment
                ds, // all data removed
                ds - 1, 30, 29, 27, 24, 10 }; // inside metadata and header
        for (int len : lengths) {
            assertCorrupt(Arrays.copyOf(enc, len), "cut to " + len + " of " + enc.length);
        }
    }

    public void testTruncationAtBoundaryOfExactMultipleDetected() throws Exception {
        // 2 MiB exactly: two full segments, the second flagged last; drop it
        byte[] enc = encrypt("a.bin", TestFiles.randomBytes(2 * MIB, 10), false);
        int ds = dataStart(enc);
        assertEquals((long) ds + 2 * SEG_CT, enc.length, "two segments");
        assertCorrupt(Arrays.copyOf(enc, ds + SEG_CT), "second segment dropped");
    }

    public void testAppendedDataDetected() throws Exception {
        byte[] enc = encrypt("a.bin", TestFiles.randomBytes(MIB + 100, 11), false);
        int ds = dataStart(enc);
        assertCorrupt(concat(enc, new byte[] { 0 }), "one byte appended");
        assertCorrupt(concat(enc, new byte[SEG_CT]), "zero segment appended");
        // a copy of the first segment appended after the end
        assertCorrupt(concat(enc, Arrays.copyOfRange(enc, ds, ds + SEG_CT)), "segment replayed at the end");
        // exact multiple: a full last segment followed by anything
        byte[] exact = encrypt("b.bin", TestFiles.randomBytes(MIB, 12), false);
        int ds2 = dataStart(exact);
        assertCorrupt(concat(exact, Arrays.copyOfRange(exact, ds2, exact.length)), "last segment repeated");
    }

    public void testSwappedAndReorderedSegmentsDetected() throws Exception {
        byte[] enc = encrypt("a.bin", TestFiles.randomBytes(3 * MIB, 13), false);
        int ds = dataStart(enc);
        byte[] s0 = Arrays.copyOfRange(enc, ds, ds + SEG_CT);
        byte[] s1 = Arrays.copyOfRange(enc, ds + SEG_CT, ds + 2 * SEG_CT);
        byte[] s2 = Arrays.copyOfRange(enc, ds + 2 * SEG_CT, ds + 3 * SEG_CT);
        byte[] head = Arrays.copyOf(enc, ds);
        assertArrayEquals(enc, concat(head, s0, s1, s2), "split is right");
        assertCorrupt(concat(head, s1, s0, s2), "first two swapped");
        assertCorrupt(concat(head, s0, s2, s1), "last two swapped");
        assertCorrupt(concat(head, s2, s1, s0), "reversed");
        assertCorrupt(concat(head, s0, s0, s2), "segment duplicated");
        assertCorrupt(concat(head, s0, s2), "middle segment removed");
    }

    public void testSegmentFromAnotherFileDetected() throws Exception {
        byte[] data = TestFiles.randomBytes(2 * MIB + 1, 14);
        byte[] a = encrypt("a.bin", data, false);
        byte[] b = encrypt("a.bin", data, false);
        int ds = dataStart(a);
        byte[] spliced = a.clone();
        System.arraycopy(b, ds, spliced, ds, SEG_CT); // same position, other file (other file key)
        assertCorrupt(spliced, "segment from another file");
        byte[] otherMeta = b.clone();
        System.arraycopy(a, 0, otherMeta, 0, 25); // a's header on b's body
        assertCorrupt(otherMeta, "header from another file");
    }

    public void testStreamingStopsAtBadSegmentAfterGoodOnes() throws Exception {
        byte[] data = TestFiles.randomBytes(3 * MIB, 15);
        byte[] enc = encrypt("a.bin", data, false);
        enc[enc.length - 5] ^= 1; // damage the third (last) segment
        InputStream in = codec.open(key, new ByteArrayInputStream(enc)).content();
        byte[] first = new byte[2 * MIB];
        int got = 0;
        while (got < first.length) {
            got += in.read(first, got, first.length - got);
        }
        assertArrayEquals(Arrays.copyOf(data, 2 * MIB), first, "good segments are readable");
        assertThrows(CorruptFileException.class, () -> in.read(new byte[10]), "bad segment never returned");
    }

    private static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) {
            n += p.length;
        }
        byte[] out = new byte[n];
        int pos = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, pos, p.length);
            pos += p.length;
        }
        return out;
    }
}
