package code.srjn.test.legacy;

import static code.srjn.test.Assert.assertEquals;
import static code.srjn.test.Assert.assertFalse;
import static code.srjn.test.Assert.assertTrue;
import static code.srjn.test.Assert.assertThrows;

import code.srjn.filesecure4.legacy.LegacyFormatException;
import code.srjn.filesecure4.legacy.LegacyLockers;
import code.srjn.filesecure4.legacy.LegacyReader;
import code.srjn.filesecure4.legacy.LegacyVersion;
import code.srjn.test.TestFiles;

import java.io.File;
import java.io.FileOutputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.List;

/** records.ser is read through an allow-list: anything a release did not write is rejected unread. */
public class SafeDeserializationTest {

    public void testDisallowedScramblerRejectedBeforeItsCodeRuns() throws Exception {
        Path dir = TestFiles.tempDir("evil");
        try {
            File marker = dir.resolve("pwned").toFile();
            List<Object> list = new ArrayList<Object>();
            list.add(new code.srjn.filesecure3.bean.Record("./a.txt", "1.encrypt", new EvilSecure(marker.getPath()),
                    "key".toCharArray()));
            write(dir, list);
            LegacyFormatException e = assertThrows(LegacyFormatException.class,
                    () -> LegacyLockers.open(dir.toFile()), "evil scrambler must be rejected");
            assertTrue(e.getMessage().contains(EvilSecure.class.getName()), "message names the class: " + e.getMessage());
            assertFalse(marker.exists(), "the disallowed class's readObject must not have run");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    public void testDisallowedClassesRejected() throws Exception {
        Object[] tops = { listOf(new Date()), new HashMap<String, String>(), listOf(new Payload()) };
        for (Object top : tops) {
            Path dir = TestFiles.tempDir("disallowed");
            try {
                write(dir, top);
                assertThrows(LegacyFormatException.class, () -> LegacyLockers.open(dir.toFile()),
                        "should reject " + top.getClass().getName());
            } finally {
                TestFiles.deleteRecursively(dir);
            }
        }
    }

    public void testAllowedButWrongShapeRejected() throws Exception {
        Path dir = TestFiles.tempDir("shape");
        try {
            write(dir, "just a string");
            assertThrows(LegacyFormatException.class, () -> LegacyLockers.open(dir.toFile()), "a String is no list");

            List<Object> mixed = new ArrayList<Object>();
            mixed.add(new code.srjn.filesecure.bean.Record("./a", "1.encrypt",
                    new code.srjn.filesecure.secure.impl.RevertFileSecure()));
            mixed.add(new code.srjn.filesecure2.bean.Record("./b", "2.encrypt",
                    new code.srjn.filesecure2.secure.impl.RevertFileSecure()));
            write(dir, mixed);
            assertThrows(LegacyFormatException.class, () -> LegacyLockers.open(dir.toFile()), "mixed versions");

            List<Object> pk = new ArrayList<Object>();
            pk.add(new code.srjn.filesecure3.bean.Record("./a", "1.encrypt",
                    new code.srjn.filesecure3.secure.impl.PrivateKeyFileSecure("k".toCharArray()), "k".toCharArray()));
            write(dir, pk);
            assertThrows(LegacyFormatException.class, () -> LegacyLockers.open(dir.toFile()),
                    "no release scrambled with PrivateKeyFileSecure");

            Files.write(dir.resolve(LegacyLockers.RECORDS_FILE), new byte[] { 1, 2, 3, 4, 5 });
            assertThrows(LegacyFormatException.class, () -> LegacyLockers.open(dir.toFile()), "garbage");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    public void testEmptyRecordsFile() throws Exception {
        Path dir = TestFiles.tempDir("empty");
        try {
            assertFalse(LegacyLockers.isLegacyLocker(dir.toFile()), "no records.ser yet");
            // The old releases' readRecords() leaves a 0-byte records.ser behind.
            Files.write(dir.resolve(LegacyLockers.RECORDS_FILE), new byte[0]);
            assertTrue(LegacyLockers.isLegacyLocker(dir.toFile()), "records.ser present");
            LegacyReader r = LegacyLockers.open(dir.toFile());
            assertEquals(0, r.listRecords().size(), "no records");
            assertEquals(null, r.version(), "no version for an empty locker");

            write(dir, new ArrayList<Object>());
            assertEquals(0, LegacyLockers.open(dir.toFile()).listRecords().size(), "empty list");
            assertEquals(null, LegacyLockers.detectVersion(dir.toFile()), "no version for an empty list");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    public void testVersionDetectedFromRecordClass() throws Exception {
        Path dir = TestFiles.tempDir("detect");
        try {
            write(dir, listOf(new code.srjn.filesecure.bean.Record("./a", "1.encrypt",
                    new code.srjn.filesecure.secure.impl.RevertFileSecure())));
            assertEquals(LegacyVersion.V1, LegacyLockers.detectVersion(dir.toFile()), "v1");
            write(dir, listOf(new code.srjn.filesecure2.bean.Record("./a", "1.encrypt",
                    new code.srjn.filesecure2.secure.impl.RevertFileSecure())));
            assertEquals(LegacyVersion.V2, LegacyLockers.detectVersion(dir.toFile()), "v2");
            write(dir, listOf(new code.srjn.filesecure3.bean.Record("./a", "1.encrypt",
                    new code.srjn.filesecure3.secure.impl.RevertFileSecure(), "k".toCharArray())));
            assertEquals(LegacyVersion.V3, LegacyLockers.detectVersion(dir.toFile()), "v3");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    private static List<Object> listOf(Object o) {
        List<Object> l = new ArrayList<Object>();
        l.add(o);
        return l;
    }

    private static void write(Path dir, Object top) throws Exception {
        try (ObjectOutputStream out = new ObjectOutputStream(
                new FileOutputStream(dir.resolve(LegacyLockers.RECORDS_FILE).toFile()))) {
            out.writeObject(top);
        }
    }

    /** Any serializable class outside the allow-list. */
    static class Payload implements Serializable {
        private static final long serialVersionUID = 1L;
    }
}
