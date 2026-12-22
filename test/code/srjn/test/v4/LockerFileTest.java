package code.srjn.test.v4;

import static code.srjn.test.Assert.assertEquals;
import static code.srjn.test.Assert.assertFalse;
import static code.srjn.test.Assert.assertThrows;
import static code.srjn.test.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;

import code.srjn.filesecure4.core.FileMetadata;
import code.srjn.filesecure4.core.Fs4Codec;
import code.srjn.filesecure4.core.LockerFile;
import code.srjn.filesecure4.core.MasterKey;
import code.srjn.filesecure4.core.UnsupportedFormatException;
import code.srjn.filesecure4.core.WrongPasswordException;
import code.srjn.test.TestFiles;

/** locker.fs4: create, unlock, wrong password, change password, tampering. */
public class LockerFileTest {

    static final int FAST = 1000; // iterations for tests that don't check the default

    interface Body {
        void run(Path lockerFile) throws Exception;
    }

    static void inTemp(Body body) throws Exception {
        Path dir = TestFiles.tempDir("locker");
        try {
            body.run(LockerFile.path(dir));
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    public void testCreateAndUnlock() throws Exception {
        inTemp(f -> {
            MasterKey created = LockerFile.create(f, "hunter2".toCharArray(), FAST);
            assertEquals(86L, Files.size(f), "header size");
            assertFalse(Files.exists(f.resolveSibling("locker.fs4.part")), "no .part left");
            LockerFile header = LockerFile.read(f);
            assertEquals(FAST, header.iterations(), "iterations");
            assertTrue(header.unlock("hunter2".toCharArray()).sameKey(created), "same master key");
        });
    }

    public void testDefaultIterations() throws Exception {
        inTemp(f -> {
            MasterKey created = LockerFile.create(f, "pässwörd ✓".toCharArray());
            LockerFile header = LockerFile.read(f);
            assertEquals(600_000, header.iterations(), "default iterations");
            long t0 = System.nanoTime();
            assertTrue(header.unlock("pässwörd ✓".toCharArray()).sameKey(created), "unicode password");
            System.out.printf("      PBKDF2 600k iterations: %d ms%n", (System.nanoTime() - t0) / 1_000_000);
        });
    }

    public void testWrongPasswordRejected() throws Exception {
        inTemp(f -> {
            LockerFile.create(f, "right".toCharArray(), FAST);
            LockerFile header = LockerFile.read(f);
            assertThrows(WrongPasswordException.class, () -> header.unlock("wrong".toCharArray()), "wrong");
            assertThrows(WrongPasswordException.class, () -> header.unlock("Right".toCharArray()), "case");
            assertThrows(IllegalArgumentException.class, () -> header.unlock(new char[0]), "empty");
        });
    }

    public void testEmptyPasswordRejectedOnCreate() throws Exception {
        inTemp(f -> {
            assertThrows(IllegalArgumentException.class, () -> LockerFile.create(f, new char[0], FAST), "empty");
            assertFalse(Files.exists(f), "nothing written");
        });
    }

    public void testPasswordIsNotStored() throws Exception {
        inTemp(f -> {
            LockerFile.create(f, "plaintextpassword".toCharArray(), FAST);
            String raw = new String(Files.readAllBytes(f), StandardCharsets.ISO_8859_1);
            assertFalse(raw.contains("plaintextpassword"), "password must not appear in the header");
        });
    }

    public void testRefusesToOverwrite() throws Exception {
        inTemp(f -> {
            MasterKey first = LockerFile.create(f, "one".toCharArray(), FAST);
            assertThrows(FileAlreadyExistsException.class, () -> LockerFile.create(f, "two".toCharArray(), FAST),
                    "second create");
            assertTrue(LockerFile.read(f).unlock("one".toCharArray()).sameKey(first), "first locker intact");
        });
    }

    public void testChangePasswordKeepsMasterKeyAndFiles() throws Exception {
        inTemp(f -> {
            MasterKey master = LockerFile.create(f, "old".toCharArray(), FAST);
            byte[] id = Fs4Codec.newFileId();
            byte[] data = TestFiles.randomBytes(5000, 1);
            ByteArrayOutputStream enc = new ByteArrayOutputStream();
            new Fs4Codec().encrypt(master, id, new FileMetadata("a.txt", data.length, 0, false),
                    new java.io.ByteArrayInputStream(data), false, enc);

            assertThrows(WrongPasswordException.class,
                    () -> LockerFile.changePassword(f, "nope".toCharArray(), "new".toCharArray(), FAST),
                    "change with wrong old password");
            LockerFile.changePassword(f, "old".toCharArray(), "new".toCharArray(), FAST);
            LockerFile header = LockerFile.read(f);
            assertThrows(WrongPasswordException.class, () -> header.unlock("old".toCharArray()), "old password");
            MasterKey again = header.unlock("new".toCharArray());
            assertTrue(again.sameKey(master), "same master key");

            ByteArrayOutputStream dec = new ByteArrayOutputStream();
            new Fs4Codec().open(again, new java.io.ByteArrayInputStream(enc.toByteArray())).decryptTo(dec);
            code.srjn.test.Assert.assertArrayEquals(data, dec.toByteArray(), "file still opens");
        });
    }

    public void testTamperedHeaderRejected() throws Exception {
        inTemp(f -> {
            LockerFile.create(f, "pw".toCharArray(), FAST);
            byte[] good = Files.readAllBytes(f);
            // the iteration count (low byte only, so the test stays fast), salt, nonce and wrapped key
            for (int i = 9; i < good.length; i++) {
                byte[] bad = good.clone();
                bad[i] ^= 0x01;
                Files.write(f, bad);
                final int at = i;
                assertThrows(IOException.class, () -> LockerFile.read(f).unlock("pw".toCharArray()),
                        "flipped byte " + at);
            }
        });
    }

    public void testUnknownFormatsRejected() throws Exception {
        inTemp(f -> {
            LockerFile.create(f, "pw".toCharArray(), FAST);
            byte[] good = Files.readAllBytes(f);
            byte[] v2 = good.clone();
            v2[4] = 2;
            Files.write(f, v2);
            assertThrows(UnsupportedFormatException.class, () -> LockerFile.read(f), "future version");
            Files.write(f, "records".getBytes(StandardCharsets.US_ASCII));
            assertThrows(UnsupportedFormatException.class, () -> LockerFile.read(f), "garbage");
            Files.write(f, java.util.Arrays.copyOf(good, 50));
            assertThrows(IOException.class, () -> LockerFile.read(f), "cut off");
        });
    }
}
