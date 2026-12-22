package code.srjn.test.v3;

import static code.srjn.test.Assert.assertArrayEquals;
import static code.srjn.test.Assert.assertEquals;
import static code.srjn.test.Assert.assertFalse;
import static code.srjn.test.Assert.assertTrue;

import code.srjn.test.TestFiles;
import code.srjn.test.TestFiles.RunResult;

import java.io.File;
import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Smoke test: a file survives a round trip through v3 EncryptFiles / DecryptFiles. */
public class V3SmokeTest {

    public void testRoundTripSingleFile() throws Exception {
        Path dir = TestFiles.tempDir("v3smoke");
        try {
            // 300 KiB with key "ab": chunks of 97 KiB and 98 KiB, cycling, ending in a partial chunk.
            byte[] original = TestFiles.randomBytes(300 * 1024 + 123, 42);
            Path plain = dir.resolve("data.bin");
            Files.write(plain, original);

            RunResult enc = TestFiles.runJava(dir.toFile(), V3SmokeMain.class.getName(),
                    "encrypt", "ab", "." + File.separator + "data.bin");
            assertEquals(0, enc.exitCode, "encrypt exit code; output:\n" + enc.output);
            assertFalse(Files.exists(plain), "original should be deleted after encryption");
            assertTrue(Files.size(dir.resolve("records.ser")) > 0, "records.ser should be written");

            List<Path> encrypted = encryptedFiles(dir.resolve("secure"));
            assertEquals(1, encrypted.size(), "number of .encrypt files");
            byte[] scrambled = Files.readAllBytes(encrypted.get(0));
            assertEquals(original.length, scrambled.length, "encrypted size");
            assertFalse(Arrays.equals(original, scrambled), "encrypted bytes should differ from the original");

            RunResult dec = TestFiles.runJava(dir.toFile(), V3SmokeMain.class.getName(), "decrypt", "ab");
            assertEquals(0, dec.exitCode, "decrypt exit code; output:\n" + dec.output);
            assertTrue(Files.exists(plain), "original should be restored");
            assertArrayEquals(original, Files.readAllBytes(plain), "restored bytes");
            assertEquals(0, encryptedFiles(dir.resolve("secure")).size(), ".encrypt files left after restore");
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    private static List<Path> encryptedFiles(Path secureDir) throws IOException {
        List<Path> out = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(secureDir, "*.encrypt")) {
            for (Path p : ds) {
                out.add(p);
            }
        }
        return out;
    }
}
