package code.srjn.filesecure4.cli;

import static code.srjn.test.Assert.assertEquals;
import static code.srjn.test.Assert.assertFalse;
import static code.srjn.test.Assert.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import code.srjn.test.TestFiles;
import code.srjn.test.v4.ScriptedTerminal;

/**
 * The batched flush: nothing gets its real name, and nothing is deleted, before its batch is on disk.
 * (In this package to reach the package-private {@link Batch}.)
 */
public class BatchTest {

    interface Body {
        void run(Path dir, ScriptedTerminal term, Progress progress) throws Exception;
    }

    private static void inTemp(Body body) throws Exception {
        Path dir = TestFiles.tempDir("batch");
        try {
            ScriptedTerminal term = new ScriptedTerminal();
            body.run(dir, term, new Progress(term, 0, 0));
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    private static Path part(Path dir, String name) throws IOException {
        Path p = dir.resolve(name + SafeIo.PART);
        Files.write(p, name.getBytes(StandardCharsets.UTF_8));
        return p;
    }

    public void testNothingIsRenamedOrCommittedBeforeTheFlush() throws Exception {
        inTemp((dir, term, progress) -> {
            Batch batch = new Batch(progress);
            List<String> committed = Collections.synchronizedList(new ArrayList<>());
            for (int i = 0; i < 10; i++) {
                String name = "f" + i;
                batch.add(name, part(dir, name), dir.resolve(name), 1, () -> committed.add(name));
            }
            // the state a crash would leave: only .part files, so every original would still be in place
            assertTrue(committed.isEmpty(), "no commit before the flush");
            for (int i = 0; i < 10; i++) {
                assertTrue(Files.exists(dir.resolve("f" + i + SafeIo.PART)), ".part kept until the flush");
                assertFalse(Files.exists(dir.resolve("f" + i)), "no real name until the flush");
            }

            batch.flush();
            assertEquals(10, committed.size(), "every commit ran");
            for (int i = 0; i < 10; i++) {
                assertEquals("f" + i, new String(Files.readAllBytes(dir.resolve("f" + i)), StandardCharsets.UTF_8),
                        "renamed with its content");
                assertFalse(Files.exists(dir.resolve("f" + i + SafeIo.PART)), ".part gone");
            }
            assertEquals(0, batch.failed(), "no failures");
        });
    }

    public void testFlushesWhenFull() throws Exception {
        inTemp((dir, term, progress) -> {
            Batch batch = new Batch(progress, 3, Long.MAX_VALUE);
            List<String> committed = new ArrayList<>();
            for (int i = 0; i < 7; i++) {
                String name = "f" + i;
                batch.add(name, part(dir, name), dir.resolve(name), 1, () -> committed.add(name));
            }
            assertEquals(6, committed.size(), "two full batches of 3 flushed on their own");
            batch.flush();
            assertEquals(7, committed.size(), "the rest on the last flush");
        });
    }

    public void testFlushesWhenEnoughBytes() throws Exception {
        inTemp((dir, term, progress) -> {
            Batch batch = new Batch(progress, 1000, 100);
            List<String> committed = new ArrayList<>();
            batch.add("a", part(dir, "a"), dir.resolve("a"), 60, () -> committed.add("a"));
            assertTrue(committed.isEmpty(), "under the byte limit");
            batch.add("b", part(dir, "b"), dir.resolve("b"), 60, () -> committed.add("b"));
            assertEquals(2, committed.size(), "flushed once over the byte limit");
        });
    }

    public void testExistingTargetIsNeverOverwritten() throws Exception {
        inTemp((dir, term, progress) -> {
            Batch batch = new Batch(progress);
            Files.write(dir.resolve("taken"), "someone else's".getBytes(StandardCharsets.UTF_8));
            List<String> committed = new ArrayList<>();
            batch.add("taken", part(dir, "taken"), dir.resolve("taken"), 1, () -> committed.add("taken"));
            batch.add("free", part(dir, "free"), dir.resolve("free"), 1, () -> committed.add("free"));
            batch.flush();

            assertEquals(Collections.singletonList("free"), committed, "only the free one committed");
            assertEquals("someone else's",
                    new String(Files.readAllBytes(dir.resolve("taken")), StandardCharsets.UTF_8), "not overwritten");
            assertFalse(Files.exists(dir.resolve("taken" + SafeIo.PART)), "its .part removed");
            assertEquals(1, batch.failed(), "counted as failed");
            assertTrue(term.output().contains("FAILED taken"), "reported: " + term.output());
        });
    }

    public void testFailingCommitDoesNotStopTheOthers() throws Exception {
        inTemp((dir, term, progress) -> {
            Batch batch = new Batch(progress);
            List<String> committed = new ArrayList<>();
            batch.add("bad", part(dir, "bad"), dir.resolve("bad"), 1, () -> {
                throw new IOException("could not delete the original");
            });
            batch.add("good", part(dir, "good"), dir.resolve("good"), 1, () -> committed.add("good"));
            batch.flush();

            assertEquals(Collections.singletonList("good"), committed, "the good one committed");
            assertEquals(1, batch.failed(), "the bad one counted");
            assertTrue(term.output().contains("FAILED bad: could not delete the original"), term.output());
        });
    }

    public void testSyncAllReportsFilesThatCannotBeFlushed() throws Exception {
        inTemp((dir, term, progress) -> {
            Path ok = part(dir, "ok");
            Path missing = dir.resolve("missing");
            java.util.Map<Path, IOException> failed = SafeIo.syncAll(java.util.Arrays.asList(ok, missing));
            assertEquals(1, failed.size(), "one failure: " + failed);
            assertTrue(failed.containsKey(missing), "the missing file");
        });
    }
}
