package code.srjn.filesecure4.cli;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Makes written files durable in batches instead of one by one.
 *
 * <p>A file is written and checked under its {@code .part} name, then handed to the batch. When the batch
 * is full (or on {@link #flush}), every {@code .part} file in it is fsynced, many at once; each is renamed
 * to its real name; the folders holding them are fsynced; and only then does each file's {@link Commit}
 * run, which deletes what the new file replaces (the original on lock, the encrypted copy on unlock).
 *
 * <p>So the rule stays as it was with one fsync per file: a real name always means a complete file on
 * disk, and nothing is deleted before its replacement is there. A crash before a flush leaves only
 * {@code .part} files, which the next run removes, and every original in place.
 */
final class Batch {

    /** A flush happens once this many files are waiting... */
    static final int MAX_FILES = 256;
    /** ...or this many bytes, whichever comes first. */
    static final long MAX_BYTES = 256L << 20;

    /** What to do once a file is safely on disk under its real name. */
    interface Commit {
        void run() throws IOException;
    }

    private static final class Pending {
        final String name;
        final Path part;
        final Path fin;
        final Commit commit;

        Pending(String name, Path part, Path fin, Commit commit) {
            this.name = name;
            this.part = part;
            this.fin = fin;
            this.commit = commit;
        }
    }

    private final Progress progress;
    private final int maxFiles;
    private final long maxBytes;
    private final List<Pending> pending = new ArrayList<>();
    private long bytes;
    private int failed;

    Batch(Progress progress) {
        this(progress, MAX_FILES, MAX_BYTES);
    }

    Batch(Progress progress, int maxFiles, long maxBytes) {
        this.progress = progress;
        this.maxFiles = maxFiles;
        this.maxBytes = maxBytes;
    }

    /**
     * Adds a written and checked {@code part} file that is to become {@code fin}; {@code commit} runs once
     * it has. May flush the batch (and so run other files' commits) before returning.
     */
    synchronized void add(String name, Path part, Path fin, long size, Commit commit) {
        pending.add(new Pending(name, part, fin, commit));
        bytes += size;
        if (pending.size() >= maxFiles || bytes >= maxBytes) {
            flush();
        }
    }

    /** Makes every waiting file durable and runs its commit. Failures are reported and counted, never thrown. */
    synchronized void flush() {
        if (pending.isEmpty()) {
            return;
        }
        List<Pending> items = new ArrayList<>(pending);
        pending.clear();
        bytes = 0;

        List<Path> parts = new ArrayList<>();
        for (Pending p : items) {
            parts.add(p.part);
        }
        Map<Path, IOException> notSynced = SafeIo.syncAll(parts);

        List<Pending> renamed = new ArrayList<>();
        Set<Path> dirs = new LinkedHashSet<>();
        for (Pending p : items) {
            try {
                IOException e = notSynced.get(p.part);
                if (e != null) {
                    throw e;
                }
                SafeIo.moveNew(p.part, p.fin);
                renamed.add(p);
                dirs.add(p.fin.getParent());
            } catch (IOException | RuntimeException e) {
                deleteQuietly(p.part);
                fail(p, e);
            }
        }
        SafeIo.fsyncDirs(dirs);

        for (Pending p : renamed) {
            try {
                p.commit.run();
            } catch (IOException | RuntimeException e) {
                fail(p, e);
            }
        }
    }

    /** How many files failed in flushes so far (each was reported). */
    synchronized int failed() {
        return failed;
    }

    private void fail(Pending p, Exception e) {
        failed++;
        String msg = e.getMessage() != null ? e.getMessage() : e.toString();
        progress.say("FAILED " + p.name + ": " + msg);
    }

    private static void deleteQuietly(Path p) {
        try {
            Files.deleteIfExists(p);
        } catch (IOException e) {
            // a stale .part file is removed by the next run
        }
    }
}
