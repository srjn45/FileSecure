package code.srjn.filesecure4.cli;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.CRC32;
import java.util.zip.CheckedInputStream;
import java.util.zip.CheckedOutputStream;

import code.srjn.filesecure4.core.FileMetadata;
import code.srjn.filesecure4.core.Fs4Codec;
import code.srjn.filesecure4.core.MasterKey;

/**
 * lock, unlock and list. Every file goes the same safe way: write {@code .part}, verify it by reading it
 * back, then (in a {@link Batch} with other files) fsync, rename, and only then delete the original (or, on
 * unlock, the encrypted copy). A crash at any point leaves at least one complete copy; the .part files it
 * leaves are removed on the next run.
 */
public final class Operations {

    private static final int VERIFY_BUFFER = 1 << 20;

    private final Workspace ws;
    private final PrintStream out;
    private final int jobs;

    public Operations(Workspace ws, int jobs) {
        this.ws = ws;
        this.out = ws.term.out();
        this.jobs = jobs;
    }

    /** One worker's reusable codec (about 3 MiB of buffers) and read buffer. */
    static final class Worker {
        final Fs4Codec codec = new Fs4Codec();
        final byte[] buf = new byte[VERIFY_BUFFER];
    }

    interface Task<T> {
        void run(T item, Worker w) throws Exception;
    }

    /** Opens the plain bytes of a file to encrypt. */
    interface Source {
        InputStream open() throws IOException;
    }

    /** Fails if the file being encrypted changed meanwhile. */
    interface Check {
        void run() throws IOException;
    }

    /** A protected file to restore, from a FileSecure 4 locker or an old one. */
    interface Locked {
        String path();

        long size();

        long mtimeMillis();

        /** Writes the original bytes to {@code out}, failing if they are not all there. */
        void copyTo(OutputStream out, Worker w) throws IOException;

        /** CRC-32 of the original bytes. */
        long crc(Worker w) throws IOException;

        /** Removes the encrypted copy: the file was restored and checked. */
        void remove() throws IOException;
    }

    /**
     * Runs {@code task} on every item with {@code jobs} workers, then flushes {@code batch}; returns how many
     * failed, in the tasks or in the batch (each is reported).
     */
    <T> int forEach(List<T> items, Progress progress, Batch batch, Task<T> task,
            java.util.function.Function<T, String> name) throws IOException {
        AtomicInteger failed = new AtomicInteger();
        ThreadLocal<Worker> workers = ThreadLocal.withInitial(Worker::new);
        List<Runnable> runs = new ArrayList<>();
        for (T item : items) {
            runs.add(() -> {
                try {
                    task.run(item, workers.get());
                } catch (Exception | Error e) {
                    failed.incrementAndGet();
                    String msg = e.getMessage() != null ? e.getMessage() : e.toString();
                    progress.say("FAILED " + name.apply(item) + ": " + msg);
                    if (e instanceof Error && !(e instanceof AssertionError)) {
                        throw (Error) e;
                    }
                }
            });
        }
        progress.start();
        try {
            if (jobs <= 1 || runs.size() <= 1) {
                for (Runnable r : runs) {
                    r.run();
                }
            } else {
                ExecutorService pool = Executors.newFixedThreadPool(Math.min(jobs, runs.size()), r -> {
                    Thread t = new Thread(r, "worker");
                    t.setDaemon(true);
                    return t;
                });
                try {
                    List<Future<?>> futures = new ArrayList<>();
                    for (Runnable r : runs) {
                        futures.add(pool.submit(r));
                    }
                    for (Future<?> f : futures) {
                        try {
                            f.get();
                        } catch (java.util.concurrent.ExecutionException e) {
                            throw new IOException("a worker stopped: " + e.getCause(), e.getCause());
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            throw new IOException("interrupted");
                        }
                    }
                } finally {
                    pool.shutdownNow();
                }
            }
        } finally {
            // what was written and checked is kept, even if a worker stopped the run
            batch.flush();
            progress.stop();
        }
        return failed.get() + batch.failed();
    }

    void summary(String verb, Progress p, int failed) {
        double s = p.seconds();
        out.println(verb + " " + p.files() + " file" + (p.files() == 1 ? "" : "s") + " (" + Progress.size(p.bytes())
                + ") in " + Progress.duration(s) + ", " + Progress.rate(s > 0 ? p.bytes() / s : 0) + "."
                + (failed > 0 ? " " + failed + " failed (see above); they were left as they were." : ""));
    }

    // ------------------------------------------------------------------ lock

    /**
     * Locks the given files (relative path → file). Creates the locker (asking for a new password) when
     * there is none. Returns the exit code: 0, or 1 if any file failed.
     */
    public int lock(Map<String, Path> sources, boolean compress, boolean dryRun) throws IOException, CliException {
        Workspace.State state = ws.state();
        ws.requireLockable(state);
        if (sources.isEmpty()) {
            out.println("No files to lock.");
            return 0;
        }
        long total = 0;
        for (Path p : sources.values()) {
            total += Files.size(p);
        }
        if (dryRun) {
            for (Map.Entry<String, Path> e : sources.entrySet()) {
                out.println("would lock  " + e.getKey() + "  (" + Progress.size(Files.size(e.getValue())) + ")");
            }
            out.println("Dry run: " + sources.size() + " file" + (sources.size() == 1 ? "" : "s") + " ("
                    + Progress.size(total) + ") would be locked; nothing was changed.");
            return 0;
        }
        ws.cleanStaleParts();
        MasterKey master = state == Workspace.State.V4 ? ws.unlock() : ws.createLocker();
        try {
            Map<String, List<Entry>> index = ws.scan(master).byPath();
            Progress progress = new Progress(ws.term, sources.size(), total);
            Batch batch = new Batch(progress);
            List<Map.Entry<String, Path>> items = new ArrayList<>(sources.entrySet());
            int failed = forEach(items, progress, batch,
                    (item, w) -> lockOne(master, item.getKey(), item.getValue(), index.get(item.getKey()), compress,
                            progress, w, batch),
                    Map.Entry::getKey);
            summary("Locked", progress, failed);
            return failed > 0 ? 1 : 0;
        } finally {
            master.destroy();
        }
    }

    private void lockOne(MasterKey master, String rel, Path src, List<Entry> existing, boolean compress,
            Progress progress, Worker w, Batch batch)
            throws IOException {
        BasicFileAttributes before = Files.readAttributes(src, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!before.isRegularFile()) {
            throw new IOException("not a regular file");
        }
        if (existing != null) {
            // already in the locker: an earlier run was cut off after saving it, or it's a new file by that name
            long crc = SafeIo.crc(src, w.buf);
            for (Entry e : existing) {
                if (e.meta.size() == before.size()
                        && Workspace.contentCrc(w.codec, master, e.file, e.meta) == crc) {
                    Files.delete(src);
                    progress.addBytes(before.size());
                    progress.fileDone();
                    progress.say("Locked      " + rel + " (it was already in the locker; removed the original)");
                    return;
                }
            }
            throw new IOException("a different file by this name is already in the locker; unlock that first");
        }

        store(master, rel, before.size(), before.lastModifiedTime().toMillis(),
                () -> Files.newInputStream(src), compress, () -> {
                    BasicFileAttributes after = Files.readAttributes(src, BasicFileAttributes.class,
                            LinkOption.NOFOLLOW_LINKS);
                    if (after.size() != before.size() || !after.lastModifiedTime().equals(before.lastModifiedTime())) {
                        throw new IOException("it changed while it was being locked; left as it was");
                    }
                }, progress, w, batch, written -> {
                    Files.delete(src);
                    progress.fileDone();
                    progress.say("Locked      " + rel + (written.compressed() ? " (compressed)" : ""));
                });
    }

    /** What to do once a stored file is safely in the locker. */
    interface Stored {
        void run(FileMetadata written) throws IOException;
    }

    /**
     * Encrypts {@code source} into a new {@code .part} file in the locker, reads it back and compares, then
     * hands it to {@code batch}. Once the batch has made it durable under its real name, {@code unchanged}
     * is checked again and {@code done} runs (it deletes what was stored). If the source changed meanwhile,
     * the encrypted copy is removed instead and the source kept. On failure nothing is left behind.
     */
    void store(MasterKey master, String rel, long size, long mtimeMillis, Source source, boolean compress,
            Check unchanged, Progress progress, Worker w, Batch batch, Stored done) throws IOException {
        byte[] id = Fs4Codec.newFileId();
        Path fin = ws.secureDir.resolve(Fs4Codec.fileName(id));
        Path part = fin.resolveSibling(SafeIo.name(fin) + SafeIo.PART);
        FileMetadata meta = new FileMetadata(rel, size, mtimeMillis, false);
        CRC32 crc = new CRC32();
        FileMetadata written;
        try {
            try (InputStream in = new CheckedInputStream(new SafeIo.CountingInput(source.open(), progress), crc);
                    FileChannel ch = FileChannel.open(part, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                OutputStream o = Channels.newOutputStream(ch);
                written = w.codec.encrypt(master, id, meta, in, compress, o);
            }
            long check = Workspace.contentCrc(w.codec, master, part, written);
            if (check != crc.getValue()) {
                throw new IOException("verification failed: the encrypted copy doesn't match; the original is kept");
            }
            unchanged.run();
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(part);
            throw e;
        }
        FileMetadata stored = written;
        batch.add(rel, part, fin, size, () -> {
            try {
                unchanged.run();
            } catch (IOException e) {
                Files.deleteIfExists(fin);
                throw e;
            }
            done.run(stored);
        });
    }

    // ------------------------------------------------------------------ unlock

    /**
     * Restores the given entries to their original paths; with {@code keep} the encrypted copies stay.
     * A file that is already there with the same content counts as restored; a different one is never
     * overwritten. Returns 0, or 1 if any file failed.
     */
    public int unlock(MasterKey master, List<Entry> entries, boolean keep, boolean dryRun) throws IOException {
        if (entries.isEmpty()) {
            out.println("No files to unlock.");
            return 0;
        }
        Map<String, List<Entry>> byPath = new java.util.TreeMap<>();
        long total = 0;
        for (Entry e : entries) {
            byPath.computeIfAbsent(e.path(), k -> new ArrayList<>()).add(e);
            total += e.meta.size();
        }
        if (dryRun) {
            int clashes = 0;
            for (Entry e : entries) {
                boolean exists = Files.exists(ws.target(e.path()), LinkOption.NOFOLLOW_LINKS);
                clashes += exists ? 1 : 0;
                out.println("would unlock  " + e.path() + "  (" + Progress.size(e.meta.size()) + ")"
                        + (exists ? "  -- a file is already there: kept if identical, else not overwritten" : ""));
            }
            out.println("Dry run: " + entries.size() + " file" + (entries.size() == 1 ? "" : "s") + " ("
                    + Progress.size(total) + ") would be unlocked" + (keep ? ", keeping the encrypted copies" : "")
                    + "; nothing was changed.");
            return clashes > 0 ? 1 : 0;
        }
        ws.cleanStaleParts();
        Progress progress = new Progress(ws.term, entries.size(), total);
        Batch batch = new Batch(progress);
        List<Map.Entry<String, List<Entry>>> items = new ArrayList<>(byPath.entrySet());
        int failed = forEach(items, progress, batch, (item, w) -> {
            Path target = ws.target(item.getKey());
            boolean first = true;
            for (Entry e : item.getValue()) {
                if (!first) {
                    batch.flush(); // the next copy of this path must see the one restored before it
                }
                first = false;
                restoreOne(new LockedV4(master, e), target, keep, progress, w, batch, null);
            }
        }, Map.Entry::getKey);
        summary("Unlocked", progress, failed);
        return failed > 0 ? 1 : 0;
    }

    private static final class LockedV4 implements Locked {
        private final MasterKey master;
        private final Entry e;

        LockedV4(MasterKey master, Entry e) {
            this.master = master;
            this.e = e;
        }

        @Override
        public String path() {
            return e.path();
        }

        @Override
        public long size() {
            return e.meta.size();
        }

        @Override
        public long mtimeMillis() {
            return e.meta.mtimeMillis();
        }

        @Override
        public void copyTo(OutputStream out, Worker w) throws IOException {
            try (InputStream in = Files.newInputStream(e.file)) {
                Fs4Codec.Decryption d = w.codec.open(master, in);
                if (!d.metadata().path().equals(e.path())) {
                    throw new IOException("the encrypted file changed since it was listed");
                }
                d.decryptTo(out);
            }
        }

        @Override
        public long crc(Worker w) throws IOException {
            return Workspace.contentCrc(w.codec, master, e.file, e.meta);
        }

        @Override
        public void remove() throws IOException {
            Files.delete(e.file);
        }
    }

    /**
     * Restores one file next to {@code target} as a .part file and checks it, then hands it to
     * {@code batch}. Once the batch has made it durable as {@code target}, the encrypted copy is removed
     * (without {@code keep}) and {@code removed} runs, if given.
     */
    void restoreOne(Locked e, Path target, boolean keep, Progress progress, Worker w, Batch batch,
            Batch.Commit removed) throws IOException {
        String rel = e.path();
        if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
            if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS) && Files.size(target) == e.size()
                    && SafeIo.crc(target, w.buf) == e.crc(w)) {
                if (!keep) {
                    e.remove();
                    if (removed != null) {
                        removed.run();
                    }
                }
                progress.addBytes(e.size());
                progress.fileDone();
                progress.say("Unlocked    " + rel + " (it was already there)");
                return;
            }
            throw new IOException("a different file is already at " + rel + "; not overwritten");
        }
        Path parent = target.getParent();
        Files.createDirectories(parent);
        Path part = target.resolveSibling(SafeIo.name(target) + SafeIo.RESTORE_PART);
        CRC32 crc = new CRC32();
        try {
            try (FileChannel ch = FileChannel.open(part, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING)) {
                e.copyTo(new CheckedOutputStream(new SafeIo.CountingOutput(Channels.newOutputStream(ch), progress),
                        crc), w);
            }
            Files.setLastModifiedTime(part, FileTime.fromMillis(e.mtimeMillis()));
            if (Files.size(part) != e.size() || SafeIo.crc(part, w.buf) != crc.getValue()) {
                throw new IOException("verification failed: the restored file doesn't read back the same; "
                        + "the encrypted copy is kept");
            }
        } catch (IOException | RuntimeException ex) {
            Files.deleteIfExists(part);
            throw ex;
        }
        batch.add(rel, part, target, e.size(), () -> {
            if (!keep) {
                e.remove();
                if (removed != null) {
                    removed.run();
                }
            }
            progress.fileDone();
            progress.say("Unlocked    " + rel);
        });
    }

    // ------------------------------------------------------------------ list

    /** Prints the entries: size, modification time, a 'z' for compressed, path. */
    public void list(List<Entry> entries) {
        printFiles(entries);
        printTotal(entries);
    }

    /**
     * Prints one level of the locker: the subfolders of {@code folder} ("" for the top), each with the size
     * and number of all files below it, then its own files. {@code entries} are all those at or below it.
     */
    public void listFolder(String folder, List<Entry> entries) {
        int start = folder.isEmpty() ? 0 : folder.length() + 1;
        Map<String, long[]> folders = new java.util.TreeMap<>(); // path: files, bytes
        List<Entry> files = new ArrayList<>();
        for (Entry e : entries) {
            int slash = e.path().indexOf('/', start);
            if (slash < 0) {
                files.add(e);
            } else {
                long[] sum = folders.computeIfAbsent(e.path().substring(0, slash), k -> new long[2]);
                sum[0]++;
                sum[1] += e.meta.size();
            }
        }
        for (Map.Entry<String, long[]> d : folders.entrySet()) {
            long n = d.getValue()[0];
            out.println(String.format("%10s  %-16s    %s/", Progress.size(d.getValue()[1]),
                    n + " file" + (n == 1 ? "" : "s"), d.getKey()));
        }
        printFiles(files);
        printTotal(entries);
    }

    private void printFiles(List<Entry> entries) {
        SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd HH:mm");
        for (Entry e : entries) {
            out.println(String.format("%10s  %s %s  %s", Progress.size(e.meta.size()),
                    f.format(new Date(e.meta.mtimeMillis())), e.meta.compressed() ? "z" : " ", e.path()));
        }
    }

    private void printTotal(List<Entry> entries) {
        long total = 0;
        for (Entry e : entries) {
            total += e.meta.size();
        }
        out.println(entries.size() + " file" + (entries.size() == 1 ? "" : "s") + ", " + Progress.size(total) + ".");
    }
}
