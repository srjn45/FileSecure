package code.srjn.filesecure3.menuaction;

import code.srjn.filesecure3.secure.FileSecure;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static code.srjn.filesecure3.Secure.KB;

/**
 * The v3 scrambling, streamed: the file is cut into chunks of (key char x 1 KiB), cycling through the
 * key, and each chunk is passed through the {@link FileSecure}. The result is written to
 * {@code <target>.part} and then renamed to {@code <target>}. With {@code sync} it is flushed to disk
 * before the rename; without it, the caller flushes many files at once with {@link #syncAll} before
 * deleting anything the new files replace.
 */
public final class ChunkedTransform {

    /** Suffix of a file still being written. */
    public static final String PART_SUFFIX = ".part";

    private ChunkedTransform() {
    }

    /**
     * Checks that the key can be used: not null, not empty and with no NUL character (a NUL would mean
     * a chunk of 0 bytes).
     */
    public static void checkKey(char[] key) {
        if (key == null || key.length == 0) {
            throw new IllegalArgumentException("Secret key must not be empty");
        }
        for (char c : key) {
            if (c == 0) {
                throw new IllegalArgumentException("Secret key must not contain a NUL character");
            }
        }
    }

    /** A buffer large enough for the largest chunk the key needs; reuse it for every file. */
    public static byte[] newBuffer(char[] key) {
        checkKey(key);
        int max = 0;
        for (char c : key) {
            max = Math.max(max, c);
        }
        return new byte[KB * max];
    }

    /**
     * Encrypts ({@code encrypt} true) or decrypts {@code source} into {@code target}, via
     * {@code target.part}. On failure the .part file is removed and the target is left as it was.
     */
    public static void transform(Path source, Path target, char[] key, FileSecure secure, boolean encrypt,
            byte[] buffer) throws IOException {
        transform(source, target, key, secure, encrypt, buffer, true);
    }

    /** As {@link #transform(Path, Path, char[], FileSecure, boolean, byte[])}; {@code sync} false skips the fsync. */
    public static void transform(Path source, Path target, char[] key, FileSecure secure, boolean encrypt,
            byte[] buffer, boolean sync) throws IOException {
        checkKey(key);
        Path parent = target.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path part = partPath(target);
        boolean done = false;
        try {
            try (FileChannel in = FileChannel.open(source, StandardOpenOption.READ);
                    FileChannel out = FileChannel.open(part, StandardOpenOption.WRITE,
                            StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING)) {
                int i = 0;
                while (true) {
                    int size = KB * key[i];
                    int n = readFully(in, buffer, size);
                    if (n == 0) {
                        break;
                    }
                    if (encrypt) {
                        secure.encrypt(buffer, 0, n);
                    } else {
                        secure.decrypt(buffer, 0, n);
                    }
                    ByteBuffer bb = ByteBuffer.wrap(buffer, 0, n);
                    while (bb.hasRemaining()) {
                        out.write(bb);
                    }
                    if (n < size) {
                        break;
                    }
                    i = (i + 1) % key.length;
                }
                if (sync) {
                    out.force(true);
                }
            }
            moveReplacing(part, target);
            done = true;
        } finally {
            if (!done) {
                Files.deleteIfExists(part);
            }
        }
    }

    /** How many fsyncs run at once: a disk handles many outstanding flushes far better than one by one. */
    private static final int SYNC_THREADS = 64;

    /**
     * Flushes the files, many at once, and then the folders holding them (so their renames are on disk
     * too). Throws if any file could not be flushed.
     */
    public static void syncAll(Collection<Path> files) throws IOException {
        if (files.isEmpty()) {
            return;
        }
        Set<Path> dirs = new LinkedHashSet<>();
        for (Path f : files) {
            Path d = f.toAbsolutePath().getParent();
            if (d != null) {
                dirs.add(d);
            }
        }
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(SYNC_THREADS, files.size()), r -> {
            Thread t = new Thread(r, "fsync");
            t.setDaemon(true);
            return t;
        });
        try {
            List<Future<?>> running = new ArrayList<>();
            for (Path f : files) {
                running.add(pool.submit(() -> {
                    try (FileChannel ch = FileChannel.open(f, StandardOpenOption.WRITE)) {
                        ch.force(true);
                    }
                    return null;
                }));
            }
            waitAll(running, true);
            running.clear();
            for (Path d : dirs) {
                running.add(pool.submit(() -> {
                    try (FileChannel ch = FileChannel.open(d, StandardOpenOption.READ)) {
                        ch.force(true);
                    } catch (IOException | RuntimeException e) {
                        // Windows can't open a folder as a file; NTFS journals the rename anyway
                    }
                    return null;
                }));
            }
            waitAll(running, false);
        } finally {
            pool.shutdown();
        }
    }

    private static void waitAll(List<Future<?>> running, boolean rethrow) throws IOException {
        IOException first = null;
        for (Future<?> f : running) {
            try {
                f.get();
            } catch (ExecutionException e) {
                if (first == null) {
                    Throwable c = e.getCause();
                    first = c instanceof IOException ? (IOException) c : new IOException(c.toString(), c);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted");
            }
        }
        if (first != null && rethrow) {
            throw first;
        }
    }

    public static Path partPath(Path target) {
        return target.resolveSibling(target.getFileName().toString() + PART_SUFFIX);
    }

    /** Renames {@code from} to {@code to}, replacing {@code to}; atomically when the file system allows. */
    public static void moveReplacing(Path from, Path to) throws IOException {
        try {
            Files.move(from, to, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(from, to, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /**
     * Turns a stored path into one for this platform: both {@code \} and {@code /} become the platform
     * separator, so lockers made on Windows restore on Linux and the other way round.
     */
    public static String normalizePath(String path) {
        return path.replace('\\', File.separatorChar).replace('/', File.separatorChar);
    }

    /** Reads until {@code size} bytes are in the buffer or the end of the file; returns the count. */
    private static int readFully(FileChannel in, byte[] buffer, int size) throws IOException {
        ByteBuffer bb = ByteBuffer.wrap(buffer, 0, size);
        while (bb.hasRemaining()) {
            if (in.read(bb) < 0) {
                break;
            }
        }
        return bb.position();
    }
}
