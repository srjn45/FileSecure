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

import static code.srjn.filesecure3.Secure.KB;

/**
 * The v3 scrambling, streamed: the file is cut into chunks of (key char x 1 KiB), cycling through the
 * key, and each chunk is passed through the {@link FileSecure}. The result is written to
 * {@code <target>.part}, synced to disk, and only then renamed to {@code <target>}, so a crash never
 * leaves a half-written file under the real name.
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
                out.force(true);
            }
            moveReplacing(part, target);
            done = true;
        } finally {
            if (!done) {
                Files.deleteIfExists(part);
            }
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
