package code.srjn.filesecure4.cli;

import java.io.FilterInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.zip.CRC32;

/** File helpers for crash safety: rename into place, fsync folders, checksums, byte counting. */
final class SafeIo {

    /** Suffix of a file being written; it only becomes the real file by a rename after an fsync. */
    static final String PART = ".part";
    /** Suffix of a file being restored next to its final place (so stale ones are recognisably ours). */
    static final String RESTORE_PART = ".fs4.part";

    private SafeIo() {
    }

    /**
     * Renames {@code from} to {@code to}, atomically where the file system can, and never over an existing
     * file. (An atomic rename replaces silently on POSIX, so the check comes first; the tool is the only
     * writer of these names.)
     */
    static void moveNew(Path from, Path to) throws IOException {
        if (Files.exists(to, LinkOption.NOFOLLOW_LINKS)) {
            throw new FileAlreadyExistsException(to.toString());
        }
        try {
            Files.move(from, to, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(from, to);
        }
    }

    /** Flushes a folder's entries (the renames in it) to disk. Not possible on Windows: there it's a no-op. */
    static void fsyncDir(Path dir) {
        try (FileChannel ch = FileChannel.open(dir, StandardOpenOption.READ)) {
            ch.force(true);
        } catch (IOException | RuntimeException e) {
            // Windows can't open a folder as a file; NTFS journals the rename anyway
        }
    }

    /** CRC-32 of a whole file. */
    static long crc(Path file, byte[] buf) throws IOException {
        CRC32 crc = new CRC32();
        try (InputStream in = Files.newInputStream(file)) {
            int n;
            while ((n = in.read(buf)) > 0) {
                crc.update(buf, 0, n);
            }
        }
        return crc.getValue();
    }

    static String name(Path p) {
        return p.getFileName().toString();
    }

    /** An input stream that tells the progress line how many bytes went through. */
    static final class CountingInput extends FilterInputStream {
        private final Progress progress;

        CountingInput(InputStream in, Progress progress) {
            super(in);
            this.progress = progress;
        }

        @Override
        public int read() throws IOException {
            int b = in.read();
            if (b >= 0) {
                progress.addBytes(1);
            }
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int n = in.read(b, off, len);
            if (n > 0) {
                progress.addBytes(n);
            }
            return n;
        }
    }

    /** An output stream that tells the progress line how many bytes went through. */
    static final class CountingOutput extends FilterOutputStream {
        private final Progress progress;

        CountingOutput(OutputStream out, Progress progress) {
            super(out);
            this.progress = progress;
        }

        @Override
        public void write(int b) throws IOException {
            out.write(b);
            progress.addBytes(1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            out.write(b, off, len);
            progress.addBytes(len);
        }
    }

    /** Discards everything (for verifying by checksum). */
    static final class NullOutput extends OutputStream {
        @Override
        public void write(int b) {
        }

        @Override
        public void write(byte[] b, int off, int len) {
        }
    }
}
