package code.srjn.filesecure4.legacy;

import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.StandardOpenOption;

/**
 * Streams a file whose consecutive chunks were each byte-reversed, undoing the reversal: every chunk is
 * read backwards in blocks through one reused buffer, so memory use stays small whatever the chunk size
 * (v1 reversed whole files). Reversal is its own inverse, so this both scrambles and unscrambles.
 */
final class ReversedChunksInputStream extends InputStream {

    static final int BLOCK = 256 * 1024;

    private final FileChannel channel;
    private final long size;
    private final ChunkSizes sizes;
    private final byte[] buf;
    private final ByteBuffer bb;

    private long chunkStart;
    private long chunkEnd;
    /** The next byte to emit is the one just before this file position; it moves from chunkEnd to chunkStart. */
    private long cursor;
    private int bufPos;
    private int bufLen;
    private boolean closed;

    ReversedChunksInputStream(File file, ChunkSizes sizes) throws IOException {
        this(file, sizes, BLOCK);
    }

    ReversedChunksInputStream(File file, ChunkSizes sizes, int blockSize) throws IOException {
        this.channel = FileChannel.open(file.toPath(), StandardOpenOption.READ);
        this.size = channel.size();
        this.sizes = sizes;
        this.buf = new byte[blockSize];
        this.bb = ByteBuffer.wrap(buf);
    }

    @Override
    public int read() throws IOException {
        if (bufPos >= bufLen && !fill()) {
            return -1;
        }
        return buf[bufPos++] & 0xff;
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
        if (off < 0 || len < 0 || len > b.length - off) {
            throw new IndexOutOfBoundsException();
        }
        if (len == 0) {
            return 0;
        }
        if (bufPos >= bufLen && !fill()) {
            return -1;
        }
        int n = Math.min(len, bufLen - bufPos);
        System.arraycopy(buf, bufPos, b, off, n);
        bufPos += n;
        return n;
    }

    @Override
    public int available() {
        return bufLen - bufPos;
    }

    /** Loads the next block of output into buf; false at the end of the file. */
    private boolean fill() throws IOException {
        if (closed) {
            throw new IOException("stream closed");
        }
        if (cursor <= chunkStart) {
            if (chunkEnd >= size) {
                return false;
            }
            long next = sizes.next();
            if (next <= 0) {
                throw new LegacyFormatException("chunk size must be positive");
            }
            chunkStart = chunkEnd;
            chunkEnd = size - chunkStart <= next ? size : chunkStart + next;
            cursor = chunkEnd;
        }
        int n = (int) Math.min(buf.length, cursor - chunkStart);
        long from = cursor - n;
        bb.clear().limit(n);
        while (bb.hasRemaining()) {
            if (channel.read(bb, from + bb.position()) < 0) {
                throw new EOFException("file shrank while reading");
            }
        }
        for (int i = 0, j = n - 1; i < j; i++, j--) {
            byte t = buf[i];
            buf[i] = buf[j];
            buf[j] = t;
        }
        cursor = from;
        bufPos = 0;
        bufLen = n;
        return true;
    }

    @Override
    public void close() throws IOException {
        closed = true;
        channel.close();
    }
}
