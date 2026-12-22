package code.srjn.filesecure4.core;

import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.SequenceInputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.zip.Deflater;
import java.util.zip.DeflaterInputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;
import java.util.zip.ZipException;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Reads and writes .fs4 files: streaming AES-256-GCM in segments (the "STREAM" construction).
 *
 * <pre>
 * header   : magic "FSE4" (4) | version = 1 (1) | file id (16) | segment size (4)      = 25 bytes
 * metadata : length of the next field (4) | AES-GCM(FileMetadata)                      (counter 0)
 * data     : AES-GCM segments of {segment size} plaintext bytes, the last one shorter or equal
 *                                                                                    (counters 1, 2, ...)
 * </pre>
 *
 * The key is HKDF(master key, file id). The nonce is 4 zero bytes and the 8-byte segment counter. The
 * associated data of every segment is the 25-byte header and a type byte: 0 metadata, 1 data, 2 last data
 * segment. So changing the header, swapping or reordering segments, or cutting the file at a segment
 * boundary all fail authentication. An empty file has one empty last segment. When compressed, the data
 * segments hold the deflated stream; the metadata size is always the original size.
 *
 * One codec holds the reused buffers (about 3 MiB) and cipher for one worker: it is not thread-safe, and
 * only one {@link Decryption} from it may be read at a time.
 */
public final class Fs4Codec {

    public static final int FILE_ID_LENGTH = 16;
    public static final int DEFAULT_SEGMENT_SIZE = 1 << 20;
    public static final String EXTENSION = ".fs4";

    static final byte[] MAGIC = "FSE4".getBytes(StandardCharsets.US_ASCII);
    static final int VERSION = 1;
    static final int HEADER_LENGTH = 4 + 1 + FILE_ID_LENGTH + 4;
    static final int TAG_LENGTH = 16;
    static final int MIN_SEGMENT_SIZE = 1024;
    static final int MAX_SEGMENT_SIZE = 16 << 20;
    static final int MAX_METADATA_CIPHERTEXT = FileMetadata.MAX_PATH_BYTES + 22 + TAG_LENGTH;

    static final byte TYPE_METADATA = 0;
    static final byte TYPE_DATA = 1;
    static final byte TYPE_LAST = 2;

    private static final SecureRandom RANDOM = new SecureRandom();

    private final int writeSegmentSize;
    private final Cipher cipher;
    private final byte[] nonce = new byte[12];
    private final byte[] aad = new byte[HEADER_LENGTH + 1];
    private final Deflater deflater = new Deflater(Deflater.DEFAULT_COMPRESSION);
    private final Inflater inflater = new Inflater();
    private final byte[] scratch = new byte[64 * 1024];
    private int bufferSegmentSize;
    private byte[] plainBuf; // segment + 1 (one byte of read-ahead)
    private byte[] cipherBuf; // segment + tag + 1 (one byte of read-ahead)
    private byte[] sampleBuf; // segment, only for the compression trial

    public Fs4Codec() {
        this(DEFAULT_SEGMENT_SIZE);
    }

    /** A codec that writes with a different segment size (tests); it reads any valid segment size. */
    Fs4Codec(int segmentSize) {
        checkSegmentSize(segmentSize);
        this.writeSegmentSize = segmentSize;
        try {
            this.cipher = Cipher.getInstance("AES/GCM/NoPadding");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES/GCM is not available", e);
        }
    }

    /** A new random file id. */
    public static byte[] newFileId() {
        byte[] id = new byte[FILE_ID_LENGTH];
        RANDOM.nextBytes(id);
        return id;
    }

    /** The encrypted file's name for this id: 32 hex digits + ".fs4". */
    public static String fileName(byte[] fileId) {
        return Bytes.hex(fileId) + EXTENSION;
    }

    private static void checkSegmentSize(int s) {
        if (s < MIN_SEGMENT_SIZE || s > MAX_SEGMENT_SIZE) {
            throw new IllegalArgumentException("bad segment size " + s);
        }
    }

    private void ensureBuffers(int segmentSize) {
        if (bufferSegmentSize != segmentSize) {
            plainBuf = new byte[segmentSize + 1];
            cipherBuf = new byte[segmentSize + TAG_LENGTH + 1];
            sampleBuf = null;
            bufferSegmentSize = segmentSize;
        }
    }

    // ------------------------------------------------------------------ writing

    /**
     * Encrypts {@code plain} (exactly {@code meta.size()} bytes) to {@code out}. With {@code compress}, the
     * data is deflated unless its type is skipped or the first segment doesn't shrink by 10%. The source
     * and {@code out} are not closed. Returns the metadata written (with the compressed flag that was
     * used). Throws if the source holds more or fewer bytes than {@code meta.size()}.
     */
    public FileMetadata encrypt(MasterKey master, byte[] fileId, FileMetadata meta, InputStream plain,
            boolean compress, OutputStream out) throws IOException {
        int seg = writeSegmentSize;
        ensureBuffers(seg);
        SecretKeySpec key = master.fileKey(fileId);
        CountingInputStream counted = new CountingInputStream(plain);

        InputStream source = counted;
        boolean useDeflate = false;
        if (compress && meta.size() > 0 && !Compression.isSkippedType(meta.path())) {
            if (sampleBuf == null) {
                sampleBuf = new byte[seg];
            }
            int n = Bytes.readUpTo(counted, sampleBuf, 0, seg);
            useDeflate = Compression.worthCompressing(sampleBuf, n, deflater, scratch);
            source = new SequenceInputStream(new ByteArrayInputStream(sampleBuf, 0, n), counted);
            if (useDeflate) {
                deflater.reset();
                source = new DeflaterInputStream(source, deflater, scratch.length);
            }
        }
        FileMetadata written = meta.withCompressed(useDeflate);

        byte[] header = header(fileId, seg);
        System.arraycopy(header, 0, aad, 0, HEADER_LENGTH);
        out.write(header);

        byte[] metaPlain = written.encode();
        byte[] metaCipher = seal(key, 0, TYPE_METADATA, metaPlain, 0, metaPlain.length);
        byte[] len = new byte[4];
        Bytes.putInt(len, 0, metaCipher.length);
        out.write(len);
        out.write(metaCipher);

        long counter = 1;
        int carried = 0;
        while (true) {
            int n = carried + Bytes.readUpTo(source, plainBuf, carried, seg + 1 - carried);
            boolean last = n <= seg;
            int ctLen = sealInto(key, counter, last ? TYPE_LAST : TYPE_DATA, plainBuf, last ? n : seg);
            out.write(cipherBuf, 0, ctLen);
            if (last) {
                break;
            }
            plainBuf[0] = plainBuf[seg];
            carried = 1;
            counter++;
        }
        if (useDeflate) {
            deflater.reset();
        }
        if (counted.count != meta.size()) {
            throw new IOException("the source changed while it was being encrypted: expected " + meta.size()
                    + " bytes, read " + counted.count);
        }
        return written;
    }

    private static byte[] header(byte[] fileId, int segmentSize) {
        byte[] h = new byte[HEADER_LENGTH];
        System.arraycopy(MAGIC, 0, h, 0, 4);
        h[4] = VERSION;
        System.arraycopy(fileId, 0, h, 5, FILE_ID_LENGTH);
        Bytes.putInt(h, 5 + FILE_ID_LENGTH, segmentSize);
        return h;
    }

    private void initCipher(int mode, SecretKeySpec key, long counter, byte type) throws GeneralSecurityException {
        Bytes.putLong(nonce, 4, counter);
        aad[HEADER_LENGTH] = type;
        cipher.init(mode, key, new GCMParameterSpec(TAG_LENGTH * 8, nonce));
        cipher.updateAAD(aad);
    }

    private byte[] seal(SecretKeySpec key, long counter, byte type, byte[] in, int off, int len) throws IOException {
        try {
            initCipher(Cipher.ENCRYPT_MODE, key, counter, type);
            return cipher.doFinal(in, off, len);
        } catch (GeneralSecurityException e) {
            throw new IOException("encryption failed: " + e, e);
        }
    }

    private int sealInto(SecretKeySpec key, long counter, byte type, byte[] in, int len) throws IOException {
        try {
            initCipher(Cipher.ENCRYPT_MODE, key, counter, type);
            return cipher.doFinal(in, 0, len, cipherBuf, 0);
        } catch (GeneralSecurityException e) {
            throw new IOException("encryption failed: " + e, e);
        }
    }

    // ------------------------------------------------------------------ reading

    /** Reads and authenticates only the header and metadata (for listing a locker). */
    public FileMetadata readMetadata(MasterKey master, InputStream in) throws IOException {
        return open(master, in).metadata();
    }

    /**
     * Reads and authenticates the header and metadata; the data is decrypted as {@link Decryption#content()}
     * is read. {@code in} is not closed.
     */
    public Decryption open(MasterKey master, InputStream in) throws IOException {
        byte[] header = new byte[HEADER_LENGTH];
        int got = Bytes.readUpTo(in, header, 0, HEADER_LENGTH);
        if (got < 5 || !Arrays.equals(Arrays.copyOf(header, 4), MAGIC)) {
            throw new UnsupportedFormatException("not a FileSecure 4 file");
        }
        if (header[4] != VERSION) {
            throw new UnsupportedFormatException("unsupported .fs4 version " + (header[4] & 0xff));
        }
        if (got < HEADER_LENGTH) {
            throw new CorruptFileException("file is cut off in its header");
        }
        int seg = Bytes.getInt(header, 5 + FILE_ID_LENGTH);
        if (seg < MIN_SEGMENT_SIZE || seg > MAX_SEGMENT_SIZE) {
            throw new CorruptFileException("bad segment size " + seg);
        }
        byte[] fileId = Arrays.copyOfRange(header, 5, 5 + FILE_ID_LENGTH);
        SecretKeySpec key = master.fileKey(fileId);
        System.arraycopy(header, 0, aad, 0, HEADER_LENGTH);

        byte[] lenBytes = new byte[4];
        try {
            Bytes.readFully(in, lenBytes, 0, 4);
            int metaLen = Bytes.getInt(lenBytes, 0);
            if (metaLen < TAG_LENGTH + 22 || metaLen > MAX_METADATA_CIPHERTEXT) {
                throw new CorruptFileException("bad metadata length");
            }
            byte[] metaCipher = new byte[metaLen];
            Bytes.readFully(in, metaCipher, 0, metaLen);
            byte[] metaPlain;
            try {
                initCipher(Cipher.DECRYPT_MODE, key, 0, TYPE_METADATA);
                metaPlain = cipher.doFinal(metaCipher);
            } catch (AEADBadTagException e) {
                throw new CorruptFileException("cannot decrypt the metadata: wrong key, or the file is damaged");
            } catch (GeneralSecurityException e) {
                throw new IOException("decryption failed: " + e, e);
            }
            FileMetadata meta = FileMetadata.decode(metaPlain, metaPlain.length);
            ensureBuffers(seg);
            return new Decryption(fileId, meta, new SegmentInputStream(in, key, seg));
        } catch (EOFException e) {
            throw new CorruptFileException("file is cut off in its metadata", e);
        }
    }

    /** An open .fs4 file: its metadata, and its content as a stream. */
    public final class Decryption {
        private final byte[] fileId;
        private final FileMetadata meta;
        private final SegmentInputStream segments;
        private InputStream content;

        Decryption(byte[] fileId, FileMetadata meta, SegmentInputStream segments) {
            this.fileId = fileId;
            this.meta = meta;
            this.segments = segments;
        }

        public byte[] fileId() {
            return fileId.clone();
        }

        public FileMetadata metadata() {
            return meta;
        }

        /**
         * The original bytes. Only authenticated bytes are returned; a damaged, cut or reordered file throws
         * {@link CorruptFileException}. End of stream is reported only after the last segment and the size
         * have been checked. Closing it does not close the underlying stream.
         */
        public InputStream content() {
            if (content == null) {
                InputStream s = segments;
                if (meta.compressed()) {
                    inflater.reset();
                    s = new InflaterInputStream(segments, inflater, scratch.length);
                }
                content = new VerifiedContent(s);
            }
            return content;
        }

        /** Decrypts everything to {@code out} (not closed) and returns the number of bytes written. */
        public long decryptTo(OutputStream out) throws IOException {
            if (!meta.compressed() && content == null) {
                // write straight from the decrypted segment buffer: no copy
                long total = 0;
                while (segments.fill()) {
                    int k = segments.len - segments.pos;
                    total += k;
                    if (total > meta.size()) {
                        throw new CorruptFileException("file holds more data than its metadata says");
                    }
                    out.write(plainBuf, segments.pos, k);
                    segments.pos = segments.len;
                }
                if (total != meta.size()) {
                    throw new CorruptFileException("file holds " + total + " bytes, its metadata says "
                            + meta.size());
                }
                content = new ByteArrayInputStream(new byte[0]);
                return total;
            }
            InputStream in = content();
            long total = 0;
            int n;
            while ((n = in.read(scratch, 0, scratch.length)) > 0) {
                out.write(scratch, 0, n);
                total += n;
            }
            return total;
        }

        private final class VerifiedContent extends FilterInputStream {
            private long count;
            private boolean ended;

            VerifiedContent(InputStream in) {
                super(in);
            }

            @Override
            public int read() throws IOException {
                byte[] one = new byte[1];
                int n = read(one, 0, 1);
                return n < 0 ? -1 : one[0] & 0xff;
            }

            @Override
            public int read(byte[] b, int off, int len) throws IOException {
                if (ended) {
                    return -1;
                }
                if (len == 0) {
                    return 0;
                }
                int n;
                try {
                    n = in.read(b, off, len);
                } catch (ZipException | EOFException e) {
                    throw new CorruptFileException("compressed data is damaged", e);
                }
                if (n < 0) {
                    finish();
                    return -1;
                }
                count += n;
                if (count > meta.size()) {
                    throw new CorruptFileException("file holds more data than its metadata says");
                }
                return n;
            }

            private void finish() throws IOException {
                if (meta.compressed() && (inflater.getRemaining() != 0 || segments.read() != -1)) {
                    throw new CorruptFileException("data after the end of the compressed stream");
                }
                if (!segments.done) {
                    throw new CorruptFileException("file ended before its last segment");
                }
                if (count != meta.size()) {
                    throw new CorruptFileException("file holds " + count + " bytes, its metadata says "
                            + meta.size());
                }
                ended = true;
            }

            @Override
            public long skip(long n) throws IOException {
                long skipped = 0;
                while (skipped < n) {
                    int r = read(scratch, 0, (int) Math.min(scratch.length, n - skipped));
                    if (r < 0) {
                        break;
                    }
                    skipped += r;
                }
                return skipped;
            }

            @Override
            public int available() {
                return 0;
            }

            @Override
            public boolean markSupported() {
                return false;
            }

            @Override
            public void close() {
                // the caller owns the underlying stream
            }
        }
    }

    /** Decrypts data segments one at a time into the reused plaintext buffer. */
    private final class SegmentInputStream extends InputStream {
        private final InputStream in;
        private final SecretKeySpec key;
        private final int seg;
        private long counter = 1;
        private int carried;
        int pos;
        int len;
        boolean done;

        SegmentInputStream(InputStream in, SecretKeySpec key, int seg) {
            this.in = in;
            this.key = key;
            this.seg = seg;
        }

        boolean fill() throws IOException {
            while (pos >= len) {
                if (done) {
                    return false;
                }
                int full = seg + TAG_LENGTH;
                int n = carried + Bytes.readUpTo(in, cipherBuf, carried, full + 1 - carried);
                boolean last = n <= full;
                int ctLen = last ? n : full;
                if (ctLen < TAG_LENGTH) {
                    throw new CorruptFileException("file is cut off: segment " + counter + " is missing or partial");
                }
                try {
                    initCipher(Cipher.DECRYPT_MODE, key, counter, last ? TYPE_LAST : TYPE_DATA);
                    len = cipher.doFinal(cipherBuf, 0, ctLen, plainBuf, 0);
                } catch (AEADBadTagException e) {
                    throw new CorruptFileException("segment " + counter
                            + " failed authentication: the file was changed, cut off or reordered");
                } catch (GeneralSecurityException e) {
                    throw new IOException("decryption failed: " + e, e);
                }
                pos = 0;
                if (last) {
                    done = true;
                } else {
                    cipherBuf[0] = cipherBuf[full];
                    carried = 1;
                    counter++;
                }
            }
            return true;
        }

        @Override
        public int read() throws IOException {
            return fill() ? plainBuf[pos++] & 0xff : -1;
        }

        @Override
        public int read(byte[] b, int off, int n) throws IOException {
            if (n == 0) {
                return 0;
            }
            if (!fill()) {
                return -1;
            }
            int k = Math.min(n, len - pos);
            System.arraycopy(plainBuf, pos, b, off, k);
            pos += k;
            return k;
        }
    }

    private static final class CountingInputStream extends FilterInputStream {
        long count;

        CountingInputStream(InputStream in) {
            super(in);
        }

        @Override
        public int read() throws IOException {
            int b = in.read();
            if (b >= 0) {
                count++;
            }
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int n = in.read(b, off, len);
            if (n > 0) {
                count += n;
            }
            return n;
        }

        @Override
        public long skip(long n) {
            return 0;
        }

        @Override
        public boolean markSupported() {
            return false;
        }
    }
}
