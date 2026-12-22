package code.srjn.filesecure4.core;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/**
 * What a .fs4 file says about its original: path relative to the locker folder (always with '/'),
 * size in bytes, modification time (ms since the epoch) and whether the data was deflated.
 *
 * Encoded (inside the encrypted metadata segment) as: format (1 B, = 1) | flags (1 B, bit 0 = compressed)
 * | size (8 B) | mtime (8 B) | path length (4 B) | path (UTF-8). A fixed binary record rather than
 * JSON, so there is no parser to get wrong; the format byte leaves room for more fields later.
 */
public final class FileMetadata {

    static final int FORMAT = 1;
    static final int FLAG_COMPRESSED = 1;
    static final int MAX_PATH_BYTES = 32 * 1024;

    private final String path;
    private final long size;
    private final long mtime;
    private final boolean compressed;

    /** {@code path} may use '\' or '/'; it is normalized to '/' and must be a safe relative path. */
    public FileMetadata(String path, long size, long mtimeMillis, boolean compressed) {
        if (size < 0) {
            throw new IllegalArgumentException("negative size");
        }
        this.path = normalizePath(path);
        this.size = size;
        this.mtime = mtimeMillis;
        this.compressed = compressed;
    }

    public String path() {
        return path;
    }

    public long size() {
        return size;
    }

    public long mtimeMillis() {
        return mtime;
    }

    public boolean compressed() {
        return compressed;
    }

    public FileMetadata withCompressed(boolean c) {
        return c == compressed ? this : new FileMetadata(path, size, mtime, c);
    }

    /**
     * Turns {@code \} into {@code /} and rejects anything that could point outside the locker folder:
     * empty paths, absolute paths, drive letters, empty, "." or ".." parts, and NUL characters.
     */
    public static String normalizePath(String p) {
        if (p == null) {
            throw new IllegalArgumentException("path is null");
        }
        String s = p.replace('\\', '/');
        while (s.startsWith("./")) {
            s = s.substring(2);
        }
        if (s.isEmpty() || s.startsWith("/") || s.indexOf('\0') >= 0
                || (s.length() >= 2 && s.charAt(1) == ':')) {
            throw new IllegalArgumentException("not a safe relative path: " + p);
        }
        for (String part : s.split("/", -1)) {
            if (part.isEmpty() || part.equals(".") || part.equals("..")) {
                throw new IllegalArgumentException("not a safe relative path: " + p);
            }
        }
        return s;
    }

    byte[] encode() {
        byte[] p = path.getBytes(StandardCharsets.UTF_8);
        if (p.length > MAX_PATH_BYTES) {
            throw new IllegalArgumentException("path is too long");
        }
        byte[] b = new byte[22 + p.length];
        b[0] = FORMAT;
        b[1] = (byte) (compressed ? FLAG_COMPRESSED : 0);
        Bytes.putLong(b, 2, size);
        Bytes.putLong(b, 10, mtime);
        Bytes.putInt(b, 18, p.length);
        System.arraycopy(p, 0, b, 22, p.length);
        return b;
    }

    static FileMetadata decode(byte[] b, int len) throws CorruptFileException {
        if (len < 22 || b[0] != FORMAT) {
            throw new CorruptFileException("unknown metadata format");
        }
        if ((b[1] & ~FLAG_COMPRESSED) != 0) {
            throw new CorruptFileException("unknown metadata flags");
        }
        long size = Bytes.getLong(b, 2);
        long mtime = Bytes.getLong(b, 10);
        int pathLen = Bytes.getInt(b, 18);
        if (pathLen < 1 || pathLen > MAX_PATH_BYTES || 22 + pathLen != len || size < 0) {
            throw new CorruptFileException("bad metadata");
        }
        try {
            String path = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(b, 22, pathLen))
                    .toString();
            return new FileMetadata(path, size, mtime, (b[1] & FLAG_COMPRESSED) != 0);
        } catch (CharacterCodingException | IllegalArgumentException e) {
            throw new CorruptFileException("bad path in metadata", e);
        }
    }

    @Override
    public String toString() {
        return path + " (" + size + " bytes" + (compressed ? ", compressed" : "") + ")";
    }

}
