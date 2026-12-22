package code.srjn.filesecure4.core;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.zip.Deflater;

/**
 * When to deflate before encrypting (only with --compress): never for types that are already compressed,
 * and only if a trial deflate of the first segment (up to 1 MiB) saves at least 10%.
 */
public final class Compression {

    private static final Set<String> SKIPPED = new HashSet<>(Arrays.asList(
            // images
            "jpg", "jpeg", "png", "gif", "webp", "heic", "heif", "avif", "jxl",
            // video and audio
            "mp4", "m4v", "mkv", "mov", "avi", "webm", "wmv", "flv", "3gp", "mp3", "aac", "m4a", "ogg", "oga",
            "opus", "flac", "wma",
            // archives
            "zip", "gz", "tgz", "bz2", "tbz2", "xz", "txz", "zst", "lz", "lz4", "lzma", "7z", "rar", "cab",
            "jar", "war", "apk", "dmg",
            // documents that are zip or compressed inside
            "pdf", "docx", "xlsx", "pptx", "odt", "ods", "odp", "epub",
            // already encrypted
            "fs4"));

    private Compression() {
    }

    /** True if the file name's extension marks an already-compressed type. */
    public static boolean isSkippedType(String path) {
        String name = path.substring(path.replace('\\', '/').lastIndexOf('/') + 1);
        int dot = name.lastIndexOf('.');
        if (dot < 0 || dot == name.length() - 1) {
            return false;
        }
        return SKIPPED.contains(name.substring(dot + 1).toLowerCase(Locale.ROOT));
    }

    /**
     * True if deflating {@code sample[0..len)} shrinks it by at least 10%. Uses (and resets) the given
     * deflater; {@code scratch} is any reusable buffer for the throwaway output.
     */
    static boolean worthCompressing(byte[] sample, int len, Deflater deflater, byte[] scratch) {
        if (len == 0) {
            return false;
        }
        deflater.reset();
        deflater.setInput(sample, 0, len);
        deflater.finish();
        long limit = (long) len * 9 / 10;
        long out = 0;
        while (!deflater.finished() && out <= limit) {
            out += deflater.deflate(scratch, 0, scratch.length);
        }
        deflater.reset();
        return out <= limit;
    }
}
