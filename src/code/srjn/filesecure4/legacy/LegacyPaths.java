package code.srjn.filesecure4.legacy;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/**
 * Normalizes the paths old releases stored. They stored {@code File.getPath()} of a file found under
 * {@code ./}, so Windows lockers hold {@code .\sub\a.txt} and Linux ones {@code ./sub/a.txt}. Both
 * {@code \} and {@code /} count as separators, so a locker made on one system opens on the other.
 */
public final class LegacyPaths {

    private LegacyPaths() {
    }

    /**
     * Returns {@code stored} as a path relative to the locker folder with {@code /} separators, e.g.
     * {@code .\sub\a.txt} becomes {@code sub/a.txt}.
     *
     * @throws LegacyFormatException if the path is empty, absolute, has a drive letter, or climbs out of
     *         the locker folder with {@code ..}; no release could have stored such a path
     */
    public static String normalize(String stored) throws LegacyFormatException {
        if (stored == null || stored.isEmpty()) {
            throw new LegacyFormatException("empty path in records.ser");
        }
        String p = stored.replace('\\', '/');
        if (p.startsWith("/") || (p.length() >= 2 && p.charAt(1) == ':')) {
            throw new LegacyFormatException("absolute path in records.ser: " + stored);
        }
        List<String> parts = new ArrayList<String>();
        for (String part : p.split("/")) {
            if (part.isEmpty() || part.equals(".")) {
                continue;
            }
            if (part.equals("..")) {
                throw new LegacyFormatException("path leaves the locker folder: " + stored);
            }
            if (part.indexOf('\0') >= 0) {
                throw new LegacyFormatException("invalid character in path: " + stored);
            }
            parts.add(part);
        }
        if (parts.isEmpty()) {
            throw new LegacyFormatException("path names no file: " + stored);
        }
        StringBuilder sb = new StringBuilder();
        for (String part : parts) {
            if (sb.length() > 0) {
                sb.append('/');
            }
            sb.append(part);
        }
        return sb.toString();
    }

    /** The file a normalized path names under {@code base}, using this platform's separator. */
    public static File resolve(File base, String normalized) {
        return new File(base, normalized.replace('/', File.separatorChar));
    }

    /** Checks that {@code name} is a plain file name (no folder part), as the {@code .encrypt} names are. */
    static String checkFileName(String name) throws LegacyFormatException {
        if (name == null || name.isEmpty() || name.equals(".") || name.equals("..") || name.indexOf('/') >= 0
                || name.indexOf('\\') >= 0 || name.indexOf(':') >= 0 || name.indexOf('\0') >= 0) {
            throw new LegacyFormatException("invalid encrypted file name in records.ser: " + name);
        }
        return name;
    }
}
