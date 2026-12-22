package code.srjn.filesecure4.legacy;

/**
 * One file in an old locker, as listed by a {@link LegacyReader}. Immutable; the v3 key it was locked with
 * is kept private to this package and is never exposed.
 */
public final class LegacyRecord {

    private final LegacyVersion version;
    private final int id;
    private final String storedPath;
    private final String path;
    private final String encryptedName;
    private final int keyGroup;
    private final char[] key;

    LegacyRecord(LegacyVersion version, int id, String storedPath, String path, String encryptedName,
            int keyGroup, char[] key) {
        this.version = version;
        this.id = id;
        this.storedPath = storedPath;
        this.path = path;
        this.encryptedName = encryptedName;
        this.keyGroup = keyGroup;
        this.key = key;
    }

    public LegacyVersion version() {
        return version;
    }

    /** The record's number in {@code records.ser} (1-based, as the old menus showed it). */
    public int id() {
        return id;
    }

    /** The original path exactly as stored, e.g. {@code .\sub\a.txt} or {@code ./sub/a.txt}. */
    public String storedPath() {
        return storedPath;
    }

    /** The original path, normalized: relative to the locker folder, with {@code /} separators. */
    public String path() {
        return path;
    }

    /** The scrambled file's name inside the locker's {@code secure} folder, e.g. {@code 1514764800000.encrypt}. */
    public String encryptedName() {
        return encryptedName;
    }

    /**
     * Records locked with the same v3 key share a key group, numbered from 1 in the order the keys first
     * appear; this lets a caller ask once per distinct key. 0 for v1 and v2, which have no key.
     */
    public int keyGroup() {
        return keyGroup;
    }

    char[] key() {
        return key;
    }

    @Override
    public String toString() {
        return version + " record " + id + ": " + path + " (" + encryptedName + ")";
    }
}
