package code.srjn.filesecure4.legacy;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.util.List;

/**
 * Reads a locker made by an earlier FileSecure release ({@code records.ser} plus {@code secure/*.encrypt}),
 * without the old jars and without changing anything on disk. Get one from {@link LegacyLockers#open}.
 */
public interface LegacyReader {

    /** The release that made the locker; null only when {@code records.ser} holds no records. */
    LegacyVersion version();

    /** The locker folder: the one holding {@code records.ser} and {@code secure/}. */
    File lockerDir();

    /** Every record, in {@code records.ser} order. */
    List<LegacyRecord> listRecords();

    /** True if {@link #openDecrypted} needs a key (v3). */
    boolean needsKey();

    /** How many distinct keys the records were locked with (0 for v1 and v2). */
    int keyGroupCount();

    /** True if {@code key} unlocks {@code record}; always true when the version has no key. */
    boolean keyMatches(LegacyRecord record, char[] key);

    /** The scrambled file of {@code record}. */
    File encryptedFile(LegacyRecord record);

    /**
     * Opens the original bytes of {@code record}, unscrambled while streaming; the stream's length is the
     * encrypted file's length.
     *
     * @param key the v3 key; ignored for v1 and v2
     * @throws LegacyKeyException if the version needs a key and {@code key} is not the record's key
     */
    InputStream openDecrypted(LegacyRecord record, char[] key) throws IOException;
}
