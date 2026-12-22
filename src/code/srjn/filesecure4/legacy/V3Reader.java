package code.srjn.filesecure4.legacy;

import java.io.File;
import java.util.Arrays;
import java.util.List;

/**
 * FileSecure v3 (secure-v3.1.jar and v3.2): files were byte-reversed in chunks of (key char x 1 KiB),
 * cycling through the key's chars. The key was stored in plain text in every record; it is used here
 * only to check the key the user gives, never to unlock without one.
 */
public final class V3Reader extends BaseLegacyReader {

    static final int KB = 1024;

    private final int keyGroups;

    V3Reader(File lockerDir, List<LegacyRecord> records, int keyGroups) {
        super(lockerDir, records);
        this.keyGroups = keyGroups;
    }

    @Override
    public LegacyVersion version() {
        return LegacyVersion.V3;
    }

    @Override
    public boolean needsKey() {
        return true;
    }

    @Override
    public int keyGroupCount() {
        return keyGroups;
    }

    @Override
    public boolean keyMatches(LegacyRecord record, char[] key) {
        checkOwn(record);
        return key != null && Arrays.equals(record.key(), key);
    }

    @Override
    ChunkSizes chunkSizes(LegacyRecord record, char[] key) throws LegacyKeyException {
        if (key == null || key.length == 0) {
            throw new LegacyKeyException("a key is needed for " + record.path());
        }
        if (!keyMatches(record, key)) {
            throw new LegacyKeyException("wrong key for " + record.path());
        }
        return cycling(key);
    }

    /** Chunk sizes of key[0] KiB, key[1] KiB, ... repeating; a copy of the key is taken. */
    static ChunkSizes cycling(char[] key) throws LegacyKeyException {
        final char[] k = key.clone();
        for (char c : k) {
            if (c == 0) {
                // v3 would loop forever on a zero-sized chunk, so no locker can have been made with one.
                throw new LegacyKeyException("invalid key: contains a NUL character");
            }
        }
        return new ChunkSizes() {
            private int i;

            @Override
            public long next() {
                long n = (long) KB * k[i];
                i = (i + 1) % k.length;
                return n;
            }
        };
    }
}
