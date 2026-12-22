package code.srjn.filesecure4.legacy;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;

/** What the per-version readers share: the record list, file lookup and the reversing stream. */
abstract class BaseLegacyReader implements LegacyReader {

    static final String SECURE_DIR = "secure";

    private final File lockerDir;
    private final List<LegacyRecord> records;
    private final Set<LegacyRecord> own;

    BaseLegacyReader(File lockerDir, List<LegacyRecord> records) {
        this.lockerDir = lockerDir;
        this.records = Collections.unmodifiableList(records);
        this.own = Collections.newSetFromMap(new IdentityHashMap<LegacyRecord, Boolean>());
        this.own.addAll(records);
    }

    @Override
    public File lockerDir() {
        return lockerDir;
    }

    @Override
    public List<LegacyRecord> listRecords() {
        return records;
    }

    @Override
    public boolean needsKey() {
        return false;
    }

    @Override
    public int keyGroupCount() {
        return 0;
    }

    @Override
    public boolean keyMatches(LegacyRecord record, char[] key) {
        checkOwn(record);
        return true;
    }

    @Override
    public File encryptedFile(LegacyRecord record) {
        checkOwn(record);
        return new File(new File(lockerDir, SECURE_DIR), record.encryptedName());
    }

    @Override
    public InputStream openDecrypted(LegacyRecord record, char[] key) throws IOException {
        checkOwn(record);
        return new ReversedChunksInputStream(encryptedFile(record), chunkSizes(record, key));
    }

    /** The chunk sizes {@code record} was reversed in; checks the key first where there is one. */
    abstract ChunkSizes chunkSizes(LegacyRecord record, char[] key) throws IOException;

    final void checkOwn(LegacyRecord record) {
        if (!own.contains(record)) {
            throw new IllegalArgumentException("record is not from this locker: " + record);
        }
    }
}
