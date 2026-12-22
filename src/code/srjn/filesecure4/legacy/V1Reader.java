package code.srjn.filesecure4.legacy;

import java.io.File;
import java.util.List;

/** FileSecure v1 (secure-v2.1.jar): every file was byte-reversed as a whole; no key. */
public final class V1Reader extends BaseLegacyReader {

    V1Reader(File lockerDir, List<LegacyRecord> records) {
        super(lockerDir, records);
    }

    @Override
    public LegacyVersion version() {
        return LegacyVersion.V1;
    }

    @Override
    ChunkSizes chunkSizes(LegacyRecord record, char[] key) {
        return ChunkSizes.WHOLE_FILE;
    }
}
