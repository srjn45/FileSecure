package code.srjn.filesecure4.legacy;

import java.io.File;
import java.util.List;

/** FileSecure v2 (secure-v2.1.2.jar): files were byte-reversed in 10 MiB chunks; no key. */
public final class V2Reader extends BaseLegacyReader {

    /** v2's MAX_BUFFER_SIZE: each chunk it read and reversed. */
    static final long CHUNK = 10L * 1024 * 1024;

    private static final ChunkSizes TEN_MIB = new ChunkSizes() {
        @Override
        public long next() {
            return CHUNK;
        }
    };

    V2Reader(File lockerDir, List<LegacyRecord> records) {
        super(lockerDir, records);
    }

    @Override
    public LegacyVersion version() {
        return LegacyVersion.V2;
    }

    @Override
    ChunkSizes chunkSizes(LegacyRecord record, char[] key) {
        return TEN_MIB;
    }
}
