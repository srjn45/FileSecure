package code.srjn.filesecure4.legacy;

/** The sizes of the consecutive chunks an old release reversed, one call per chunk. */
interface ChunkSizes {

    /** The size of the next chunk; positive. The last chunk of a file may be shorter. */
    long next();

    /** v1: the whole file is one chunk. */
    ChunkSizes WHOLE_FILE = new ChunkSizes() {
        @Override
        public long next() {
            return Long.MAX_VALUE;
        }
    };
}
