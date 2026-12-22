package code.srjn.filesecure4.legacy;

/**
 * The FileSecure releases that kept a {@code records.ser} locker. The version of a locker is told by the
 * {@code Record} class name stored inside its {@code records.ser}.
 */
public enum LegacyVersion {

    /** FileSecure.zip (secure-v2.1.jar): no password, every file byte-reversed as a whole. */
    V1("code.srjn.filesecure.bean.Record", false),

    /** FileSecure2.zip (secure-v2.1.2.jar): no password, byte-reversed in 10 MiB chunks. */
    V2("code.srjn.filesecure2.bean.Record", false),

    /**
     * FileSecure3.zip (secure-v3.1.jar) and v3.2: password stored in plain text; byte-reversed in chunks
     * of (key char x 1 KiB), cycling through the key.
     */
    V3("code.srjn.filesecure3.bean.Record", true);

    private final String recordClassName;
    private final boolean needsKey;

    LegacyVersion(String recordClassName, boolean needsKey) {
        this.recordClassName = recordClassName;
        this.needsKey = needsKey;
    }

    /** The fully qualified name of the {@code Record} class this version serialized. */
    public String recordClassName() {
        return recordClassName;
    }

    /** True if this version's lockers were made with a key (password). */
    public boolean needsKey() {
        return needsKey;
    }

    /** The version whose {@code Record} class has this name, or null. */
    public static LegacyVersion forRecordClass(String className) {
        for (LegacyVersion v : values()) {
            if (v.recordClassName.equals(className)) {
                return v;
            }
        }
        return null;
    }
}
