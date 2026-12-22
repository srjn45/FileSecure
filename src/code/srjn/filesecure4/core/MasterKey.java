package code.srjn.filesecure4.core;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.spec.SecretKeySpec;

/**
 * The locker's random 256-bit master key. It is stored only wrapped (encrypted with the password's KEK)
 * in locker.fs4. Each file gets its own AES-256 key: HKDF-SHA256(master key, salt = file id).
 */
public final class MasterKey {

    public static final int LENGTH = 32;
    private static final byte[] FILE_KEY_INFO = "FileSecure4 file key v1".getBytes(StandardCharsets.US_ASCII);

    private final byte[] key;

    MasterKey(byte[] key) {
        if (key.length != LENGTH) {
            throw new IllegalArgumentException("master key must be " + LENGTH + " bytes");
        }
        this.key = key.clone();
    }

    static MasterKey generate(SecureRandom random) {
        byte[] k = new byte[LENGTH];
        random.nextBytes(k);
        try {
            return new MasterKey(k);
        } finally {
            Arrays.fill(k, (byte) 0);
        }
    }

    /** The AES key for the file with this 16-byte id. */
    public SecretKeySpec fileKey(byte[] fileId) {
        if (fileId == null || fileId.length != Fs4Codec.FILE_ID_LENGTH) {
            throw new IllegalArgumentException("file id must be " + Fs4Codec.FILE_ID_LENGTH + " bytes");
        }
        byte[] k = Hkdf.derive(fileId, key, FILE_KEY_INFO, 32);
        try {
            return new SecretKeySpec(k, "AES");
        } finally {
            Arrays.fill(k, (byte) 0);
        }
    }

    byte[] bytes() {
        return key;
    }

    /** True if both hold the same key (constant time). */
    public boolean sameKey(MasterKey other) {
        return other != null && java.security.MessageDigest.isEqual(key, other.key);
    }

    /** Overwrites the key bytes; the object can't be used afterwards. */
    public void destroy() {
        Arrays.fill(key, (byte) 0);
    }
}
