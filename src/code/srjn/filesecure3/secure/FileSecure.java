package code.srjn.filesecure3.secure;

import java.io.Serializable;
import java.util.Arrays;

public interface FileSecure extends Serializable {
	byte[] encrypt(byte bytes[]);
	byte[] decrypt(byte bytes[]);

	/**
	 * Encrypts {@code len} bytes of {@code buf} starting at {@code off}, in place, exactly as
	 * {@link #encrypt(byte[])} would encrypt a copy of that range.
	 */
	default void encrypt(byte buf[], int off, int len) {
		byte[] out = encrypt(Arrays.copyOfRange(buf, off, off + len));
		System.arraycopy(out, 0, buf, off, len);
	}

	/** In-place counterpart of {@link #decrypt(byte[])} for a range of {@code buf}. */
	default void decrypt(byte buf[], int off, int len) {
		byte[] out = decrypt(Arrays.copyOfRange(buf, off, off + len));
		System.arraycopy(out, 0, buf, off, len);
	}
}
