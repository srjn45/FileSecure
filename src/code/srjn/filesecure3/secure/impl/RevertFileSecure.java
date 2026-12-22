package code.srjn.filesecure3.secure.impl;

import code.srjn.filesecure3.secure.FileSecure;

public class RevertFileSecure implements FileSecure {

	private static final long serialVersionUID = 8300558701761559467L;

	public byte[] secure(byte bytes[]) {

		int l = bytes.length - 1;
		for (int i = 0; i < bytes.length / 2; i++) {
			byte tmp = bytes[i];
			bytes[i] = bytes[l - i];
			bytes[l - i] = tmp;
		}
		return bytes;
	}

	/** Reverses {@code len} bytes of {@code buf} starting at {@code off}, in place. */
	public void secure(byte buf[], int off, int len) {
		int l = off + len - 1;
		for (int i = 0; i < len / 2; i++) {
			byte tmp = buf[off + i];
			buf[off + i] = buf[l - i];
			buf[l - i] = tmp;
		}
	}

	@Override
	public void encrypt(byte[] buf, int off, int len) {
		secure(buf, off, len);
	}

	@Override
	public void decrypt(byte[] buf, int off, int len) {
		secure(buf, off, len);
	}

	@Override
	public byte[] encrypt(byte[] bytes) {
		return secure(bytes);
	}

	@Override
	public byte[] decrypt(byte[] bytes) {
		return secure(bytes);
	}

}
