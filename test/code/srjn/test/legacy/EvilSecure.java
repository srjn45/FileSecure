package code.srjn.test.legacy;

import java.io.File;
import java.io.IOException;
import java.io.ObjectInputStream;

/**
 * A scrambler a tampered records.ser might name: it fits v3's {@code FileSecure} field, and deserializing
 * it creates a marker file, standing in for code an attacker would run.
 */
public class EvilSecure implements code.srjn.filesecure3.secure.FileSecure {

    private static final long serialVersionUID = 1L;

    private final String marker;

    EvilSecure(String marker) {
        this.marker = marker;
    }

    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
        in.defaultReadObject();
        new File(marker).createNewFile();
    }

    @Override
    public byte[] encrypt(byte[] bytes) {
        return bytes;
    }

    @Override
    public byte[] decrypt(byte[] bytes) {
        return bytes;
    }
}
