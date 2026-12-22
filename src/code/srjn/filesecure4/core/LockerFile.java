package code.srjn.filesecure4.core;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * The locker header, {@code secure/locker.fs4}. Layout (version 1, 86 bytes, big-endian):
 *
 * <pre>
 * magic "FSL4" (4) | version = 1 (1) | KDF id = 1, PBKDF2-HMAC-SHA256 (1) | iterations (4)
 * | salt (16) | nonce (12) | wrapped master key: AES-256-GCM(KEK, master key), 32 + 16 tag (48)
 * </pre>
 *
 * The KEK is PBKDF2-HMAC-SHA256(password, salt, iterations, 256 bits). All bytes before the wrapped key
 * are the GCM associated data, so changing the header (iterations, salt...) also fails the key check.
 * The password is never stored; a wrong password fails to unwrap the master key. Changing the password
 * rewraps the same master key, so no file has to be rewritten.
 */
public final class LockerFile {

    public static final String FILE_NAME = "locker.fs4";
    public static final int DEFAULT_ITERATIONS = 600_000;
    /** Upper bound accepted when reading, so a damaged header can't make unlocking run for hours. */
    public static final int MAX_ITERATIONS = 100_000_000;

    static final byte[] MAGIC = "FSL4".getBytes(StandardCharsets.US_ASCII);
    static final int VERSION = 1;
    static final int KDF_PBKDF2_SHA256 = 1;
    static final int SALT_LENGTH = 16;
    static final int NONCE_LENGTH = 12;
    static final int TAG_BITS = 128;
    static final int AAD_LENGTH = 4 + 1 + 1 + 4 + SALT_LENGTH + NONCE_LENGTH; // 38
    static final int WRAPPED_LENGTH = MasterKey.LENGTH + 16; // 48
    static final int LENGTH = AAD_LENGTH + WRAPPED_LENGTH; // 86

    private static final SecureRandom RANDOM = new SecureRandom();

    private final int iterations;
    private final byte[] salt;
    private final byte[] nonce;
    private final byte[] wrappedKey;

    private LockerFile(int iterations, byte[] salt, byte[] nonce, byte[] wrappedKey) {
        this.iterations = iterations;
        this.salt = salt;
        this.nonce = nonce;
        this.wrappedKey = wrappedKey;
    }

    public int iterations() {
        return iterations;
    }

    /** The locker header file inside a locker folder ({@code <folder>/secure}). */
    public static Path path(Path secureDir) {
        return secureDir.resolve(FILE_NAME);
    }

    /**
     * Creates a new locker header at {@code file} with a fresh random master key and returns that key.
     * Refuses to overwrite an existing header.
     */
    public static MasterKey create(Path file, char[] password) throws IOException {
        return create(file, password, DEFAULT_ITERATIONS);
    }

    public static MasterKey create(Path file, char[] password, int iterations) throws IOException {
        if (Files.exists(file)) {
            throw new FileAlreadyExistsException(file.toString(), null, "a locker already exists here");
        }
        MasterKey master = MasterKey.generate(RANDOM);
        LockerFile header = wrap(master, password, iterations);
        writeAtomically(file, header.encode(), false);
        return master;
    }

    /** Wraps {@code master} under {@code password} with a fresh salt and nonce. */
    static LockerFile wrap(MasterKey master, char[] password, int iterations) throws IOException {
        checkPassword(password);
        if (iterations < 1 || iterations > MAX_ITERATIONS) {
            throw new IllegalArgumentException("bad iteration count: " + iterations);
        }
        byte[] salt = new byte[SALT_LENGTH];
        byte[] nonce = new byte[NONCE_LENGTH];
        RANDOM.nextBytes(salt);
        RANDOM.nextBytes(nonce);
        byte[] aad = aad(iterations, salt, nonce);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, kek(password, salt, iterations), new GCMParameterSpec(TAG_BITS, nonce));
            c.updateAAD(aad);
            return new LockerFile(iterations, salt, nonce, c.doFinal(master.bytes()));
        } catch (GeneralSecurityException e) {
            throw new IOException("cannot wrap the master key: " + e, e);
        }
    }

    /** Reads and parses a locker header; does not need the password. */
    public static LockerFile read(Path file) throws IOException {
        long size = Files.size(file);
        if (size > 4096) {
            throw new UnsupportedFormatException(file + " is not a FileSecure 4 locker header");
        }
        return decode(Files.readAllBytes(file));
    }

    static LockerFile decode(byte[] b) throws IOException {
        if (b.length < 5 || !Arrays.equals(Arrays.copyOf(b, 4), MAGIC)) {
            throw new UnsupportedFormatException("not a FileSecure 4 locker header");
        }
        if (b[4] != VERSION) {
            throw new UnsupportedFormatException("unsupported locker header version " + (b[4] & 0xff));
        }
        if (b.length != LENGTH) {
            throw new CorruptFileException("locker header has the wrong length (" + b.length + " bytes)");
        }
        if (b[5] != KDF_PBKDF2_SHA256) {
            throw new UnsupportedFormatException("unsupported key derivation id " + (b[5] & 0xff));
        }
        int iterations = Bytes.getInt(b, 6);
        if (iterations < 1 || iterations > MAX_ITERATIONS) {
            throw new CorruptFileException("locker header has a bad iteration count: " + iterations);
        }
        int p = 10;
        byte[] salt = Arrays.copyOfRange(b, p, p += SALT_LENGTH);
        byte[] nonce = Arrays.copyOfRange(b, p, p += NONCE_LENGTH);
        byte[] wrapped = Arrays.copyOfRange(b, p, p + WRAPPED_LENGTH);
        return new LockerFile(iterations, salt, nonce, wrapped);
    }

    byte[] encode() {
        byte[] b = new byte[LENGTH];
        byte[] aad = aad(iterations, salt, nonce);
        System.arraycopy(aad, 0, b, 0, AAD_LENGTH);
        System.arraycopy(wrappedKey, 0, b, AAD_LENGTH, WRAPPED_LENGTH);
        return b;
    }

    private static byte[] aad(int iterations, byte[] salt, byte[] nonce) {
        byte[] a = new byte[AAD_LENGTH];
        System.arraycopy(MAGIC, 0, a, 0, 4);
        a[4] = VERSION;
        a[5] = KDF_PBKDF2_SHA256;
        Bytes.putInt(a, 6, iterations);
        System.arraycopy(salt, 0, a, 10, SALT_LENGTH);
        System.arraycopy(nonce, 0, a, 10 + SALT_LENGTH, NONCE_LENGTH);
        return a;
    }

    /** Unwraps the master key. Runs the KDF once; throws {@link WrongPasswordException} on a wrong password. */
    public MasterKey unlock(char[] password) throws IOException {
        checkPassword(password);
        byte[] raw = null;
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, kek(password, salt, iterations), new GCMParameterSpec(TAG_BITS, nonce));
            c.updateAAD(aad(iterations, salt, nonce));
            raw = c.doFinal(wrappedKey);
            return new MasterKey(raw);
        } catch (AEADBadTagException e) {
            throw new WrongPasswordException("wrong password (or the locker header is damaged)");
        } catch (GeneralSecurityException e) {
            throw new IOException("cannot unwrap the master key: " + e, e);
        } finally {
            if (raw != null) {
                Arrays.fill(raw, (byte) 0);
            }
        }
    }

    /**
     * Changes the password: checks the old one, rewraps the same master key under the new one, and
     * replaces the header atomically. Files are not touched. Returns the master key.
     */
    public static MasterKey changePassword(Path file, char[] oldPassword, char[] newPassword) throws IOException {
        return changePassword(file, oldPassword, newPassword, DEFAULT_ITERATIONS);
    }

    public static MasterKey changePassword(Path file, char[] oldPassword, char[] newPassword, int iterations)
            throws IOException {
        checkPassword(newPassword);
        MasterKey master = read(file).unlock(oldPassword);
        writeAtomically(file, wrap(master, newPassword, iterations).encode(), true);
        return master;
    }

    private static void checkPassword(char[] password) {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("the password must not be empty");
        }
    }

    private static SecretKeySpec kek(char[] password, byte[] salt, int iterations) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, 256);
        byte[] k = null;
        try {
            k = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            return new SecretKeySpec(k, "AES");
        } finally {
            spec.clearPassword();
            if (k != null) {
                Arrays.fill(k, (byte) 0);
            }
        }
    }

    /** Writes {@code <file>.part}, fsyncs it, then renames it over (or, when !replace, to) {@code file}. */
    private static void writeAtomically(Path file, byte[] data, boolean replace) throws IOException {
        Path part = file.resolveSibling(file.getFileName() + ".part");
        try (FileChannel ch = FileChannel.open(part, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                StandardOpenOption.TRUNCATE_EXISTING);
                OutputStream out = Channels.newOutputStream(ch)) {
            out.write(data);
            out.flush();
            ch.force(true);
        }
        try {
            if (!replace && Files.exists(file)) {
                throw new FileAlreadyExistsException(file.toString(), null, "a locker already exists here");
            }
            try {
                Files.move(part, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(part, file, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(part);
        }
    }
}
