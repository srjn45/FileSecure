package code.srjn.filesecure4.legacy;

import java.io.IOException;
import java.io.InputStream;
import java.io.InvalidClassException;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * An {@link ObjectInputStream} that resolves only the classes an old {@code records.ser} can hold, so a
 * tampered file cannot make deserialization run code from any other class. Works on Java 8 (no
 * {@code ObjectInputFilter} needed). It also notes which {@code Record} classes the stream named, which
 * is how the locker's version is detected.
 */
public final class SafeObjectInputStream extends ObjectInputStream {

    /**
     * The classes the old releases wrote: the list, the three {@code Record} classes, their scramblers and
     * the arrays inside them. {@code byte[]} is the {@code mask} field of {@code PrivateKeyFileSecure}.
     */
    static final Set<String> ALLOWED = Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(
            "java.util.ArrayList",
            "java.lang.String",
            "[C",
            "[B",
            "code.srjn.filesecure.bean.Record",
            "code.srjn.filesecure.secure.impl.RevertFileSecure",
            "code.srjn.filesecure2.bean.Record",
            "code.srjn.filesecure2.secure.impl.RevertFileSecure",
            "code.srjn.filesecure2.secure.impl.PrivateKeyFileSecure",
            "code.srjn.filesecure3.bean.Record",
            "code.srjn.filesecure3.secure.impl.RevertFileSecure",
            "code.srjn.filesecure3.secure.impl.PrivateKeyFileSecure")));

    private final Set<LegacyVersion> recordVersions = new LinkedHashSet<LegacyVersion>();

    public SafeObjectInputStream(InputStream in) throws IOException {
        super(in);
    }

    @Override
    protected Class<?> resolveClass(ObjectStreamClass desc) throws IOException, ClassNotFoundException {
        String name = desc.getName();
        if (!ALLOWED.contains(name)) {
            throw new InvalidClassException(name, "class not allowed in records.ser");
        }
        LegacyVersion v = LegacyVersion.forRecordClass(name);
        if (v != null) {
            recordVersions.add(v);
        }
        return Class.forName(name, false, SafeObjectInputStream.class.getClassLoader());
    }

    @Override
    protected Class<?> resolveProxyClass(String[] interfaces) throws IOException {
        throw new InvalidClassException("proxy " + Arrays.toString(interfaces), "proxy classes not allowed in records.ser");
    }

    /** The versions whose {@code Record} class the stream has named so far. */
    public Set<LegacyVersion> recordVersions() {
        return Collections.unmodifiableSet(recordVersions);
    }
}
