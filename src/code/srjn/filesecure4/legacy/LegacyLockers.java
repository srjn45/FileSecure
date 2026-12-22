package code.srjn.filesecure4.legacy;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InvalidClassException;
import java.io.ObjectOutputStream;
import java.io.ObjectStreamException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Finds and opens lockers made by FileSecure v1, v2 and v3: a folder holding {@code records.ser} and a
 * {@code secure/} folder of {@code .encrypt} files. Only {@link #removeRecords} changes anything on disk.
 */
public final class LegacyLockers {

    public static final String RECORDS_FILE = "records.ser";

    private LegacyLockers() {
    }

    /** True if {@code dir} holds a {@code records.ser}, i.e. may be an old locker. */
    public static boolean isLegacyLocker(File dir) {
        return new File(dir, RECORDS_FILE).isFile();
    }

    /** True if {@code dir} holds a {@code records.ser} that {@link #open} accepts, even an empty one. */
    public static boolean isReadable(File dir) {
        try {
            open(dir);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    /**
     * The version of the locker in {@code dir}, told by the {@code Record} class stored in its
     * {@code records.ser}; null if the file holds no records (the old releases left an empty one behind).
     */
    public static LegacyVersion detectVersion(File dir) throws IOException {
        return open(dir).version();
    }

    /**
     * Reads {@code dir/records.ser} through {@link SafeObjectInputStream} and returns the reader for its
     * version.
     *
     * @throws FileNotFoundException if there is no {@code records.ser}
     * @throws LegacyFormatException if it is not a locker a release could have made: a class outside the
     *         allow-list, mixed versions, an unknown scrambler, or a path outside the locker folder
     */
    public static LegacyReader open(File dir) throws IOException {
        File recordsFile = new File(dir, RECORDS_FILE);
        if (!recordsFile.isFile()) {
            throw new FileNotFoundException(recordsFile.getPath());
        }
        if (recordsFile.length() == 0) {
            return empty(dir);
        }
        Set<LegacyVersion> versions = new LinkedHashSet<LegacyVersion>();
        List<?> raw = readRaw(recordsFile, versions);
        if (raw.isEmpty()) {
            return empty(dir);
        }
        if (versions.size() != 1) {
            throw new LegacyFormatException("records.ser mixes record versions " + versions);
        }
        LegacyVersion version = versions.iterator().next();
        switch (version) {
        case V1:
            return new V1Reader(dir, v1Records(raw));
        case V2:
            return new V2Reader(dir, v2Records(raw));
        case V3:
            List<char[]> keys = new ArrayList<char[]>();
            List<LegacyRecord> records = v3Records(raw, keys);
            return new V3Reader(dir, records, keys.size());
        default:
            throw new LegacyFormatException("unknown version " + version);
        }
    }

    /** The record list as the release serialized it; adds the {@code Record} versions it names to {@code versions}. */
    private static List<?> readRaw(File recordsFile, Set<LegacyVersion> versions) throws IOException {
        Object top;
        try (InputStream in = new BufferedInputStream(new FileInputStream(recordsFile))) {
            SafeObjectInputStream ois = new SafeObjectInputStream(in);
            top = ois.readObject();
            versions.addAll(ois.recordVersions());
        } catch (InvalidClassException e) {
            throw new LegacyFormatException("records.ser rejected: " + e.getMessage(), e);
        } catch (ObjectStreamException | ClassNotFoundException | ClassCastException e) {
            throw new LegacyFormatException("records.ser is not readable: " + e, e);
        }
        if (!(top instanceof ArrayList)) {
            throw new LegacyFormatException("records.ser does not hold a record list");
        }
        return (List<?>) top;
    }

    /**
     * Takes {@code gone} (records of {@code reader}, restored and deleted) off {@code records.ser}, as the
     * old releases did after a restore. The rest is written back in the same format, numbered 1..n, so the
     * release that made the locker can still read it. Written to {@code records.ser.part}, synced and
     * renamed, so a crash never loses the list.
     *
     * @throws IOException if {@code records.ser} is no longer the list {@code reader} was opened on
     */
    public static void removeRecords(LegacyReader reader, Collection<LegacyRecord> gone) throws IOException {
        if (gone.isEmpty()) {
            return;
        }
        File recordsFile = new File(reader.lockerDir(), RECORDS_FILE);
        List<LegacyRecord> known = reader.listRecords();
        List<LegacyRecord> now = open(reader.lockerDir()).listRecords();
        boolean same = now.size() == known.size();
        for (int i = 0; same && i < now.size(); i++) {
            same = now.get(i).toString().equals(known.get(i).toString());
        }
        if (!same) {
            throw new IOException("records.ser was changed by another program; it was not updated");
        }
        Set<LegacyRecord> drop = Collections.newSetFromMap(new IdentityHashMap<LegacyRecord, Boolean>());
        drop.addAll(gone);
        List<?> raw = readRaw(recordsFile, new LinkedHashSet<LegacyVersion>());
        ArrayList<Object> left = new ArrayList<Object>();
        for (int i = 0; i < raw.size(); i++) {
            if (!drop.contains(known.get(i))) {
                left.add(raw.get(i));
                setId(raw.get(i), left.size());
            }
        }
        File part = new File(reader.lockerDir(), RECORDS_FILE + ".part");
        try {
            try (FileOutputStream fos = new FileOutputStream(part);
                    ObjectOutputStream out = new ObjectOutputStream(new BufferedOutputStream(fos))) {
                out.writeObject(left);
                out.flush();
                fos.getFD().sync();
            }
            try {
                Files.move(part.toPath(), recordsFile.toPath(), StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(part.toPath(), recordsFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(part.toPath());
        }
    }

    private static void setId(Object record, int id) {
        if (record instanceof code.srjn.filesecure.bean.Record) {
            ((code.srjn.filesecure.bean.Record) record).setId(id);
        } else if (record instanceof code.srjn.filesecure2.bean.Record) {
            ((code.srjn.filesecure2.bean.Record) record).setId(id);
        } else {
            ((code.srjn.filesecure3.bean.Record) record).setId(id);
        }
    }

    private static LegacyReader empty(File dir) {
        return new BaseLegacyReader(dir, Collections.<LegacyRecord>emptyList()) {
            @Override
            public LegacyVersion version() {
                return null;
            }

            @Override
            ChunkSizes chunkSizes(LegacyRecord record, char[] key) {
                throw new IllegalStateException("empty locker");
            }
        };
    }

    private static List<LegacyRecord> v1Records(List<?> raw) throws LegacyFormatException {
        List<LegacyRecord> out = new ArrayList<LegacyRecord>();
        for (Object o : raw) {
            if (!(o instanceof code.srjn.filesecure.bean.Record)) {
                throw unexpected(o, LegacyVersion.V1);
            }
            code.srjn.filesecure.bean.Record r = (code.srjn.filesecure.bean.Record) o;
            if (!(r.getSecure() instanceof code.srjn.filesecure.secure.impl.RevertFileSecure)) {
                throw unknownScrambler(r.getSecure(), r.getOriginalFileName());
            }
            out.add(record(LegacyVersion.V1, out.size(), r.getId(), r.getOriginalFileName(),
                    r.getEncryptedFileName(), 0, null));
        }
        return out;
    }

    private static List<LegacyRecord> v2Records(List<?> raw) throws LegacyFormatException {
        List<LegacyRecord> out = new ArrayList<LegacyRecord>();
        for (Object o : raw) {
            if (!(o instanceof code.srjn.filesecure2.bean.Record)) {
                throw unexpected(o, LegacyVersion.V2);
            }
            code.srjn.filesecure2.bean.Record r = (code.srjn.filesecure2.bean.Record) o;
            if (!(r.getSecure() instanceof code.srjn.filesecure2.secure.impl.RevertFileSecure)) {
                throw unknownScrambler(r.getSecure(), r.getOriginalFileName());
            }
            out.add(record(LegacyVersion.V2, out.size(), r.getId(), r.getOriginalFileName(),
                    r.getEncryptedFileName(), 0, null));
        }
        return out;
    }

    /** Reads v3 records; {@code keys} receives each distinct key once, in order of first use. */
    private static List<LegacyRecord> v3Records(List<?> raw, List<char[]> keys) throws LegacyFormatException {
        List<LegacyRecord> out = new ArrayList<LegacyRecord>();
        for (Object o : raw) {
            if (!(o instanceof code.srjn.filesecure3.bean.Record)) {
                throw unexpected(o, LegacyVersion.V3);
            }
            code.srjn.filesecure3.bean.Record r = (code.srjn.filesecure3.bean.Record) o;
            if (!(r.getSecure() instanceof code.srjn.filesecure3.secure.impl.RevertFileSecure)) {
                throw unknownScrambler(r.getSecure(), r.getOriginalFileName());
            }
            char[] key = r.getKey();
            if (key == null || key.length == 0) {
                throw new LegacyFormatException("v3 record without a key: " + r.getOriginalFileName());
            }
            int group = 0;
            for (int i = 0; i < keys.size(); i++) {
                if (Arrays.equals(keys.get(i), key)) {
                    group = i + 1;
                    break;
                }
            }
            if (group == 0) {
                keys.add(key);
                group = keys.size();
            }
            out.add(record(LegacyVersion.V3, out.size(), r.getId(), r.getOriginalFileName(),
                    r.getEncryptedFileName(), group, key.clone()));
        }
        return out;
    }

    private static LegacyRecord record(LegacyVersion v, int index, int storedId, String path, String encrypted,
            int keyGroup, char[] key) throws LegacyFormatException {
        // The old writeRecords numbered records 1..n before saving; fall back to the position if not.
        int id = storedId > 0 ? storedId : index + 1;
        return new LegacyRecord(v, id, path, LegacyPaths.normalize(path), LegacyPaths.checkFileName(encrypted),
                keyGroup, key);
    }

    private static LegacyFormatException unexpected(Object o, LegacyVersion v) {
        return new LegacyFormatException("records.ser holds "
                + (o == null ? "null" : o.getClass().getName()) + " in a " + v + " record list");
    }

    private static LegacyFormatException unknownScrambler(Object secure, String path) {
        return new LegacyFormatException("unsupported scrambler "
                + (secure == null ? "null" : secure.getClass().getName()) + " for " + path);
    }
}
