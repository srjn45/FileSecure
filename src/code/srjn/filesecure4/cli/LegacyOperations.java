package code.srjn.filesecure4.cli;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.CRC32;

import code.srjn.filesecure4.core.MasterKey;
import code.srjn.filesecure4.legacy.LegacyLockers;
import code.srjn.filesecure4.legacy.LegacyReader;
import code.srjn.filesecure4.legacy.LegacyRecord;
import code.srjn.filesecure4.legacy.LegacyVersion;

/**
 * unlock and migrate for a locker made by FileSecure 1, 2 or 3, as safely as {@link Operations}: an
 * {@code .encrypt} file is only deleted once its restored or migrated copy is on disk and was read back.
 */
final class LegacyOperations {

    private final Workspace ws;
    private final Operations ops;
    private final PrintStream out;
    private final LegacyReader reader;
    /** The v3 keys the person gave, by key group. */
    private final Map<Integer, char[]> keys = new HashMap<>();
    /** How many records still need each .encrypt file (one each, unless an old clock change reused a name). */
    private final Map<String, AtomicInteger> uses = new HashMap<>();

    LegacyOperations(Workspace ws, Operations ops, LegacyReader reader) {
        this.ws = ws;
        this.ops = ops;
        this.out = ws.term.out();
        this.reader = reader;
        for (LegacyRecord r : reader.listRecords()) {
            uses.computeIfAbsent(r.encryptedName(), k -> new AtomicInteger()).incrementAndGet();
        }
    }

    /** The records whose .encrypt file is there. */
    static List<LegacyRecord> present(LegacyReader reader) {
        List<LegacyRecord> found = new ArrayList<>();
        for (LegacyRecord r : reader.listRecords()) {
            if (isPresent(reader, r)) {
                found.add(r);
            }
        }
        return found;
    }

    private static boolean isPresent(LegacyReader reader, LegacyRecord r) {
        return Files.isRegularFile(reader.encryptedFile(r).toPath(), LinkOption.NOFOLLOW_LINKS);
    }

    private void describeLocker(int files) {
        int v = reader.version().ordinal() + 1;
        out.println("FileSecure " + v + " locker: " + count(files) + ".");
        if (!reader.needsKey()) {
            out.println("Warning: FileSecure " + v + " had no password, so anyone with access to this folder could "
                    + "have read these files.");
        }
    }

    private static String count(int n) {
        return n + " file" + (n == 1 ? "" : "s");
    }

    // ------------------------------------------------------------------ keys

    /** Asks once for each distinct v3 key that {@code records} need; a wrong one ends the command. */
    private void askKeys(List<LegacyRecord> records) throws IOException, CliException {
        if (!reader.needsKey()) {
            return;
        }
        Map<Integer, List<LegacyRecord>> groups = new TreeMap<>();
        for (LegacyRecord r : records) {
            groups.computeIfAbsent(r.keyGroup(), k -> new ArrayList<>()).add(r);
        }
        if (groups.size() > 1) {
            out.println("These files were locked with " + groups.size() + " different keys.");
        }
        for (Map.Entry<Integer, List<LegacyRecord>> g : groups.entrySet()) {
            String first = g.getValue().get(0).path();
            int more = g.getValue().size() - 1;
            while (!keys.containsKey(g.getKey())) {
                char[] key = ws.askPassword("FileSecure 3 key for " + first
                        + (more > 0 ? " and " + more + " more" : "") + ": ", "key");
                // the person can't tell which key we mean, so any key still missing will do
                Integer match = null;
                for (Map.Entry<Integer, List<LegacyRecord>> other : groups.entrySet()) {
                    if (!keys.containsKey(other.getKey()) && reader.keyMatches(other.getValue().get(0), key)) {
                        match = other.getKey();
                    }
                }
                if (match == null) {
                    Arrays.fill(key, '\0');
                    throw new CliException("Wrong key for " + first + ". Nothing was changed.", CliException.PASSWORD);
                }
                keys.put(match, key);
                if (!match.equals(g.getKey())) {
                    out.println("That is the key for " + groups.get(match).get(0).path() + "; noted.");
                }
            }
        }
    }

    private void forgetKeys() {
        for (char[] k : keys.values()) {
            Arrays.fill(k, '\0');
        }
        keys.clear();
    }

    // ------------------------------------------------------------------ one record

    /** One record with its .encrypt file, as something to restore. */
    private final class Item implements Operations.Locked {
        final LegacyRecord record;
        final Path file;
        final long size;
        final long mtime;

        Item(LegacyRecord record) throws IOException {
            this.record = record;
            this.file = reader.encryptedFile(record).toPath();
            BasicFileAttributes a = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            this.size = a.size();
            // the old releases didn't keep the original's time; when it was locked is the closest there is
            this.mtime = a.lastModifiedTime().toMillis();
        }

        InputStream open() throws IOException {
            return reader.openDecrypted(record, keys.get(record.keyGroup()));
        }

        @Override
        public String path() {
            return record.path();
        }

        @Override
        public long size() {
            return size;
        }

        @Override
        public long mtimeMillis() {
            return mtime;
        }

        @Override
        public void copyTo(OutputStream to, Operations.Worker w) throws IOException {
            long total = 0;
            try (InputStream in = open()) {
                int n;
                while ((n = in.read(w.buf)) > 0) {
                    to.write(w.buf, 0, n);
                    total += n;
                }
            }
            if (total != size) {
                throw new IOException("its encrypted file changed while it was read");
            }
        }

        @Override
        public long crc(Operations.Worker w) throws IOException {
            CRC32 crc = new CRC32();
            try (InputStream in = open()) {
                int n;
                while ((n = in.read(w.buf)) > 0) {
                    crc.update(w.buf, 0, n);
                }
            }
            return crc.getValue();
        }

        void checkUnchanged() throws IOException {
            Item now = new Item(record);
            if (now.size != size || now.mtime != mtime) {
                throw new IOException("its encrypted file changed while it was read; left as it was");
            }
        }

        @Override
        public void remove() throws IOException {
            if (uses.get(record.encryptedName()).decrementAndGet() == 0) {
                Files.delete(file);
            }
        }
    }

    private long totalSize(List<LegacyRecord> records) {
        long total = 0;
        for (LegacyRecord r : records) {
            total += reader.encryptedFile(r).length();
        }
        return total;
    }

    private static List<Map.Entry<String, List<LegacyRecord>>> byPath(List<LegacyRecord> records) {
        Map<String, List<LegacyRecord>> m = new TreeMap<>();
        for (LegacyRecord r : records) {
            m.computeIfAbsent(r.path(), k -> new ArrayList<>()).add(r);
        }
        return new ArrayList<>(m.entrySet());
    }

    // ------------------------------------------------------------------ unlock

    /**
     * Restores the records to their original paths, as {@link Operations#unlock} does. Without {@code keep},
     * the restored ones are deleted and taken off records.ser, so the release that made the locker still
     * reads the rest. Returns 0, or 1 if any file failed.
     */
    int unlock(List<LegacyRecord> chosen, boolean keep, boolean dryRun) throws IOException, CliException {
        if (chosen.isEmpty()) {
            out.println("No files to unlock.");
            return 0;
        }
        describeLocker(chosen.size());
        List<LegacyRecord> present = new ArrayList<>(chosen);
        present.removeIf(r -> !isPresent(reader, r));
        long total = totalSize(present);
        if (dryRun) {
            int problems = 0;
            for (LegacyRecord r : chosen) {
                boolean exists = Files.exists(ws.legacyTarget(r.path()), LinkOption.NOFOLLOW_LINKS);
                boolean here = isPresent(reader, r);
                problems += exists || !here ? 1 : 0;
                out.println("would unlock  " + r.path() + "  ("
                        + Progress.size(reader.encryptedFile(r).length()) + ")"
                        + (!here ? "  -- its encrypted file is missing" : exists
                                ? "  -- a file is already there: kept if identical, else not overwritten" : ""));
            }
            out.println("Dry run: " + count(chosen.size()) + " (" + Progress.size(total) + ") would be unlocked"
                    + (keep ? ", keeping the encrypted copies" : "") + "; nothing was changed.");
            return problems > 0 ? 1 : 0;
        }
        List<LegacyRecord> gone = Collections.synchronizedList(new ArrayList<>());
        Progress progress = new Progress(ws.term, chosen.size(), total);
        int failed;
        try {
            askKeys(present);
            Batch batch = new Batch(progress);
            failed = ops.forEach(byPath(chosen), progress, batch, (item, w) -> {
                Path target = ws.legacyTarget(item.getKey());
                // a path locked twice: the last one is the newest, and the one the old releases left in place
                List<LegacyRecord> records = new ArrayList<>(item.getValue());
                Collections.reverse(records);
                boolean first = true;
                for (LegacyRecord r : records) {
                    if (!first) {
                        batch.flush(); // the next copy of this path must see the one restored before it
                    }
                    first = false;
                    if (isPresent(reader, r)) {
                        // taken off records.ser only once its encrypted file is gone
                        ops.restoreOne(new Item(r), target, keep, progress, w, batch, () -> gone.add(r));
                    } else if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)
                            && Files.isDirectory(ws.secureDir)) {
                        // an earlier unlock was cut off after restoring it, before records.ser was updated
                        progress.fileDone();
                        progress.say("Unlocked    " + r.path() + " (it was already restored)");
                        if (!keep) {
                            gone.add(r);
                        }
                    } else {
                        throw new IOException("its encrypted file secure/" + r.encryptedName() + " is missing");
                    }
                }
            }, Map.Entry::getKey);
        } finally {
            forgetKeys();
            if (!gone.isEmpty()) {
                LegacyLockers.removeRecords(reader, gone);
                SafeIo.fsyncDir(ws.root);
            }
        }
        ops.summary("Unlocked", progress, failed);
        if (progress.files() > 0) {
            if (gone.size() < reader.listRecords().size()) {
                out.println("This locker is still in the old format, which protects nothing. Run `secure migrate` to "
                        + "convert it to FileSecure 4.");
            } else {
                out.println("The old locker is empty now. `secure lock` protects files with FileSecure 4.");
            }
        }
        return failed > 0 ? 1 : 0;
    }

    // ------------------------------------------------------------------ migrate

    /**
     * Converts every record to FileSecure 4, decrypting and encrypting in one stream, so no plaintext
     * reaches the disk. records.ser is only renamed (to records.ser.migrated) once no file is left to
     * convert; until then, running it again picks up where it stopped. Returns 0, or 1 if any file failed
     * or is missing.
     */
    int migrate(Workspace.State state, boolean dryRun) throws IOException, CliException {
        List<LegacyRecord> all = reader.listRecords();
        List<LegacyRecord> present = present(reader);
        long total = totalSize(present);
        boolean resuming = state == Workspace.State.V4;
        describeLocker(all.size());
        if (dryRun) {
            for (LegacyRecord r : present) {
                out.println("would migrate  " + r.path() + "  (" + Progress.size(reader.encryptedFile(r).length())
                        + ")");
            }
            int absent = all.size() - present.size();
            out.println("Dry run: " + count(present.size()) + " (" + Progress.size(total) + ") would be migrated"
                    + (absent > 0 ? "; " + count(absent) + " no longer in the old locker (migrated, restored or lost)"
                            : "")
                    + "; nothing was changed.");
            return 0;
        }
        if (present.isEmpty() && !resuming) {
            throw new CliException("None of this locker's encrypted files are in " + ws.secureDir
                    + ", so there is nothing to migrate. Nothing was changed.", CliException.LOCKER);
        }

        MasterKey master = null;
        int failed;
        List<String> lost = Collections.synchronizedList(new ArrayList<>());
        Progress progress;
        try {
            askKeys(present);
            if (resuming) {
                out.println("There is already a FileSecure 4 locker here: the files are added to it.");
                master = ws.unlock();
            } else {
                master = ws.createLocker();
            }
            ws.cleanStaleParts();
            Map<String, List<Entry>> index = ws.scan(master).byPath();
            MasterKey m = master;
            progress = new Progress(ws.term, present.size(), total);
            Progress p = progress;
            Batch batch = new Batch(progress);
            failed = ops.forEach(byPath(all), progress, batch, (item, w) -> {
                List<Entry> existing = index.getOrDefault(item.getKey(), Collections.emptyList());
                for (LegacyRecord r : item.getValue()) {
                    if (isPresent(reader, r)) {
                        migrateOne(m, new Item(r), existing, p, w, batch);
                    } else if (existing.isEmpty()
                            && !Files.exists(ws.legacyTarget(r.path()), LinkOption.NOFOLLOW_LINKS)) {
                        lost.add(r.path());
                        p.say("MISSING " + r.path() + ": its encrypted file secure/" + r.encryptedName()
                                + " is gone, and it is neither in the new locker nor in the folder");
                    }
                }
            }, Map.Entry::getKey);
        } finally {
            forgetKeys();
            if (master != null) {
                master.destroy();
            }
        }
        ops.summary("Migrated", progress, failed);
        if (failed > 0) {
            out.println("The migration is not finished: run `secure migrate` again to retry the failed files.");
            return 1;
        }
        finish();
        return lost.isEmpty() ? 0 : 1;
    }

    private void migrateOne(MasterKey master, Item item, List<Entry> existing, Progress progress, Operations.Worker w,
            Batch batch) throws IOException {
        String rel = item.path();
        try {
            ws.target(rel);
        } catch (IOException | RuntimeException e) {
            throw new IOException("FileSecure 4 can't hold a file with this path; restore it with `secure unlock` ("
                    + e.getMessage() + ")", e);
        }
        long crc = 0;
        boolean read = false;
        for (Entry e : existing) {
            if (e.meta.size() != item.size) {
                continue;
            }
            if (!read) {
                crc = item.crc(w);
                read = true;
            }
            if (Workspace.contentCrc(w.codec, master, e.file, e.meta) == crc) {
                // an earlier run was cut off after saving it
                item.remove();
                progress.addBytes(item.size);
                progress.fileDone();
                progress.say("Migrated    " + rel + " (it was already in the new locker)");
                return;
            }
        }
        // the old releases could lock two files under one path; both are kept, unlock restores the newest first
        ops.store(master, rel, item.size, item.mtime, item::open, false, item::checkUnchanged, progress, w, batch,
                written -> {
                    item.remove();
                    progress.fileDone();
                    progress.say("Migrated    " + rel);
                });
    }

    /** Renames records.ser to records.ser.migrated (or .migrated.2, ... if an earlier one is there). */
    private void finish() throws IOException {
        String base = Workspace.RECORDS + ".migrated";
        Path to = ws.root.resolve(base);
        for (int i = 2; Files.exists(to, LinkOption.NOFOLLOW_LINKS); i++) {
            to = ws.root.resolve(base + "." + i);
        }
        SafeIo.moveNew(ws.recordsFile(), to);
        SafeIo.fsyncDir(ws.root);
        out.println("The locker is now a FileSecure 4 locker. The old file list was kept as " + SafeIo.name(to) + ".");
        if (reader.version() == LegacyVersion.V3) {
            out.println("It still holds the old keys in plain text: delete it once you have checked the new locker.");
        }
    }
}
