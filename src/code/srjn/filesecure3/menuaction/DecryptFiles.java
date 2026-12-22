package code.srjn.filesecure3.menuaction;

import code.srjn.filesecure3.bean.Record;
import code.srjn.filesecure3.secure.FileSecure;
import code.srjn.filesecure3.secure.impl.RevertFileSecure;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static code.srjn.filesecure3.Secure.SECURE_DIR;

public class DecryptFiles {

    /**
     * Restores the record with the given id, or every record when id is 0. {@code records} is the full
     * list from records.ser: only the restored records are removed from it (when
     * {@code deleteEncryptedFile} is set), and it is written back once at the end.
     *
     * @return the number of files restored
     */
    public int execute(List<Record> records, int id, char[] key, boolean deleteEncryptedFile) throws Exception {
        ChunkedTransform.checkKey(key);
        List<Record> selected = new ArrayList<>();
        for (Record r : records) {
            if (id == 0 || r.getId() == id) {
                selected.add(r);
            }
        }
        if (selected.isEmpty()) {
            System.out.println("No records selected");
            return 0;
        }

        byte[] buffer = ChunkedTransform.newBuffer(key);
        List<Record> restored = new ArrayList<>();
        int count = 0;
        for (Record record : selected) {
            String original = ChunkedTransform.normalizePath(record.getOriginalFileName());
            if (!Arrays.equals(record.getKey(), key)) {
                System.out.println("Incorrect Key for " + original);
                continue;
            }
            FileSecure secure = record.getSecure() != null ? record.getSecure() : new RevertFileSecure();
            try {
                ChunkedTransform.transform(Paths.get(SECURE_DIR + record.getEncryptedFileName()),
                        Paths.get(original), key, secure, false, buffer);
            } catch (Exception e) {
                System.out.println("Could not restore " + original + ": " + e);
                continue;
            }
            count++;
            if (deleteEncryptedFile) {
                Files.deleteIfExists(Paths.get(SECURE_DIR + record.getEncryptedFileName()));
                restored.add(record);
                System.out.println("File Decrypted and Removed Secured File: " + original);
            } else {
                System.out.println("File Decrypted: " + original);
            }
        }
        if (!restored.isEmpty()) {
            records.removeIf(r -> restored.stream().anyMatch(x -> x == r));
            Record.writeRecords(records);
        }
        return count;
    }
}
