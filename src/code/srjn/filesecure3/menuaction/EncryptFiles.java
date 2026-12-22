package code.srjn.filesecure3.menuaction;

import code.srjn.filesecure3.bean.FileWrapper;
import code.srjn.filesecure3.bean.Record;
import code.srjn.filesecure3.secure.FileSecure;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

import static code.srjn.filesecure3.Secure.SECURE_DIR;

public class EncryptFiles {

    /** records.ser is written (and the secured originals deleted) at least this often. */
    static final int FLUSH_EVERY = 100;

    private static long lastName;

    private FileSecure fileSecure;

    public EncryptFiles(FileSecure fileSecure) {
        this.fileSecure = fileSecure;
    }

    public void execute(List<FileWrapper> files, int id, char[] key) throws Exception {
        ChunkedTransform.checkKey(key);
        List<String> inFiles;
        if (id == 0) {
            inFiles = files.stream().map(f -> f.getPath()).collect(Collectors.toList());
        } else {
            inFiles = files.stream().filter(f -> f.getId() == id)
                    .map(f -> f.getPath()).collect(Collectors.toList());
        }
        if (inFiles.isEmpty()) {
            System.out.println("No files selected");
            return;
        }

        File secureDir = new File(SECURE_DIR);
        secureDir.mkdirs();
        byte[] buffer = ChunkedTransform.newBuffer(key);
        List<Record> records = Record.readRecords();
        List<String> toDelete = new ArrayList<>();

        for (String inFile : inFiles) {
            String outFile = nextName(secureDir);
            try {
                ChunkedTransform.transform(Paths.get(inFile), Paths.get(SECURE_DIR + outFile), key, fileSecure,
                        true, buffer);
            } catch (IOException e) {
                System.out.println("Could not encrypt " + inFile + ": " + e);
                continue;
            }
            records.add(new Record(inFile, outFile, fileSecure, key.clone()));
            toDelete.add(inFile);
            if (toDelete.size() >= FLUSH_EVERY) {
                flush(records, toDelete);
            }
        }
        flush(records, toDelete);
    }

    /**
     * Saves the records, and only then deletes the originals they cover: a crash before the save leaves
     * the originals in place (plus an unused .encrypt file), never a file with no record.
     */
    private static void flush(List<Record> records, List<String> toDelete) throws IOException {
        if (toDelete.isEmpty()) {
            return;
        }
        Record.writeRecords(records);
        for (String inFile : toDelete) {
            Files.delete(Paths.get(inFile));
            System.out.println("File Encrypted: " + inFile);
        }
        toDelete.clear();
    }

    /**
     * A new numeric name, as v3 always used (a timestamp), made unique by counting up from the last one
     * handed out instead of sleeping, and skipping any name already in the folder.
     */
    static synchronized String nextName(File secureDir) {
        long n = Math.max(System.currentTimeMillis(), lastName + 1);
        while (new File(secureDir, n + ".encrypt").exists()
                || new File(secureDir, n + ".encrypt" + ChunkedTransform.PART_SUFFIX).exists()) {
            n++;
        }
        lastName = n;
        return n + ".encrypt";
    }
}
