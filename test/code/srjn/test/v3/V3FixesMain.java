package code.srjn.test.v3;

import code.srjn.filesecure3.bean.DirectoryHandler;
import code.srjn.filesecure3.bean.FileWrapper;
import code.srjn.filesecure3.bean.Record;
import code.srjn.filesecure3.menuaction.DecryptFiles;
import code.srjn.filesecure3.menuaction.EncryptFiles;
import code.srjn.filesecure3.secure.impl.RevertFileSecure;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/**
 * Drives the fixed v3 code without the menu, for {@link V3FixesTest}. v3 keeps its locker relative to
 * the working directory, so this runs in a child JVM inside a temporary directory.
 *
 * Modes:
 *   encrypt &lt;key&gt; &lt;path&gt;...        secure the given files (all of them, id 0)
 *   encrypt-all &lt;key&gt;               secure every file DirectoryHandler finds
 *   decrypt &lt;key&gt; &lt;id&gt; &lt;remove&gt;   restore record id (0 = all); remove = true/false
 *   set-path &lt;id&gt; &lt;path&gt;           overwrite a record's stored original path
 *   list                            print "id|original|encrypted" per record
 *   empty-key                       try encrypt and decrypt with an empty key
 */
public class V3FixesMain {

    public static void main(String[] args) throws Exception {
        String mode = args[0];
        if ("encrypt".equals(mode)) {
            List<FileWrapper> files = new ArrayList<>();
            for (int i = 2; i < args.length; i++) {
                files.add(new FileWrapper(i - 1, new File(args[i])));
            }
            new EncryptFiles(new RevertFileSecure()).execute(files, 0, args[1].toCharArray());
        } else if ("encrypt-all".equals(mode)) {
            new EncryptFiles(new RevertFileSecure()).execute(new DirectoryHandler().getFiles(), 0,
                    args[1].toCharArray());
        } else if ("decrypt".equals(mode)) {
            int n = new DecryptFiles().execute(Record.readRecords(), Integer.parseInt(args[2]),
                    args[1].toCharArray(), Boolean.parseBoolean(args[3]));
            System.out.println("restored=" + n);
        } else if ("set-path".equals(mode)) {
            List<Record> records = Record.readRecords();
            for (Record r : records) {
                if (r.getId() == Integer.parseInt(args[1])) {
                    r.setOriginalFileName(args[2]);
                }
            }
            Record.writeRecords(records);
        } else if ("list".equals(mode)) {
            for (Record r : Record.readRecords()) {
                System.out.println(r.getId() + "|" + r.getOriginalFileName() + "|" + r.getEncryptedFileName());
            }
        } else if ("empty-key".equals(mode)) {
            List<FileWrapper> files = new ArrayList<>();
            files.add(new FileWrapper(1, new File("." + File.separator + "data.bin")));
            try {
                new EncryptFiles(new RevertFileSecure()).execute(files, 0, new char[0]);
                System.out.println("encrypt accepted empty key");
            } catch (IllegalArgumentException e) {
                System.out.println("encrypt rejected");
            }
            try {
                new DecryptFiles().execute(Record.readRecords(), 0, new char[0], true);
                System.out.println("decrypt accepted empty key");
            } catch (IllegalArgumentException e) {
                System.out.println("decrypt rejected");
            }
        } else {
            throw new IllegalArgumentException("unknown mode " + mode);
        }
    }
}
