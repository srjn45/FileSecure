package code.srjn.test.v3;

import code.srjn.filesecure3.bean.FileWrapper;
import code.srjn.filesecure3.bean.Record;
import code.srjn.filesecure3.menuaction.DecryptFiles;
import code.srjn.filesecure3.menuaction.EncryptFiles;
import code.srjn.filesecure3.secure.impl.RevertFileSecure;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/**
 * Drives v3 EncryptFiles / DecryptFiles without the menu or a console. v3 keeps its locker relative to
 * the working directory, so {@link V3SmokeTest} runs this in a child JVM inside a temporary directory.
 *
 * Usage: encrypt &lt;key&gt; &lt;relative-path&gt;...  |  decrypt &lt;key&gt;
 */
public class V3SmokeMain {

    public static void main(String[] args) throws Exception {
        String mode = args[0];
        char[] key = args[1].toCharArray();
        if ("encrypt".equals(mode)) {
            List<FileWrapper> files = new ArrayList<>();
            for (int i = 2; i < args.length; i++) {
                files.add(new FileWrapper(i - 1, new File(args[i])));
            }
            new EncryptFiles(new RevertFileSecure()).execute(files, 0, key);
        } else if ("decrypt".equals(mode)) {
            List<Record> records = Record.readRecords();
            new DecryptFiles().execute(records, 0, key, true);
        } else {
            throw new IllegalArgumentException("unknown mode " + mode);
        }
    }
}
