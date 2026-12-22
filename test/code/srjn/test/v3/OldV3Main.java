package code.srjn.test.v3;

import java.io.File;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.List;

/**
 * Drives the released v3.1 jar (build/FileSecure3.zip) by reflection, so the test can check that the
 * fixed code and the release read each other's lockers. Run with only the old jar and the test
 * classes on the classpath. The release keeps its logic in private static methods of Secure.
 *
 * Modes: encrypt &lt;key&gt; &lt;path&gt; &lt;encrypted-name&gt;  |  decrypt &lt;key&gt;
 */
public class OldV3Main {

    public static void main(String[] args) throws Exception {
        Class<?> secure = Class.forName("code.srjn.filesecure3.Secure");
        Class<?> record = Class.forName("code.srjn.filesecure3.bean.Record");
        Class<?> fileSecure = Class.forName("code.srjn.filesecure3.secure.FileSecure");
        String dir = "." + File.separator + "secure" + File.separator;
        char[] key = args[1].toCharArray();
        if ("encrypt".equals(args[0])) {
            Object revert = Class.forName("code.srjn.filesecure3.secure.impl.RevertFileSecure").newInstance();
            new File(dir).mkdirs();
            Method enc = secure.getDeclaredMethod("encryptFile", String.class, String.class, fileSecure,
                    char[].class);
            enc.setAccessible(true);
            enc.invoke(null, args[2], dir + args[3], revert, key);
            @SuppressWarnings("unchecked")
            List<Object> records = (List<Object>) record.getMethod("readRecords").invoke(null);
            Constructor<?> c = record.getConstructor(String.class, String.class, fileSecure, char[].class);
            records.add(c.newInstance(args[2], args[3], revert, key));
            record.getMethod("writeRecords", List.class).invoke(null, records);
            Files.delete(Paths.get(args[2]));
        } else if ("decrypt".equals(args[0])) {
            Method dec = secure.getDeclaredMethod("decryptFile", String.class, String.class, fileSecure,
                    char[].class);
            dec.setAccessible(true);
            @SuppressWarnings("unchecked")
            List<Object> records = (List<Object>) record.getMethod("readRecords").invoke(null);
            for (Object r : records) {
                dec.invoke(null, dir + record.getMethod("getEncryptedFileName").invoke(r),
                        record.getMethod("getOriginalFileName").invoke(r), record.getMethod("getSecure").invoke(r),
                        key);
            }
            System.out.println("old-restored=" + records.size());
        }
    }
}
