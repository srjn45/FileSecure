package code.srjn.test.legacy;

import java.io.File;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.List;

/**
 * Runs in a child JVM whose classpath is a release jar plus this class only, so every class it touches
 * is the release's own. Uses only the JDK and reflection. The working directory is the locker folder, as
 * for the old releases.
 *
 * <pre>
 * v3-lock &lt;key&gt; &lt;./path&gt;...             lock files as secure-v3.1.jar's menu does, with its own encryptFile
 * windows-paths &lt;RecordClass&gt;            rewrite every stored path with \ separators (as Windows stored them)
 * set-path &lt;RecordClass&gt; &lt;index&gt; &lt;path&gt;   overwrite one stored path
 * set-name &lt;RecordClass&gt; &lt;index&gt; &lt;name&gt;   overwrite one stored .encrypt name
 * </pre>
 */
public class LegacyDriver {

    public static void main(String[] args) throws Exception {
        String mode = args[0];
        if ("v3-lock".equals(mode)) {
            v3Lock(args[1].toCharArray(), args);
            return;
        }
        Class<?> recordClass = Class.forName(args[1]);
        List<Object> records = readRecords(recordClass);
        Method getPath = recordClass.getMethod("getOriginalFileName");
        Method setPath = recordClass.getMethod("setOriginalFileName", String.class);
        if ("windows-paths".equals(mode)) {
            for (Object r : records) {
                setPath.invoke(r, ((String) getPath.invoke(r)).replace('/', '\\'));
            }
        } else if ("set-path".equals(mode)) {
            setPath.invoke(records.get(Integer.parseInt(args[2])), args[3]);
        } else if ("set-name".equals(mode)) {
            recordClass.getMethod("setEncryptedFileName", String.class)
                    .invoke(records.get(Integer.parseInt(args[2])), args[3]);
        } else {
            throw new IllegalArgumentException("unknown mode " + mode);
        }
        recordClass.getMethod("writeRecords", List.class).invoke(null, records);
    }

    @SuppressWarnings("unchecked")
    private static List<Object> readRecords(Class<?> recordClass) throws Exception {
        return (List<Object>) recordClass.getMethod("readRecords").invoke(null);
    }

    /** The per-file steps of secure-v3.1.jar's "Secure File" menu, using the jar's private encryptFile. */
    private static void v3Lock(char[] key, String[] args) throws Exception {
        Class<?> secure = Class.forName("code.srjn.filesecure3.Secure");
        Class<?> fileSecure = Class.forName("code.srjn.filesecure3.secure.FileSecure");
        Class<?> recordClass = Class.forName("code.srjn.filesecure3.bean.Record");
        Object revert = Class.forName("code.srjn.filesecure3.secure.impl.RevertFileSecure").newInstance();
        Method encrypt = secure.getDeclaredMethod("encryptFile", String.class, String.class, fileSecure, char[].class);
        encrypt.setAccessible(true);
        String secureDir = "." + File.separator + "secure" + File.separator;
        new File(secureDir).mkdirs();
        for (int i = 2; i < args.length; i++) {
            String inFile = args[i];
            String outFile = System.currentTimeMillis() + ".encrypt";
            Thread.sleep(1);
            encrypt.invoke(null, inFile, secureDir + outFile, revert, key);
            List<Object> records = readRecords(recordClass);
            records.add(recordClass.getConstructor(String.class, String.class, fileSecure, char[].class)
                    .newInstance(inFile, outFile, revert, key));
            recordClass.getMethod("writeRecords", List.class).invoke(null, records);
            Files.delete(Paths.get(inFile));
        }
    }
}
