package code.srjn.test.v3;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** Runs a class in a child JVM with a chosen classpath, working directory and stdin. */
final class V3Process {

    private V3Process() {
    }

    /** The current classpath with every entry made absolute. */
    static String classPath() {
        StringBuilder sb = new StringBuilder();
        for (String entry : System.getProperty("java.class.path").split(File.pathSeparator)) {
            if (!entry.isEmpty()) {
                if (sb.length() > 0) {
                    sb.append(File.pathSeparator);
                }
                sb.append(new File(entry).getAbsolutePath());
            }
        }
        return sb.toString();
    }

    /** The classpath entry that holds the test classes (and not the main classes). */
    static String testClassesDir() throws Exception {
        return new File(V3Process.class.getProtectionDomain().getCodeSource().getLocation().toURI())
                .getAbsolutePath();
    }

    static final class Result {
        final int exitCode;
        final String output;

        Result(int exitCode, String output) {
            this.exitCode = exitCode;
            this.output = output;
        }
    }

    static Result run(File workDir, String classPath, String stdin, String mainClass, String... args)
            throws Exception {
        List<String> cmd = new ArrayList<>();
        cmd.add(System.getProperty("java.home") + File.separator + "bin" + File.separator + "java");
        cmd.add("-cp");
        cmd.add(classPath);
        cmd.add(mainClass);
        for (String a : args) {
            cmd.add(a);
        }
        Process p = new ProcessBuilder(cmd).directory(workDir).redirectErrorStream(true).start();
        try (OutputStream in = p.getOutputStream()) {
            if (stdin != null) {
                in.write(stdin.getBytes("UTF-8"));
            }
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (InputStream is = p.getInputStream()) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
        }
        if (!p.waitFor(2, TimeUnit.MINUTES)) {
            p.destroyForcibly();
            throw new AssertionError("child JVM timed out: " + mainClass);
        }
        return new Result(p.exitValue(), new String(out.toByteArray(), "UTF-8"));
    }
}
