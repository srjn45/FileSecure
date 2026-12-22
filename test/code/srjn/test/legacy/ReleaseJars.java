package code.srjn.test.legacy;

import code.srjn.test.TestFiles;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Makes legacy lockers the way users made them: with the release jars shipped in {@code build/*.zip},
 * driven through their own menus. v1 and v2 read the menu with a Scanner, so plain pipes do; v3.1 reads
 * the key from {@code System.console()}, so it runs under a pseudo-terminal ({@code script}) where one is
 * available, and otherwise through {@link LegacyDriver}, which calls the jar's own encrypt method.
 */
final class ReleaseJars {

    static final String V1_ZIP = "FileSecure.zip";
    static final String V2_ZIP = "FileSecure2.zip";
    static final String V3_ZIP = "FileSecure3.zip";

    private ReleaseJars() {
    }

    /** The repository's build/ folder (test.sh runs from the repository root). */
    static File buildDir() {
        String dir = System.getProperty("filesecure.buildDir", "build");
        File f = new File(dir).getAbsoluteFile();
        if (!new File(f, V1_ZIP).isFile()) {
            throw new AssertionError("release zips not found in " + f + " (run the tests from the repository root)");
        }
        return f;
    }

    /** Extracts the one jar in {@code build/<zipName>} into {@code into} and returns it. */
    static File extractJar(String zipName, Path into) throws IOException {
        File zip = new File(buildDir(), zipName);
        try (ZipInputStream zin = new ZipInputStream(Files.newInputStream(zip.toPath()))) {
            ZipEntry e;
            while ((e = zin.getNextEntry()) != null) {
                String name = e.getName();
                if (!e.isDirectory() && name.endsWith(".jar")) {
                    Path out = into.resolve(name.substring(name.lastIndexOf('/') + 1));
                    Files.copy(zin, out, StandardCopyOption.REPLACE_EXISTING);
                    return out.toFile();
                }
            }
        }
        throw new AssertionError("no jar in " + zip);
    }

    static String javaBin() {
        return System.getProperty("java.home") + File.separator + "bin" + File.separator + "java";
    }

    /** v1 / v2 menu: 1 (Secure File), 0 (All Files), 1 (Revert File), then 4 (Exit). */
    static void lockAllV1V2(File jar, File lockerDir) throws Exception {
        try (Interactive it = new Interactive(lockerDir, Arrays.asList(javaBin(), "-jar", jar.getPath()))) {
            it.expect("4. Exit");
            it.expect("> ");
            it.send("1");
            it.expect("0. All Files");
            it.expect("> ");
            it.send("0");
            it.expect("1. Revert File");
            it.expect("> ");
            it.send("1");
            it.expect("4. Exit");
            it.expect("> ");
            it.send("4");
            it.assertExit(0);
        }
    }

    /** True if util-linux {@code script} can give the v3.1 jar a console here. */
    static boolean scriptAvailable() {
        if (File.separatorChar != '/') {
            return false;
        }
        try {
            Process p = new ProcessBuilder("script", "-qec", "true", "/dev/null").redirectErrorStream(true).start();
            p.getOutputStream().close();
            drain(p.getInputStream());
            return p.waitFor(30, TimeUnit.SECONDS) && p.exitValue() == 0;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Locks every file under {@code lockerDir} with the v3.1 jar and {@code key}: through its menu under
     * {@code script} when possible, else by calling the jar's encrypt method (see {@link LegacyDriver}).
     */
    static void lockAllV3(File jar, File lockerDir, String key) throws Exception {
        lockAllV3(jar, lockerDir, key, scriptAvailable());
    }

    /** As {@link #lockAllV3(File, File, String)}, choosing the route: the menu under script, or the driver. */
    static void lockAllV3(File jar, File lockerDir, String key, boolean viaMenu) throws Exception {
        if (viaMenu) {
            String cmd = quote(javaBin()) + " -jar " + quote(jar.getPath());
            try (Interactive it = new Interactive(lockerDir, Arrays.asList("script", "-qec", cmd, "/dev/null"))) {
                it.expect("4. Exit");
                it.expect("> ");
                it.send("1");
                it.expect("0. All Files");
                it.expect("> ");
                it.send("0");
                it.expect("Enter Secret key");
                it.send(key);
                it.expect("4. Exit");
                it.expect("> ");
                it.send("4");
                it.assertExit(0);
            }
        } else {
            List<String> args = new ArrayList<String>();
            args.add("v3-lock");
            args.add(key);
            for (String rel : plainFiles(lockerDir)) {
                args.add(rel);
            }
            runDriver(jar, lockerDir, args.toArray(new String[0]));
        }
    }

    /** Runs {@link LegacyDriver} in a child JVM whose classpath is the release jar plus the driver only. */
    static String runDriver(File jar, File workDir, String... args) throws Exception {
        File driverRoot = new File(LegacyDriver.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        List<String> cmd = new ArrayList<String>();
        cmd.add(javaBin());
        cmd.add("-cp");
        cmd.add(jar.getAbsolutePath() + File.pathSeparator + driverRoot.getAbsolutePath());
        cmd.add(LegacyDriver.class.getName());
        cmd.addAll(Arrays.asList(args));
        try (Interactive it = new Interactive(workDir, cmd)) {
            it.assertExit(0);
            return it.output();
        }
    }

    /** "./a/b" style paths of the files under dir, as the old directory listing gave them. */
    private static List<String> plainFiles(File dir) throws IOException {
        List<String> out = new ArrayList<String>();
        Path root = dir.toPath();
        try (Stream<Path> walk = Files.walk(root)) {
            for (Path p : (Iterable<Path>) walk::iterator) {
                Path rel = root.relativize(p);
                if (Files.isRegularFile(p) && !rel.startsWith("secure") && !rel.toString().endsWith(".ser")) {
                    out.add("." + File.separator + rel.toString());
                }
            }
        }
        return out;
    }

    private static String quote(String s) {
        return "'" + s.replace("'", "'\\''") + "'";
    }

    private static void drain(InputStream in) throws IOException {
        byte[] buf = new byte[4096];
        while (in.read(buf) != -1) {
            // discard
        }
    }

    /** A child process driven like {@code expect}: wait for a prompt, then type the answer. */
    static final class Interactive implements AutoCloseable {
        private static final long TIMEOUT_MS = TimeUnit.MINUTES.toMillis(2);

        private final Process process;
        private final OutputStream stdin;
        private final ByteArrayOutputStream output = new ByteArrayOutputStream();
        private final Thread pump;
        private int mark;

        Interactive(File workDir, List<String> cmd) throws IOException {
            process = new ProcessBuilder(cmd).directory(workDir).redirectErrorStream(true).start();
            stdin = process.getOutputStream();
            final InputStream in = process.getInputStream();
            pump = new Thread(new Runnable() {
                @Override
                public void run() {
                    byte[] buf = new byte[8192];
                    int n;
                    try {
                        while ((n = in.read(buf)) != -1) {
                            synchronized (output) {
                                output.write(buf, 0, n);
                            }
                        }
                    } catch (IOException ignored) {
                        // process ended
                    }
                }
            });
            pump.setDaemon(true);
            pump.start();
        }

        String output() {
            synchronized (output) {
                return new String(output.toByteArray(), StandardCharsets.ISO_8859_1);
            }
        }

        /** Waits until {@code text} appears in the output after the previous match. */
        void expect(String text) throws Exception {
            long deadline = System.currentTimeMillis() + TIMEOUT_MS;
            while (true) {
                String out = output();
                int at = out.indexOf(text, mark);
                if (at >= 0) {
                    mark = at + text.length();
                    return;
                }
                if (!process.isAlive()) {
                    pump.join(1000);
                    out = output();
                    at = out.indexOf(text, mark);
                    if (at >= 0) {
                        mark = at + text.length();
                        return;
                    }
                    throw new AssertionError("process ended before printing '" + text + "'; output:\n" + out);
                }
                if (System.currentTimeMillis() > deadline) {
                    throw new AssertionError("timed out waiting for '" + text + "'; output:\n" + out);
                }
                Thread.sleep(10);
            }
        }

        void send(String line) throws IOException {
            stdin.write((line + "\n").getBytes(StandardCharsets.UTF_8));
            stdin.flush();
        }

        void assertExit(int expected) throws Exception {
            if (!process.waitFor(TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                throw new AssertionError("process did not exit; output:\n" + output());
            }
            pump.join(5000);
            if (process.exitValue() != expected) {
                throw new AssertionError("exit code " + process.exitValue() + "; output:\n" + output());
            }
        }

        @Override
        public void close() {
            try {
                stdin.close();
            } catch (IOException ignored) {
                // already closed
            }
            if (process.isAlive()) {
                process.destroyForcibly();
            }
        }
    }

    /** Makes a temporary folder for a test; delete it with TestFiles.deleteRecursively. */
    static Path tempDir(String prefix) throws IOException {
        return TestFiles.tempDir(prefix);
    }
}
