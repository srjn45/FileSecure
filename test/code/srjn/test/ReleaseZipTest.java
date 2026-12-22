package code.srjn.test;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/** Checks dist/FileSecure4.zip (made by build.sh) and installs from it into a temporary home folder. */
public class ReleaseZipTest {

    private static final Path ZIP = Paths.get("dist", "FileSecure4.zip").toAbsolutePath();

    public void testZipHoldsEverythingNeeded() throws Exception {
        Map<String, byte[]> files = read();
        for (String name : Arrays.asList("secure.jar", "install.sh", "secure", "install.bat", "secure.bat",
                "README.md", "LICENSE")) {
            Assert.assertTrue(files.containsKey("FileSecure4/" + name), name + " is in the zip: " + files.keySet());
        }
        Assert.assertEquals(7, files.size(), "nothing else is in the zip");
        Assert.assertArrayEquals(Files.readAllBytes(Paths.get("dist", "secure.jar")),
                files.get("FileSecure4/secure.jar"), "the zip holds the jar just built");
    }

    public void testNoScriptRunsAnythingWithSudo() throws Exception {
        for (Map.Entry<String, byte[]> e : read().entrySet()) {
            if (e.getKey().endsWith(".jar") || e.getKey().endsWith(".md")) {
                continue;
            }
            for (String line : new String(e.getValue(), StandardCharsets.UTF_8).split("\r?\n")) {
                Assert.assertFalse(line.trim().startsWith("sudo") || line.contains("sudo java"),
                        e.getKey() + " uses sudo: " + line);
            }
        }
    }

    public void testBatchFilesHaveWindowsLineEnds() throws Exception {
        for (Map.Entry<String, byte[]> e : read().entrySet()) {
            String text = new String(e.getValue(), StandardCharsets.ISO_8859_1);
            if (e.getKey().endsWith(".bat")) {
                Assert.assertEquals(text.replace("\r\n", "\n").replace("\n", "\r\n"), text, e.getKey());
            } else if (e.getKey().endsWith(".sh") || e.getKey().endsWith("/secure")) {
                Assert.assertFalse(text.contains("\r"), e.getKey() + " has LF line ends");
            }
        }
    }

    public void testInstallsAndRunsFromATemporaryHome() throws Exception {
        if (File.separatorChar != '/') {
            return; // install.sh is for Linux and macOS
        }
        Path tmp = TestFiles.tempDir("install");
        try {
            for (Map.Entry<String, byte[]> e : read().entrySet()) {
                Path p = tmp.resolve(e.getKey());
                Files.createDirectories(p.getParent());
                Files.write(p, e.getValue());
            }
            Path home = Files.createDirectory(tmp.resolve("my home")); // a space in the path must work
            Path folder = Files.createDirectory(tmp.resolve("folder"));
            Path installer = tmp.resolve("FileSecure4/install.sh");

            String refused = run(folder, home, "root", 1, "", "sh", installer.toString());
            Assert.assertTrue(refused.contains("without sudo"), refused);
            Assert.assertFalse(Files.exists(home.resolve(".local")), "nothing installed under sudo");

            for (int i = 0; i < 2; i++) { // the second time is an upgrade
                run(folder, home, null, 0, "", "sh", installer.toString());
            }
            String secure = home.resolve(".local/bin/secure").toString();
            Assert.assertTrue(Files.isExecutable(Paths.get(secure)), "the launcher is executable");

            byte[] data = TestFiles.randomBytes(5000, 1);
            Files.write(folder.resolve("a file.txt"), data);
            run(folder, home, null, 0, "pw\npw\n", secure, "lock", "a file.txt");
            Assert.assertFalse(Files.exists(folder.resolve("a file.txt")), "the original is gone");
            run(folder, home, null, 3, "wrong\n", secure, "unlock", "--all"); // the exit code comes through
            run(folder, home, null, 0, "pw\n", secure, "unlock", "--all");
            Assert.assertArrayEquals(data, Files.readAllBytes(folder.resolve("a file.txt")), "restored");
        } finally {
            TestFiles.deleteRecursively(tmp);
        }
    }

    private static Map<String, byte[]> read() throws IOException {
        Map<String, byte[]> files = new TreeMap<>();
        try (ZipInputStream in = new ZipInputStream(Files.newInputStream(ZIP))) {
            ZipEntry e;
            while ((e = in.getNextEntry()) != null) {
                if (!e.isDirectory()) {
                    files.put(e.getName(), drain(in));
                }
            }
        }
        return files;
    }

    private static String run(Path dir, Path home, String sudoUser, int exit, String stdin, String... cmd)
            throws Exception {
        List<String> command = Arrays.asList(cmd);
        ProcessBuilder pb = new ProcessBuilder(command).directory(dir.toFile()).redirectErrorStream(true);
        pb.environment().put("HOME", home.toString());
        pb.environment().put("PATH", Paths.get(System.getProperty("java.home"), "bin") + File.pathSeparator
                + System.getenv("PATH"));
        pb.environment().keySet().removeAll(Collections.singleton("SUDO_USER"));
        if (sudoUser != null) {
            pb.environment().put("SUDO_USER", sudoUser);
        }
        Process p = pb.start();
        try (OutputStream o = p.getOutputStream()) {
            o.write(stdin.getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) {
            // it ended without reading its input
        }
        String out = new String(drain(p.getInputStream()), StandardCharsets.UTF_8);
        Assert.assertEquals(exit, p.waitFor(), command + " exit code; output:\n" + out);
        return out;
    }

    private static byte[] drain(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }
}
