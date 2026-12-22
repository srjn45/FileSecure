package code.srjn.test;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * The benchmark behind the numbers in the README; bench.sh runs it. Not part of ./test.sh.
 *
 * Every measured command is a fresh JVM, as for a real user. Its time runs until {@code sync} returns, so
 * that v3, which never asks the system to write its files out, is not credited for data still in memory.
 * After each unlock the files are compared with the originals. Prints the median of the rounds.
 */
public class Benchmark {

    private static final String PASSWORD = "benchmark";
    private static final int SMALL_FILES = 4000;
    private static final int SMALL_SIZE = 20 * 1024;
    private static final long BIG_SIZE = 1L << 30;

    private final Path work;
    private final Path releaseJar;
    private final String testClasses = abs("out/test-classes");
    private final Map<String, List<Double>> times = new LinkedHashMap<>();

    private Benchmark(Path work) throws IOException {
        this.work = work;
        this.releaseJar = work.resolve("secure-v3.1.jar");
        try (ZipInputStream zin = new ZipInputStream(Files.newInputStream(Paths.get("build/FileSecure3.zip")))) {
            ZipEntry e;
            while ((e = zin.getNextEntry()) != null) {
                if (e.getName().endsWith(".jar")) {
                    Files.copy(zin, releaseJar, StandardCopyOption.REPLACE_EXISTING);
                }
            }
        }
    }

    public static void main(String[] args) throws Exception {
        Path parent = Paths.get(args[0]).toAbsolutePath();
        int rounds = Integer.parseInt(args[1]);
        Files.createDirectories(parent);
        Path work = Files.createTempDirectory(parent, "bench");
        try {
            Benchmark b = new Benchmark(work);
            for (int i = 1; i <= rounds; i++) {
                System.out.println("Round " + i + " of " + rounds);
                if (!args[2].equals("big")) {
                    b.round("4,000 x 20 KB", SMALL_FILES, SMALL_SIZE);
                }
                if (!args[2].equals("small")) {
                    b.round("1 x 1 GB", 1, BIG_SIZE);
                }
            }
            System.out.println();
            System.out.println("Median of " + rounds + ":");
            for (Map.Entry<String, List<Double>> e : b.times.entrySet()) {
                List<Double> t = e.getValue();
                t.sort(null);
                System.out.printf("%-48s %8.1f s   (%.1f - %.1f)%n", e.getKey(), t.get(t.size() / 2), t.get(0),
                        t.get(t.size() - 1));
            }
        } finally {
            TestFiles.deleteRecursively(work);
        }
    }

    private void round(String set, int files, long size) throws Exception {
        Path dir = Files.createDirectory(work.resolve("files"));
        generate(dir, files, size);
        Map<String, Long> before = checksums(dir);
        List<String> paths = before.keySet().stream().map(p -> "./" + p).collect(Collectors.toList());

        Path copy = work.resolve("copy");
        time(set + ", plain copy (cp -r)", work, null, Arrays.asList("cp", "-r", dir.toString(), copy.toString()));
        TestFiles.deleteRecursively(copy);

        // v3.1 can't restore a whole locker (its "All" restores one file), so only its lock is timed;
        // v3.2, which reads the same format, restores the files
        String v31 = releaseJar + File.pathSeparator + testClasses;
        String v32 = abs("out/classes") + File.pathSeparator + testClasses;
        time(set + ", lock, v3.1 (released)", dir, null,
                java(v31, "code.srjn.test.legacy.LegacyDriver", paths, "v3-lock", PASSWORD));
        run(dir, null, java(v32, "code.srjn.test.v3.V3SmokeMain", null, "decrypt", PASSWORD));
        check(before, dir);

        time(set + ", lock, v3.2 (fixed)", dir, null,
                java(v32, "code.srjn.test.v3.V3SmokeMain", paths, "encrypt", PASSWORD));
        time(set + ", unlock, v3.2 (fixed)", dir, null,
                java(v32, "code.srjn.test.v3.V3SmokeMain", null, "decrypt", PASSWORD));
        check(before, dir);

        int[] jobs = files > 1 ? new int[] {1, 4} : new int[] {1};
        for (int n : jobs) {
            String name = "v4" + (files > 1 ? " --jobs " + n : "");
            List<String> v4 = Arrays.asList(javaBin(), "-jar", abs("dist/secure.jar"));
            time(set + ", lock, " + name, dir, PASSWORD + "\n" + PASSWORD + "\n",
                    concat(v4, "lock", "--all", "--jobs", "" + n));
            time(set + ", unlock, " + name, dir, PASSWORD + "\n",
                    concat(v4, "unlock", "--all", "--jobs", "" + n));
            check(before, dir);
        }
        TestFiles.deleteRecursively(dir);
    }

    // ------------------------------------------------------------------ files

    private static void generate(Path dir, int files, long size) throws IOException {
        Random random = new Random(42);
        byte[] buf = new byte[(int) Math.min(size, 1 << 20)];
        for (int i = 0; i < files; i++) {
            Path sub = Files.createDirectories(dir.resolve("folder" + i / 100));
            try (OutputStream out = Files.newOutputStream(sub.resolve("file" + i + ".bin"))) {
                for (long left = size; left > 0; left -= buf.length) {
                    random.nextBytes(buf);
                    out.write(buf, 0, (int) Math.min(left, buf.length));
                }
            }
        }
    }

    /** CRC-32 by relative path, leaving out what the locker itself keeps in the folder. */
    private static Map<String, Long> checksums(Path dir) throws IOException {
        Map<String, Long> sums = new TreeMap<>();
        List<Path> files;
        try (Stream<Path> s = Files.walk(dir)) {
            files = s.filter(Files::isRegularFile).collect(Collectors.toList());
        }
        byte[] buf = new byte[1 << 20];
        for (Path p : files) {
            String rel = dir.relativize(p).toString().replace('\\', '/');
            if (rel.startsWith("secure/") || rel.equals("records.ser")) {
                continue;
            }
            CRC32 crc = new CRC32();
            try (InputStream in = Files.newInputStream(p)) {
                int n;
                while ((n = in.read(buf)) > 0) {
                    crc.update(buf, 0, n);
                }
            }
            sums.put(rel, crc.getValue());
        }
        return sums;
    }

    /** Fails unless the originals are back, then removes the empty locker so each version starts afresh. */
    private static void check(Map<String, Long> before, Path dir) throws IOException {
        if (!before.equals(checksums(dir))) {
            throw new AssertionError("the restored files differ from the originals");
        }
        TestFiles.deleteRecursively(dir.resolve("secure"));
        Files.deleteIfExists(dir.resolve("records.ser"));
    }

    // ------------------------------------------------------------------ processes

    private void time(String what, Path dir, String stdin, List<String> cmd) throws Exception {
        run(dir, null, Arrays.asList("sync"));
        long t0 = System.nanoTime();
        run(dir, stdin, cmd);
        run(dir, null, Arrays.asList("sync"));
        double s = (System.nanoTime() - t0) / 1e9;
        System.out.printf("  %-48s %8.1f s%n", what, s);
        times.computeIfAbsent(what, k -> new ArrayList<>()).add(s);
    }

    private static void run(Path dir, String stdin, List<String> cmd) throws Exception {
        Process p = new ProcessBuilder(cmd).directory(dir.toFile()).redirectErrorStream(true).start();
        try (OutputStream in = p.getOutputStream()) {
            if (stdin != null) {
                in.write(stdin.getBytes("UTF-8"));
            }
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        try (InputStream is = p.getInputStream()) {
            int n;
            while ((n = is.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
        }
        if (p.waitFor() != 0) {
            throw new AssertionError(cmd.subList(0, Math.min(6, cmd.size())) + " failed:\n" + out.toString("UTF-8"));
        }
    }

    private static List<String> java(String classPath, String main, List<String> paths, String... args) {
        List<String> cmd = concat(Arrays.asList(javaBin(), "-cp", classPath, main), args);
        if (paths != null) {
            cmd.addAll(paths);
        }
        return cmd;
    }

    private static List<String> concat(List<String> a, String... b) {
        List<String> all = new ArrayList<>(a);
        all.addAll(Arrays.asList(b));
        return all;
    }

    private static String javaBin() {
        return System.getProperty("java.home") + File.separator + "bin" + File.separator + "java";
    }

    private static String abs(String path) {
        return new File(path).getAbsolutePath();
    }
}
