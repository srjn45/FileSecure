package code.srjn.filesecure4.cli;

import java.io.PrintStream;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Counts files and bytes as workers go, and on a live terminal redraws one line about twice a second:
 * files, bytes, MB/s and time left. Messages from workers go through {@link #say} so they don't mix with
 * the progress line. Thread-safe.
 */
public final class Progress {

    private final PrintStream out;
    private final boolean live;
    private final long totalFiles;
    private final long totalBytes;
    private final AtomicLong files = new AtomicLong();
    private final AtomicLong bytes = new AtomicLong();
    private final long startNanos = System.nanoTime();
    private Thread ticker;
    private int drawnLength;

    public Progress(Terminal term, long totalFiles, long totalBytes) {
        this.out = term.out();
        this.live = term.isLive();
        this.totalFiles = totalFiles;
        this.totalBytes = totalBytes;
    }

    public void start() {
        if (!live) {
            return;
        }
        ticker = new Thread(() -> {
            try {
                while (!Thread.currentThread().isInterrupted()) {
                    Thread.sleep(500);
                    draw();
                }
            } catch (InterruptedException e) {
                // stopped
            }
        }, "progress");
        ticker.setDaemon(true);
        ticker.start();
    }

    public void stop() {
        if (ticker != null) {
            ticker.interrupt();
            try {
                ticker.join(1000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            ticker = null;
        }
        synchronized (this) {
            clear();
            out.flush();
        }
    }

    public void addBytes(long n) {
        bytes.addAndGet(n);
    }

    public void fileDone() {
        files.incrementAndGet();
    }

    public long files() {
        return files.get();
    }

    public long bytes() {
        return bytes.get();
    }

    public double seconds() {
        return (System.nanoTime() - startNanos) / 1e9;
    }

    /** Prints a message on its own line (above the progress line, which is redrawn on the next tick). */
    public synchronized void say(String message) {
        clear();
        out.println(message);
        out.flush();
    }

    private synchronized void draw() {
        String line = line(files.get(), totalFiles, bytes.get(), totalBytes, seconds());
        StringBuilder sb = new StringBuilder("\r").append(line);
        for (int i = line.length(); i < drawnLength; i++) {
            sb.append(' ');
        }
        out.print(sb);
        out.flush();
        drawnLength = line.length();
    }

    private void clear() {
        if (drawnLength > 0) {
            StringBuilder sb = new StringBuilder("\r");
            for (int i = 0; i < drawnLength; i++) {
                sb.append(' ');
            }
            out.print(sb.append('\r'));
            drawnLength = 0;
        }
    }

    /** The progress line, e.g. "12/400 files  1.2 GB of 3.4 GB  85.3 MB/s  0:42 left". */
    public static String line(long files, long totalFiles, long bytes, long totalBytes, double seconds) {
        StringBuilder sb = new StringBuilder();
        sb.append(files).append('/').append(totalFiles).append(" files  ");
        sb.append(size(bytes)).append(" of ").append(size(totalBytes));
        double rate = seconds > 0 ? bytes / seconds : 0;
        sb.append("  ").append(rate(rate));
        if (rate > 0 && bytes < totalBytes) {
            sb.append("  ").append(duration((totalBytes - bytes) / rate)).append(" left");
        }
        return sb.toString();
    }

    /** "85.3 MB/s" (1 MB = 1,000,000 bytes, as disks are sold). */
    public static String rate(double bytesPerSecond) {
        return String.format(Locale.ROOT, "%.1f MB/s", bytesPerSecond / 1e6);
    }

    /** A size for people: "0 B", "512 B", "1.5 KB", "3.4 GB" (powers of 1000). */
    public static String size(long n) {
        if (n < 1000) {
            return n + " B";
        }
        String[] units = { "KB", "MB", "GB", "TB", "PB", "EB" };
        double v = n;
        int u = -1;
        while (v >= 999.95 && u < units.length - 1) {
            v /= 1000;
            u++;
        }
        return String.format(Locale.ROOT, "%.1f %s", v, units[u]);
    }

    /** "0:07", "12:30", "1:02:03". */
    public static String duration(double seconds) {
        long s = Math.max(0, Math.round(seconds));
        long h = s / 3600;
        long m = (s / 60) % 60;
        long sec = s % 60;
        return h > 0 ? String.format(Locale.ROOT, "%d:%02d:%02d", h, m, sec)
                : String.format(Locale.ROOT, "%d:%02d", m, sec);
    }
}
