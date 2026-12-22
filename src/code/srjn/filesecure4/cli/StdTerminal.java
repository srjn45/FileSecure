package code.srjn.filesecure4.cli;

import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.lang.reflect.Method;

/**
 * The real terminal: the console when there is one (passwords without echo), otherwise lines from stdin,
 * so the tool also works with piped input and without a TTY.
 */
public final class StdTerminal implements Terminal {

    private final Console console;
    private final BufferedReader stdin;
    private final PrintStream out = System.out;

    public StdTerminal() {
        Console c = System.console();
        this.console = c != null && isTerminal(c) ? c : null;
        this.stdin = console == null ? new BufferedReader(new InputStreamReader(System.in)) : null;
    }

    /**
     * Since Java 22, System.console() may return a console even when the streams are redirected; then
     * Console.isTerminal() (looked up by reflection, as this compiles for Java 8) says if it is a real one.
     */
    private static boolean isTerminal(Console c) {
        try {
            Method m = Console.class.getMethod("isTerminal");
            return (Boolean) m.invoke(c);
        } catch (NoSuchMethodException e) {
            return true; // before Java 22, a console is only returned for a terminal
        } catch (ReflectiveOperationException | RuntimeException e) {
            return true;
        }
    }

    @Override
    public PrintStream out() {
        return out;
    }

    @Override
    public String readLine(String prompt) throws IOException {
        if (console != null) {
            return console.readLine("%s", prompt);
        }
        out.print(prompt);
        out.flush();
        return stdin.readLine();
    }

    @Override
    public char[] readPassword(String prompt) throws IOException {
        if (console != null) {
            return console.readPassword("%s", prompt);
        }
        out.print(prompt);
        out.flush();
        String line = stdin.readLine();
        out.println();
        return line == null ? null : line.toCharArray();
    }

    @Override
    public boolean isLive() {
        return console != null;
    }
}
