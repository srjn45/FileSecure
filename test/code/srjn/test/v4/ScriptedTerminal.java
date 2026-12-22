package code.srjn.test.v4;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.UnsupportedEncodingException;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;

import code.srjn.filesecure4.cli.Terminal;

/** A terminal that answers prompts (lines and passwords alike) from a script and records the output. */
public final class ScriptedTerminal implements Terminal {

    private final Deque<String> lines = new ArrayDeque<>();
    private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    private final PrintStream out;

    public ScriptedTerminal(String... answers) {
        lines.addAll(Arrays.asList(answers));
        try {
            out = new PrintStream(bytes, true, "UTF-8");
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    public String output() {
        try {
            return bytes.toString("UTF-8");
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    public int unanswered() {
        return lines.size();
    }

    @Override
    public PrintStream out() {
        return out;
    }

    @Override
    public String readLine(String prompt) {
        out.print(prompt);
        String l = lines.poll();
        out.println(l == null ? "<EOF>" : l);
        return l;
    }

    @Override
    public char[] readPassword(String prompt) {
        out.println(prompt);
        String l = lines.poll();
        return l == null ? null : l.toCharArray();
    }

    @Override
    public boolean isLive() {
        return false;
    }
}
