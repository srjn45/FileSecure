package code.srjn.filesecure4.cli;

import java.io.IOException;
import java.io.PrintStream;

/** Where the CLI talks to the person: messages, typed lines and passwords. Tests use a scripted one. */
public interface Terminal {

    /** Messages and prompts. */
    PrintStream out();

    /** Shows {@code prompt} and reads one line; null at the end of input. */
    String readLine(String prompt) throws IOException;

    /** Shows {@code prompt} and reads a password (without echo when possible); null at the end of input. */
    char[] readPassword(String prompt) throws IOException;

    /** True if a person is watching a real terminal, so a live progress line (redrawn with '\r') helps. */
    boolean isLive();
}
