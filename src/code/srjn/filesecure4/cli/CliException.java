package code.srjn.filesecure4.cli;

/** A problem that ends the command with a message for the person and an exit code. */
public class CliException extends Exception {
    private static final long serialVersionUID = 1L;

    /** Exit code: bad command line. */
    public static final int USAGE = 2;
    /** Exit code: the locker can't be used here (missing, old format, unrecognised). */
    public static final int LOCKER = 2;
    /** Exit code: wrong password. */
    public static final int PASSWORD = 3;

    private final int exitCode;

    public CliException(String message, int exitCode) {
        super(message);
        this.exitCode = exitCode;
    }

    public int exitCode() {
        return exitCode;
    }
}
