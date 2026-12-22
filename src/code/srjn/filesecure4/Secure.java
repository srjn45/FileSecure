package code.srjn.filesecure4;

import java.nio.file.Paths;

import code.srjn.filesecure4.cli.Cli;
import code.srjn.filesecure4.cli.StdTerminal;

/** FileSecure 4: {@code secure [lock|unlock|list|passwd|migrate] ...}, or the menu with no command. */
public final class Secure {

    private Secure() {
    }

    public static void main(String[] args) {
        StdTerminal term = new StdTerminal();
        int code = new Cli(Paths.get("").toAbsolutePath(), term).run(args);
        term.out().flush();
        System.exit(code);
    }
}
