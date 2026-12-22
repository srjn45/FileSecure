package code.srjn.filesecure4.legacy;

import java.io.IOException;

/** A {@code records.ser} (or a record in it) that is not a locker any FileSecure release could have made. */
public class LegacyFormatException extends IOException {

    private static final long serialVersionUID = 1L;

    public LegacyFormatException(String message) {
        super(message);
    }

    public LegacyFormatException(String message, Throwable cause) {
        super(message, cause);
    }
}
