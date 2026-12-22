package code.srjn.filesecure4.core;

import java.io.IOException;

/** The data is not a FileSecure 4 file, or has a version this release does not know. It is never changed. */
public class UnsupportedFormatException extends IOException {
    private static final long serialVersionUID = 1L;

    public UnsupportedFormatException(String message) {
        super(message);
    }
}
