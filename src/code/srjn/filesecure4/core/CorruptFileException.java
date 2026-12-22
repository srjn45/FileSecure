package code.srjn.filesecure4.core;

import java.io.IOException;

/**
 * Authentication failed or the structure is broken: the data was changed, cut off, reordered,
 * or was encrypted with a different key. No plaintext from a failing segment is ever returned.
 */
public class CorruptFileException extends IOException {
    private static final long serialVersionUID = 1L;

    public CorruptFileException(String message) {
        super(message);
    }

    public CorruptFileException(String message, Throwable cause) {
        super(message, cause);
    }
}
