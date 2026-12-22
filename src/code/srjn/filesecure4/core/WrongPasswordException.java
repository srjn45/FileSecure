package code.srjn.filesecure4.core;

import java.io.IOException;

/** The password does not open the locker: the master key in locker.fs4 failed to decrypt. */
public class WrongPasswordException extends IOException {
    private static final long serialVersionUID = 1L;

    public WrongPasswordException(String message) {
        super(message);
    }
}
