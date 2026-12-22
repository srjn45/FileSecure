package code.srjn.filesecure4.legacy;

import java.io.IOException;

/** The key given for a v3 record is missing, invalid or not the key the record was locked with. */
public class LegacyKeyException extends IOException {

    private static final long serialVersionUID = 1L;

    public LegacyKeyException(String message) {
        super(message);
    }
}
