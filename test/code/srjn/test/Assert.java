package code.srjn.test;

import java.util.Arrays;
import java.util.Objects;

/** Simple assertion helpers; each failure throws {@link AssertionError}. */
public final class Assert {

    private Assert() {
    }

    /** Code that may throw anything; used by {@link #assertThrows}. */
    public interface ThrowingRunnable {
        void run() throws Throwable;
    }

    public static void fail(String message) {
        throw new AssertionError(message);
    }

    public static void assertTrue(boolean condition, String message) {
        if (!condition) {
            fail(message);
        }
    }

    public static void assertFalse(boolean condition, String message) {
        assertTrue(!condition, message);
    }

    public static void assertNotNull(Object value, String message) {
        if (value == null) {
            fail(message + ": expected non-null");
        }
    }

    public static void assertEquals(Object expected, Object actual, String message) {
        if (!Objects.equals(expected, actual)) {
            fail(message + ": expected <" + expected + "> but was <" + actual + ">");
        }
    }

    public static void assertEquals(long expected, long actual, String message) {
        if (expected != actual) {
            fail(message + ": expected <" + expected + "> but was <" + actual + ">");
        }
    }

    public static void assertArrayEquals(byte[] expected, byte[] actual, String message) {
        if (Arrays.equals(expected, actual)) {
            return;
        }
        if (expected == null || actual == null) {
            fail(message + ": expected " + (expected == null ? "null" : "an array") + " but was "
                    + (actual == null ? "null" : "an array"));
        }
        int n = Math.min(expected.length, actual.length);
        int i = 0;
        while (i < n && expected[i] == actual[i]) {
            i++;
        }
        fail(message + ": arrays differ at index " + i + " (expected length " + expected.length
                + ", actual length " + actual.length + ")");
    }

    /** Asserts that the code throws an instance of {@code type}, and returns it. */
    public static <T extends Throwable> T assertThrows(Class<T> type, ThrowingRunnable code, String message) {
        try {
            code.run();
        } catch (Throwable t) {
            if (type.isInstance(t)) {
                return type.cast(t);
            }
            throw new AssertionError(message + ": expected " + type.getName() + " but got " + t, t);
        }
        throw new AssertionError(message + ": expected " + type.getName() + " but nothing was thrown");
    }
}
