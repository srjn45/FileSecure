package code.srjn.test.legacy;

import static code.srjn.test.Assert.assertEquals;
import static code.srjn.test.Assert.assertThrows;

import code.srjn.filesecure4.legacy.LegacyFormatException;
import code.srjn.filesecure4.legacy.LegacyPaths;

import java.io.File;

public class LegacyPathsTest {

    public void testLinuxPaths() throws Exception {
        assertEquals("a.txt", LegacyPaths.normalize("./a.txt"), "./ prefix");
        assertEquals("sub/deeper/a.txt", LegacyPaths.normalize("./sub/deeper/a.txt"), "nested");
        assertEquals("a.txt", LegacyPaths.normalize("a.txt"), "no folder");
        assertEquals("sub/a b.txt", LegacyPaths.normalize(".//sub/./a b.txt"), "doubled and dot parts");
    }

    public void testWindowsPaths() throws Exception {
        assertEquals("a.txt", LegacyPaths.normalize(".\\a.txt"), ".\\ prefix");
        assertEquals("sub/deeper/a.txt", LegacyPaths.normalize(".\\sub\\deeper\\a.txt"), "nested");
        assertEquals("Fotos/Été/ü.jpg", LegacyPaths.normalize(".\\Fotos\\Été\\ü.jpg"), "unicode");
        assertEquals("sub/a.txt", LegacyPaths.normalize(".\\sub/a.txt"), "mixed separators");
    }

    public void testUnsafePathsRejected() {
        for (final String bad : new String[] { "", "/etc/passwd", "\\\\server\\share\\x", "C:\\Windows\\x",
                "c:x", "../x", ".\\..\\x", "./sub/../../x", ".", "./", ".\\" }) {
            assertThrows(LegacyFormatException.class, () -> LegacyPaths.normalize(bad), "should reject '" + bad + "'");
        }
    }

    public void testResolve() {
        File base = new File("locker");
        assertEquals(new File(new File(base, "sub"), "a.txt"), LegacyPaths.resolve(base, "sub/a.txt"), "resolve");
    }
}
