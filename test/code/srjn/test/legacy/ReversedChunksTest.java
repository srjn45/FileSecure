package code.srjn.test.legacy;

import static code.srjn.test.Assert.assertArrayEquals;

import code.srjn.test.TestFiles;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * The reversing stream against a plain in-memory reference, for many sizes, chunk sizes and block sizes,
 * including chunks larger than the block, a last partial chunk and an empty file. The stream class is
 * package-private, so it is reached through reflection.
 */
public class ReversedChunksTest {

    private static final String PKG = "code.srjn.filesecure4.legacy.";

    public void testMatchesReference() throws Exception {
        Path dir = TestFiles.tempDir("revchunks");
        try {
            int[] sizes = { 0, 1, 2, 7, 1023, 1024, 1025, 4096, 70_001 };
            long[][] chunkPlans = { { Long.MAX_VALUE }, { 1 }, { 3 }, { 1024 }, { 97, 98 }, { 5000, 1, 333 } };
            int[] blocks = { 1, 4, 64, 256 * 1024 };
            for (int size : sizes) {
                byte[] original = TestFiles.randomBytes(size, size);
                for (long[] plan : chunkPlans) {
                    Path f = dir.resolve("f" + size);
                    Files.write(f, reverseChunks(original, plan));
                    for (int block : blocks) {
                        byte[] viaArray = readAll(open(f, plan, block), false);
                        assertArrayEquals(original, viaArray, "size " + size + " block " + block);
                        byte[] viaSingle = readAll(open(f, plan, block), true);
                        assertArrayEquals(original, viaSingle, "single-byte reads, size " + size);
                    }
                }
            }
        } finally {
            TestFiles.deleteRecursively(dir);
        }
    }

    /** The scrambling as the old releases did it: reverse each chunk in place. */
    static byte[] reverseChunks(byte[] data, long[] plan) {
        byte[] out = data.clone();
        int start = 0;
        int i = 0;
        while (start < out.length) {
            long c = plan[i++ % plan.length];
            int end = (int) Math.min(out.length, start + c);
            for (int a = start, b = end - 1; a < b; a++, b--) {
                byte t = out[a];
                out[a] = out[b];
                out[b] = t;
            }
            start = end;
        }
        return out;
    }

    private static InputStream open(Path f, final long[] plan, int block) throws Exception {
        Class<?> sizesType = Class.forName(PKG + "ChunkSizes");
        Object sizes = Proxy.newProxyInstance(sizesType.getClassLoader(), new Class<?>[] { sizesType },
                new InvocationHandler() {
                    int i;

                    @Override
                    public Object invoke(Object proxy, Method method, Object[] args) {
                        return plan[i++ % plan.length];
                    }
                });
        Constructor<?> c = Class.forName(PKG + "ReversedChunksInputStream")
                .getDeclaredConstructor(java.io.File.class, sizesType, int.class);
        c.setAccessible(true);
        return (InputStream) c.newInstance(f.toFile(), sizes, block);
    }

    private static byte[] readAll(InputStream in, boolean singleBytes) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            if (singleBytes) {
                int b;
                while ((b = in.read()) != -1) {
                    out.write(b);
                }
            } else {
                byte[] buf = new byte[777];
                int n;
                while ((n = in.read(buf, 0, buf.length)) != -1) {
                    out.write(buf, 0, n);
                }
            }
        } finally {
            in.close();
        }
        return out.toByteArray();
    }
}
