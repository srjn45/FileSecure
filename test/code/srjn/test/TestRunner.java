package code.srjn.test;

import java.io.File;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/**
 * Minimal plain-Java test runner (no JUnit).
 *
 * Conventions:
 * - a test class is any top-level class whose simple name ends in "Test" and has a public no-arg constructor;
 * - a test is any public, non-static, no-arg method whose name starts with "test";
 * - a fresh instance is created for each test method; a test fails by throwing anything.
 *
 * Usage: java code.srjn.test.TestRunner &lt;test-classes-dir&gt; [name-filter]
 * Exits with 1 if any test fails or no test is found.
 */
public class TestRunner {

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("Usage: TestRunner <test-classes-dir> [name-filter]");
            System.exit(2);
        }
        File root = new File(args[0]);
        String filter = args.length > 1 ? args[1] : null;

        List<String> classNames = new ArrayList<>();
        findTestClasses(root, "", classNames);
        Collections.sort(classNames);

        int run = 0;
        List<String> failures = new ArrayList<>();
        long start = System.nanoTime();

        for (String className : classNames) {
            if (filter != null && !className.contains(filter)) {
                continue;
            }
            Class<?> cls = Class.forName(className);
            if (Modifier.isAbstract(cls.getModifiers()) || !Modifier.isPublic(cls.getModifiers())) {
                continue;
            }
            List<Method> tests = new ArrayList<>();
            for (Method m : cls.getMethods()) {
                if (m.getName().startsWith("test") && m.getParameterTypes().length == 0
                        && !Modifier.isStatic(m.getModifiers()) && m.getDeclaringClass() != Object.class) {
                    tests.add(m);
                }
            }
            tests.sort(Comparator.comparing(Method::getName));

            for (Method m : tests) {
                String name = cls.getSimpleName() + "." + m.getName();
                run++;
                long t0 = System.nanoTime();
                try {
                    Object instance = cls.getConstructor().newInstance();
                    m.invoke(instance);
                    System.out.printf("PASS  %s (%d ms)%n", name, (System.nanoTime() - t0) / 1_000_000);
                } catch (Throwable t) {
                    Throwable cause = t instanceof InvocationTargetException ? t.getCause() : t;
                    System.out.printf("FAIL  %s (%d ms)%n", name, (System.nanoTime() - t0) / 1_000_000);
                    cause.printStackTrace(System.out);
                    failures.add(name + ": " + cause);
                }
            }
        }

        long ms = (System.nanoTime() - start) / 1_000_000;
        System.out.println();
        if (run == 0) {
            System.out.println("No tests found" + (filter != null ? " matching '" + filter + "'" : ""));
            System.exit(1);
        }
        if (failures.isEmpty()) {
            System.out.printf("OK: %d tests passed in %d ms%n", run, ms);
        } else {
            System.out.printf("FAILED: %d of %d tests failed in %d ms%n", failures.size(), run, ms);
            for (String f : failures) {
                System.out.println("  " + f);
            }
            System.exit(1);
        }
    }

    private static void findTestClasses(File dir, String pkg, List<String> out) {
        File[] children = dir.listFiles();
        if (children == null) {
            return;
        }
        Arrays.sort(children);
        for (File f : children) {
            String name = f.getName();
            if (f.isDirectory()) {
                findTestClasses(f, pkg + name + ".", out);
            } else if (name.endsWith("Test.class") && !name.contains("$")) {
                out.add(pkg + name.substring(0, name.length() - ".class".length()));
            }
        }
    }
}
