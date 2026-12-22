package code.srjn.filesecure3;

import code.srjn.filesecure3.menuaction.DecryptFiles;
import code.srjn.filesecure3.menuaction.EncryptFiles;
import code.srjn.filesecure3.menu.Menu;
import code.srjn.filesecure3.menu.impl.MainMenu;
import code.srjn.filesecure3.menu.impl.RetrieveMenu;
import code.srjn.filesecure3.menu.impl.SecureMenu;
import code.srjn.filesecure3.bean.DirectoryHandler;
import code.srjn.filesecure3.bean.FileWrapper;
import code.srjn.filesecure3.bean.Record;
import code.srjn.filesecure3.secure.FileSecure;
import code.srjn.filesecure3.secure.impl.RevertFileSecure;

import java.io.Console;
import java.io.File;
import java.util.List;
import java.util.Scanner;

public class Secure {

    // private static final int MAX_BUFFER_SIZE = 1024 * 1024 * 10;
    public static final int KB = 1024;
    // private static final int MB = 1024 * 1024;
    public static String SECURE_DIR = "." + File.separator + "secure" + File.separator;

    /** Thrown when stdin ends: the program then exits quietly. */
    private static class EndOfInput extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }

    public static void main(String[] args) {
        File folder = new File(SECURE_DIR);
        folder.mkdirs();

        Scanner sc = new Scanner(System.in);
        try {
            run(sc);
        } catch (EndOfInput e) {
            System.out.println();
        }
        sc.close();
    }

    private static void run(Scanner sc) {
        Menu mainMenu = new MainMenu();
        while (true) {
            mainMenu.render();
            Integer choice = readInt(sc);
            if (choice == null) {
                System.out.println("Invalid Input");
                continue;
            }
            switch (choice) {
                case 1:
                    try {
                        List<FileWrapper> files = new DirectoryHandler().getFiles();
                        if (files.isEmpty()) {
                            System.out.println("No files found");
                            break;
                        }
                        new SecureMenu(files).render();
                        Integer id = readInt(sc);
                        if (id != null && id == -1) {
                            break;
                        }
                        if (id == null || !validFileId(files, id)) {
                            System.out.println("Invalid Input");
                            break;
                        }
                        char key[] = getKey(sc);
                        if (key == null) {
                            break;
                        }
                        FileSecure fileSecure = new RevertFileSecure();
                        new EncryptFiles(fileSecure).execute(files, id, key);
                    } catch (EndOfInput e) {
                        throw e;
                    } catch (Exception e) {
                        e.printStackTrace();
                    }
                    break;
                case 2:
                case 3:
                    try {
                        List<Record> records = Record.readRecords();
                        new RetrieveMenu(records).render();
                        if (records.isEmpty()) {
                            break;
                        }
                        Integer id = readInt(sc);
                        if (id != null && id == -1) {
                            break;
                        }
                        if (id == null || !validRecordId(records, id)) {
                            System.out.println("Invalid Input");
                            break;
                        }
                        char key[] = getKey(sc);
                        if (key == null) {
                            break;
                        }
                        new DecryptFiles().execute(records, id, key, choice == 3);
                    } catch (EndOfInput e) {
                        throw e;
                    } catch (Exception e) {
                        e.printStackTrace();
                    }
                    break;
                case 4:
                    return;
                default:
                    System.out.println("Invalid Input");
            }
        }
    }

    private static boolean validFileId(List<FileWrapper> files, int id) {
        return id == 0 || files.stream().anyMatch(f -> f.getId() == id);
    }

    private static boolean validRecordId(List<Record> records, int id) {
        return id == 0 || records.stream().anyMatch(r -> r.getId() == id);
    }

    /** Reads one line as a number; null when it is not one. */
    private static Integer readInt(Scanner sc) {
        if (!sc.hasNextLine()) {
            throw new EndOfInput();
        }
        String line = sc.nextLine().trim();
        try {
            return Integer.valueOf(line);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /**
     * Reads the key without echo from the console, or as a line from stdin when there is no console.
     * Returns null (after a message) when the key is empty.
     */
    private static char[] getKey(Scanner sc) {
        System.out.print("Enter Secret key : ");
        char[] key;
        Console console = System.console();
        if (console != null) {
            key = console.readPassword();
            if (key == null) {
                throw new EndOfInput();
            }
        } else {
            if (!sc.hasNextLine()) {
                throw new EndOfInput();
            }
            key = sc.nextLine().toCharArray();
            System.out.println();
        }
        if (key.length == 0) {
            System.out.println("Secret key must not be empty");
            return null;
        }
        return key;
    }

}
