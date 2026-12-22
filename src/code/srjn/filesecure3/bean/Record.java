package code.srjn.filesecure3.bean;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;

import code.srjn.filesecure3.secure.FileSecure;

public class Record implements Serializable {

	private static final long serialVersionUID = 1L;

	private static final String RECORD_FILE = "records.ser";

	int id;
	String originalFileName;
	String encryptedFileName;

	FileSecure secure;

	char key[];

	public Record() {
	}

	public Record(String originalFileName, String encryptedFileName, FileSecure secure, char key[]) {
		this.originalFileName = originalFileName;
		this.encryptedFileName = encryptedFileName;
		this.secure = secure;
		this.key = key;
	}

	public int getId() {
		return id;
	}

	public void setId(int id) {
		this.id = id;
	}

	public String getOriginalFileName() {
		return originalFileName;
	}

	public void setOriginalFileName(String originalFileName) {
		this.originalFileName = originalFileName;
	}

	public String getEncryptedFileName() {
		return encryptedFileName;
	}

	public void setEncryptedFileName(String encryptedFileName) {
		this.encryptedFileName = encryptedFileName;
	}

	public FileSecure getSecure() {
		return secure;
	}

	public void setSecure(FileSecure secure) {
		this.secure = secure;
	}

	public char[] getKey() {
		return key;
	}

	public void setKey(char[] key) {
		this.key = key;
	}

	public static List<Record> readRecords() throws IOException, ClassNotFoundException {
		File file = new File(RECORD_FILE);
		if (!file.createNewFile() && file.length() > 0) {
			ObjectInputStream in = new ObjectInputStream(new BufferedInputStream(new FileInputStream(RECORD_FILE)));
			@SuppressWarnings("unchecked")
			List<Record> records = (List<Record>) in.readObject();
			in.close();
			return records;
		}
		return new ArrayList<Record>();
	}

	/**
	 * Writes the records to {@code records.ser.part}, syncs it to disk and renames it over
	 * {@code records.ser}, so a crash during the write never loses the existing list.
	 */
	public static void writeRecords(List<Record> records) throws IOException {
		int id = 0;
		for (Record r : records) {
			r.setId(++id);
		}
		File part = new File(RECORD_FILE + ".part");
		FileOutputStream fos = new FileOutputStream(part);
		try {
			ObjectOutputStream out = new ObjectOutputStream(new BufferedOutputStream(fos));
			out.writeObject(records);
			out.flush();
			fos.getFD().sync();
			out.close();
		} finally {
			fos.close();
		}
		try {
			Files.move(part.toPath(), Paths.get(RECORD_FILE), StandardCopyOption.ATOMIC_MOVE,
					StandardCopyOption.REPLACE_EXISTING);
		} catch (AtomicMoveNotSupportedException e) {
			Files.move(part.toPath(), Paths.get(RECORD_FILE), StandardCopyOption.REPLACE_EXISTING);
		}
	}
}
