package code.srjn.filesecure4.cli;

import java.nio.file.Path;

import code.srjn.filesecure4.core.FileMetadata;

/** One protected file: its encrypted file in the locker and what its metadata says. */
public final class Entry {
    public final Path file;
    public final FileMetadata meta;

    Entry(Path file, FileMetadata meta) {
        this.file = file;
        this.meta = meta;
    }

    public String path() {
        return meta.path();
    }

    @Override
    public String toString() {
        return meta.path() + " <- " + file.getFileName();
    }
}
