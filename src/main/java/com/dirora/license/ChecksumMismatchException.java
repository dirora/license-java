package com.dirora.license;

/** A downloaded file does not match its SHA-256. */
public final class ChecksumMismatchException extends RuntimeException {
    public ChecksumMismatchException() { super("downloaded file checksum mismatch"); }
}
