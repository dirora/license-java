package com.dirora.license;

/** A refusal from the licence API: {@link #code()} is stable (see {@link ErrorCodes}), the message English. */
public final class LicenseApiException extends RuntimeException {
    private final int status;
    private final String code;

    public LicenseApiException(int status, String code, String message) {
        super("licence API " + status + " " + code + ": " + message);
        this.status = status;
        this.code = code;
    }

    public int status() { return status; }
    public String code() { return code; }
}
