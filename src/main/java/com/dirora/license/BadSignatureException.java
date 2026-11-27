package com.dirora.license;

/** The answer was not signed by your shop's key, or not for this request. */
public final class BadSignatureException extends RuntimeException {
    public BadSignatureException(String message) { super(message); }
}
