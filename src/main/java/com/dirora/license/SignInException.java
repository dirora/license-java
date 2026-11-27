package com.dirora.license;

/** The person did not allow the sign-in ("denied"), or it expired ("expired"). */
public final class SignInException extends RuntimeException {
    private final String reason;

    public SignInException(String reason) {
        super("sign-in " + reason);
        this.reason = reason;
    }

    public String reason() { return reason; }
}
