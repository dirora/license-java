package com.dirora.license;

/** Stable error codes of the licence API. */
public final class ErrorCodes {
    private ErrorCodes() {}
    public static final String INVALID_REQUEST = "invalid_request";
    public static final String TENANT_NOT_FOUND = "tenant_not_found";
    public static final String LICENSE_NOT_FOUND = "license_not_found";
    public static final String KEY_REPLACED = "key_replaced";
    public static final String LICENSE_BLOCKED = "license_blocked";
    public static final String ACTIVATION_LIMIT = "activation_limit_reached";
    public static final String ACTIVATION_CODE_REQUIRED = "activation_code_required";
    public static final String ACTIVATION_CODE_INVALID = "activation_code_invalid";
    public static final String MACHINE_NOT_ACTIVATED = "machine_not_activated";
    public static final String RELEASE_NOT_FOUND = "release_not_found";
    public static final String UPDATE_NOT_COVERED = "update_not_covered";
    public static final String FILE_UNAVAILABLE = "file_unavailable";
    public static final String VIRTUAL_MACHINE = "virtual_machine_not_allowed";
    public static final String NO_SEAT_AVAILABLE = "no_seat_available";
    public static final String TRIAL_NOT_AVAILABLE = "trial_not_available";
    public static final String TRIAL_LIMIT = "trial_limit_reached";
    public static final String SIGN_IN_REQUIRED = "sign_in_required";
    public static final String DEVICE_CODE_INVALID = "device_code_invalid";
    public static final String NO_SEAT = "no_seat";
    public static final String USAGE_LIMIT = "usage_limit_reached";
    public static final String METER_NOT_FOUND = "meter_not_found";
    public static final String RATE_LIMITED = "rate_limited";
}
