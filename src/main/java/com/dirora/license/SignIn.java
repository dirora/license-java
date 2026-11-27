package com.dirora.license;

import java.time.Instant;

/** A started device sign-in: show userCode and open verificationUrl. */
public record SignIn(String deviceCode, String userCode, String verificationUrl, int expiresIn, int interval, Instant started) {}
