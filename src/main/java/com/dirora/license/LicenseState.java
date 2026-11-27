package com.dirora.license;

/** What {@link LicenseClient#check()} found. {@code online} is false when the answer came from the cache. */
public record LicenseState(Token token, boolean canRun, boolean online, Exception error) {}
