package com.dirora.license;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.List;

/** A verified licence answer. */
@JsonIgnoreProperties(ignoreUnknown = true)
public final class Token {
    @JsonProperty("v") public int version;
    @JsonProperty("license_id") public String licenseId = "";
    @JsonProperty("product_id") public String productId = "";
    @JsonProperty("tenant_id") public String tenantId = "";
    @JsonProperty("machine_fingerprint") public String machineFingerprint = "";
    /** valid | lapsed | blocked */
    @JsonProperty("status") public String status = "";
    @JsonProperty("reason") public String reason;
    @JsonProperty("license_type") public String licenseType = "";
    @JsonProperty("expires_at") public String expiresAt;
    @JsonProperty("updates_policy") public String updatesPolicy = "";
    @JsonProperty("updates_until") public String updatesUntil;
    @JsonProperty("support_policy") public String supportPolicy = "";
    @JsonProperty("support_until") public String supportUntil;
    @JsonProperty("features") public List<String> features = List.of();
    @JsonProperty("issued_at") public String issuedAt = "";
    @JsonProperty("checkin_after") public String checkinAfter = "";
    @JsonProperty("valid_until") public String validUntil = "";
    @JsonProperty("nonce") public String nonce;
    /** node_locked, or floating: a lease — renew (check) and release on exit. */
    @JsonProperty("license_model") public String licenseModel;
    /** key | user (signed in) */
    @JsonProperty("auth") public String auth;
    @JsonProperty("seats") public int seats;
    /** Activated with a licence file; no check-ins. */
    @JsonProperty("offline") public boolean offline;
    /** SKU of the licence's current plan; null when the product has none. */
    @JsonProperty("sku") public String sku;

    private static Instant parse(String s) {
        if (s == null || s.isEmpty()) return null;
        try {
            return Instant.parse(s);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    public boolean hasFeature(String name) { return features != null && features.contains(name); }

    public boolean isTrial() { return "trial".equals(licenseType); }

    public int trialDaysLeft(Instant now) {
        Instant end = parse(expiresAt);
        if (!isTrial() || end == null || !now.isBefore(end)) return 0;
        return (int) Duration.between(now, end).toDays() + 1;
    }

    /** Whether a build released at {@code buildDate} is within the updates period. */
    public boolean coversBuild(Instant buildDate) {
        if (!"term".equals(updatesPolicy)) return true;
        Instant until = parse(updatesUntil);
        return until != null && !buildDate.isAfter(until);
    }

    /** The gate before the software starts working. */
    public boolean canRun(String fingerprint, Instant buildDate, Instant now) {
        if ("blocked".equals(status) || !machineFingerprint.equals(fingerprint)) return false;
        Instant vu = parse(validUntil);
        if (vu == null || now.isAfter(vu)) return false;
        Instant issued = parse(issuedAt);
        if (issued != null && now.isBefore(issued.minus(Duration.ofMinutes(10)))) return false; // clock set back
        if ("lapsed".equals(status) || "term".equals(updatesPolicy)) return buildDate == null || coversBuild(buildDate);
        return "valid".equals(status);
    }

    public boolean needsCheckin(Instant now) {
        Instant after = parse(checkinAfter);
        return after == null || !now.isBefore(after);
    }
}
