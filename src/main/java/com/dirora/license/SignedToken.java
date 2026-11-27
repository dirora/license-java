package com.dirora.license;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * A signed answer or document: base64 payload bytes and their Ed25519
 * signature; kid names the key. Other fields (the server also sends an
 * unsigned decoded copy) are ignored: only the signed payload is trusted.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
@JsonInclude(JsonInclude.Include.NON_NULL)
public record SignedToken(String alg, String payload, String signature, String kid) {
    public SignedToken(String alg, String payload, String signature) {
        this(alg, payload, signature, null);
    }
}
