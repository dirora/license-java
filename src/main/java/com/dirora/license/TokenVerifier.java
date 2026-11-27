package com.dirora.license;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Verifies licence answers against your shop's Ed25519 public keys (several during a key rotation). */
public final class TokenVerifier {
    private static final byte[] SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");
    private static final ObjectMapper JSON = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    private final Map<String, PublicKey> keys = new LinkedHashMap<>();

    /** @param publicKeyHex the shop's key, 64 hex characters */
    public TokenVerifier(String publicKeyHex) {
        this(List.of(publicKeyHex));
    }

    /** @param publicKeysHex the keys to accept (the signing key first) */
    public TokenVerifier(List<String> publicKeysHex) {
        for (String h : publicKeysHex) {
            byte[] raw;
            try {
                raw = HexFormat.of().parseHex(h.trim());
            } catch (IllegalArgumentException e) {
                raw = new byte[0];
            }
            if (raw.length != 32) throw new IllegalArgumentException("public keys must be 64 hex characters");
            byte[] der = new byte[SPKI_PREFIX.length + 32];
            System.arraycopy(SPKI_PREFIX, 0, der, 0, SPKI_PREFIX.length);
            System.arraycopy(raw, 0, der, SPKI_PREFIX.length, 32);
            try {
                keys.put(keyId(raw), KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(der)));
            } catch (GeneralSecurityException e) {
                throw new IllegalArgumentException("invalid Ed25519 public key", e);
            }
        }
    }

    /** A public key's id: the first 16 hex characters of its SHA-256. */
    public static String keyId(byte[] rawPublicKey) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(rawPublicKey)).substring(0, 16);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Verify with the key named by kid (or any key) and return the payload bytes. */
    public byte[] verifyBytes(SignedToken signed) {
        if (signed == null || signed.payload() == null || signed.signature() == null) throw new BadSignatureException("licence answer signature does not verify");
        try {
            byte[] raw = Base64.getDecoder().decode(signed.payload());
            byte[] sig = Base64.getDecoder().decode(signed.signature());
            if (sig.length != 64) throw new BadSignatureException("licence answer signature does not verify");
            List<PublicKey> candidates = signed.kid() != null && !signed.kid().isEmpty()
                    ? (keys.containsKey(signed.kid()) ? List.of(keys.get(signed.kid())) : List.of())
                    : List.copyOf(keys.values());
            for (PublicKey k : candidates) {
                Signature v = Signature.getInstance("Ed25519");
                v.initVerify(k);
                v.update(raw);
                if (v.verify(sig)) return raw;
            }
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            // malformed: fall through
        }
        throw new BadSignatureException("licence answer signature does not verify");
    }

    /** Check a signed answer and parse the payload it signs. */
    public Token verify(SignedToken signed) {
        try {
            return JSON.readValue(verifyBytes(signed), Token.class);
        } catch (IOException e) {
            throw new BadSignatureException("licence payload is not valid");
        }
    }
}
