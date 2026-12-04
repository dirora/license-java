package com.dirora.license;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class LicenseClientTest {
    static final ObjectMapper JSON = new ObjectMapper();
    static final String KEY = "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE";

    static String sha(String s) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void serverVectorKidAndManifest() throws Exception {
        JsonNode v = JSON.readTree(Path.of("testdata/token-v2.json").toFile());
        byte[] pub = HexFormat.of().parseHex(v.get("public_key_hex").asText());
        assertEquals(v.get("kid").asText(), TokenVerifier.keyId(pub));
        TokenVerifier verifier = new TokenVerifier(v.get("public_key_hex").asText());
        SignedToken signed = JSON.treeToValue(v.path("response").path("data"), SignedToken.class);
        Token tok = verifier.verify(signed);
        assertEquals("valid", tok.status);
        assertEquals("node_locked", tok.licenseModel);
        String fp = tok.machineFingerprint;
        Instant now = Instant.parse("2026-11-30T00:00:00Z");
        assertTrue(tok.canRun(fp, Instant.parse("2027-01-01T00:00:00Z"), now));
        assertFalse(tok.canRun(fp, Instant.parse("2027-08-01T00:00:00Z"), now));
        String raw = new String(Base64.getDecoder().decode(signed.payload()), StandardCharsets.UTF_8).replace("\"valid\"", "\"VALID\"");
        assertThrows(BadSignatureException.class, () -> verifier.verify(new SignedToken(signed.alg(),
                Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8)), signed.signature(), signed.kid())));
        JsonNode m = JSON.readTree(verifier.verifyBytes(JSON.treeToValue(v.path("update_manifest"), SignedToken.class)));
        assertEquals(sha("binary"), m.path("latest").path("sha256").asText());
    }

    /** Signs answers like the licence API. */
    static final class FakeApi {
        final KeyPair kp;
        final String pubHex, kid;
        final HttpServer srv;
        volatile boolean floating, approved;
        final Set<String> seats = new HashSet<>(), seen = new HashSet<>();
        long used;
        String deviceFp = "";
        /** How the last sign-in named the product: "product_id=… sku=…". */
        volatile String signInFor = "";

        FakeApi() throws Exception {
            kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            byte[] spki = kp.getPublic().getEncoded();
            byte[] raw = java.util.Arrays.copyOfRange(spki, spki.length - 32, spki.length);
            pubHex = HexFormat.of().formatHex(raw);
            kid = TokenVerifier.keyId(raw);
            srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            srv.createContext("/", ex -> {
                try {
                    JsonNode b = JSON.readTree(ex.getRequestBody());
                    byte[] out;
                    int status = 200;
                    String path = ex.getRequestURI().getPath();
                    synchronized (this) {
                        ObjectNode resp = handle(path, b);
                        if (resp.has("_status")) status = resp.remove("_status").asInt();
                        out = path.equals("/releases/download") ? "binary".getBytes(StandardCharsets.UTF_8) : JSON.writeValueAsBytes(resp);
                    }
                    ex.sendResponseHeaders(status, out.length);
                    ex.getResponseBody().write(out);
                } catch (Exception e) {
                    throw new RuntimeException(e);
                } finally {
                    ex.close();
                }
            });
            srv.start();
        }

        String base() { return "http://127.0.0.1:" + srv.getAddress().getPort(); }

        ObjectNode sign(ObjectNode payload) throws Exception {
            byte[] p = JSON.writeValueAsBytes(payload);
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(kp.getPrivate());
            s.update(p);
            return JSON.createObjectNode().put("alg", "Ed25519").put("kid", kid)
                    .put("payload", Base64.getEncoder().encodeToString(p)).put("signature", Base64.getEncoder().encodeToString(s.sign()));
        }

        ObjectNode token(String fp, String nonce, String auth) throws Exception {
            Instant now = Instant.now();
            Duration valid = floating ? Duration.ofMinutes(10) : Duration.ofHours(48);
            return sign(JSON.createObjectNode().put("v", 2).put("status", "valid").put("machine_fingerprint", fp).put("nonce", nonce)
                    .put("updates_policy", "lifetime").put("license_model", floating ? "floating" : "node_locked").put("auth", auth).put("sku", "PLAN-PRO")
                    .put("issued_at", now.toString()).put("checkin_after", now.plus(valid.dividedBy(2)).toString()).put("valid_until", now.plus(valid).toString()));
        }

        static ObjectNode data(JsonNode d) { ObjectNode o = JSON.createObjectNode(); o.set("data", d); return o; }
        static ObjectNode refuse(int status, String code) { return JSON.createObjectNode().put("_status", status).put("error", code); }

        ObjectNode handle(String path, JsonNode b) throws Exception {
            String fp = b.path("machine_fingerprint").asText();
            boolean ok = KEY.equals(b.path("license_key").asText()) || "secret-1".equals(b.path("activation_secret").asText());
            switch (path) {
                case "/activate", "/validate" -> {
                    if (!ok) return refuse(404, "license_not_found");
                    if (floating) {
                        if (!seats.contains(fp) && seats.size() >= 1) return refuse(409, "no_seat_available");
                        seats.add(fp);
                    }
                    return data(token(fp, b.path("nonce").asText(), b.hasNonNull("activation_secret") ? "user" : "key"));
                }
                case "/deactivate" -> { seats.remove(fp); return data(JSON.createObjectNode()); }
                case "/trials/start" -> {
                    Instant now = Instant.now();
                    ObjectNode p = JSON.createObjectNode().put("v", 2).put("status", "valid").put("license_type", "trial").put("machine_fingerprint", fp)
                            .put("nonce", b.path("nonce").asText()).put("updates_policy", "lifetime").put("expires_at", now.plus(Duration.ofDays(14)).toString())
                            .put("issued_at", now.toString()).put("checkin_after", now.plus(Duration.ofHours(1)).toString()).put("valid_until", now.plus(Duration.ofHours(48)).toString());
                    ObjectNode d = JSON.createObjectNode().put("license_key", "TTTTT-TTTTT-TTTTT-TTTTT-TTTTT");
                    d.set("token", sign(p));
                    return data(d);
                }
                case "/device/start" -> {
                    deviceFp = fp;
                    signInFor = "product_id=" + b.path("product_id").asText() + " sku=" + b.path("sku").asText();
                    return data(JSON.createObjectNode().put("device_code", "dev-1").put("user_code", "ABCD-EFGH")
                            .put("verification_url", "https://shop/account/device").put("expires_in", 900).put("interval", 0));
                }
                case "/device/poll" -> {
                    if (!approved) return data(JSON.createObjectNode().put("status", "pending"));
                    ObjectNode d = JSON.createObjectNode().put("status", "approved").put("activation_secret", "secret-1");
                    d.set("token", token(deviceFp, b.path("nonce").asText(), "user"));
                    return data(d);
                }
                case "/usage" -> {
                    long amount = b.path("amount").asLong();
                    String k = b.path("idempotency_key").asText("");
                    if (!k.isEmpty() && seen.contains(k)) amount = 0;
                    if (used + amount > 3) return refuse(409, "usage_limit_reached");
                    used += amount;
                    if (!k.isEmpty()) seen.add(k);
                    return data(sign(JSON.createObjectNode().put("kind", "usage").put("meter", b.path("meter").asText()).put("used", used).put("limit", 3)
                            .put("remaining", 3 - used).put("machine_fingerprint", fp).put("nonce", b.path("nonce").asText())));
                }
                case "/updates/check" -> {
                    ObjectNode m = JSON.createObjectNode().put("kind", "update").put("machine_fingerprint", fp).put("nonce", b.path("nonce").asText()).put("update_available", true);
                    m.set("latest", JSON.createObjectNode().put("version", "2.0.0").put("file_id", "f-1").put("sha256", sha("binary")));
                    ObjectNode d = JSON.createObjectNode();
                    d.set("manifest", sign(m));
                    return data(d);
                }
                default -> { return JSON.createObjectNode(); }
            }
        }
    }

    static LicenseClient make(FakeApi api, String fp, Path cache, Duration skew) {
        return LicenseClient.builder("shop", api.pubHex).baseUrl(api.base()).fingerprint(fp).productId("p-1").cachePath(cache)
                .timeout(Duration.ofSeconds(2)).clock(() -> Instant.now().plus(skew)).build();
    }

    @Test
    void activateCheckOffline(@TempDir Path dir) throws Exception {
        FakeApi api = new FakeApi();
        Path cache = dir.resolve("licence.json");
        LicenseClient c = make(api, "fp-1", cache, Duration.ZERO);
        assertEquals(ErrorCodes.LICENSE_NOT_FOUND, assertThrows(LicenseApiException.class, () -> c.activate("zzzzz-zzzzz-zzzzz-zzzzz-zzzzz")).code());
        c.activate(KEY.toLowerCase());
        assertTrue(c.check().canRun());
        api.srv.stop(0);
        LicenseState later = make(api, "fp-1", cache, Duration.ofHours(30)).check();
        assertTrue(later.canRun());
        assertFalse(later.online());
        assertFalse(make(api, "fp-1", cache, Duration.ofHours(72)).check().canRun());
    }

    @Test
    void keyRotation(@TempDir Path dir) throws Exception {
        FakeApi api = new FakeApi();
        String old = new FakeApi().pubHex;
        LicenseClient both = LicenseClient.builder("shop", old).extraPublicKey(api.pubHex).baseUrl(api.base()).fingerprint("fp").cachePath(dir.resolve("a.json")).build();
        assertEquals("valid", both.activate(KEY).status);
        LicenseClient onlyOld = LicenseClient.builder("shop", old).baseUrl(api.base()).fingerprint("fp").cachePath(dir.resolve("b.json")).build();
        assertThrows(BadSignatureException.class, () -> onlyOld.activate(KEY));
        api.srv.stop(0);
    }

    @Test
    void floatingSeatAndRelease(@TempDir Path dir) throws Exception {
        FakeApi api = new FakeApi();
        api.floating = true;
        LicenseClient a = make(api, "fp-a", dir.resolve("a.json"), Duration.ZERO);
        LicenseClient b = make(api, "fp-b", dir.resolve("b.json"), Duration.ZERO);
        assertEquals("floating", a.activate(KEY).licenseModel);
        assertEquals(ErrorCodes.NO_SEAT_AVAILABLE, assertThrows(LicenseApiException.class, () -> b.activate(KEY)).code());
        a.release();
        assertFalse(a.licenseKey().isEmpty());
        b.activate(KEY);
        api.srv.stop(0);
    }

    @Test
    void trialAndSignIn(@TempDir Path dir) throws Exception {
        FakeApi api = new FakeApi();
        Path cache = dir.resolve("licence.json");
        LicenseClient c = make(api, "fp-1", cache, Duration.ZERO);
        Token trial = c.startTrial("me@example.com");
        assertTrue(trial.isTrial() && trial.trialDaysLeft(Instant.now()) >= 13);
        SignIn s = c.startSignIn();
        assertEquals("ABCD-EFGH", s.userCode());
        assertNull(c.pollSignIn(s));
        api.approved = true;
        Token tok = c.waitForSignIn(s);
        assertEquals("user", tok.auth);
        assertEquals("PLAN-PRO", tok.sku);
        assertEquals("product_id=p-1 sku=", api.signInFor);
        assertTrue(c.signedIn() && c.check().canRun());
        assertTrue(make(api, "fp-1", cache, Duration.ZERO).signedIn());
        api.srv.stop(0);
    }

    @Test
    void signInBySku(@TempDir Path dir) throws Exception {
        FakeApi api = new FakeApi();
        LicenseClient c = LicenseClient.builder("shop", api.pubHex).baseUrl(api.base()).fingerprint("fp-s").sku("PLAN-FREE")
                .cachePath(dir.resolve("s.json")).timeout(Duration.ofSeconds(2)).build();
        c.startSignIn();
        assertEquals("product_id= sku=PLAN-FREE", api.signInFor);
        LicenseClient none = LicenseClient.builder("shop", api.pubHex).baseUrl(api.base()).fingerprint("fp-n")
                .cachePath(dir.resolve("n.json")).timeout(Duration.ofSeconds(2)).build();
        assertThrows(IllegalStateException.class, none::startSignIn);
        api.srv.stop(0);
    }

    @Test
    void usageUpdatesDownload(@TempDir Path dir) throws Exception {
        FakeApi api = new FakeApi();
        LicenseClient c = make(api, "fp-1", dir.resolve("licence.json"), Duration.ZERO);
        c.activate(KEY);
        assertEquals(2, c.reportUsage("exports", 2, "job-1").path("used").asLong());
        assertEquals(2, c.reportUsage("exports", 2, "job-1").path("used").asLong());
        assertEquals(ErrorCodes.USAGE_LIMIT, assertThrows(LicenseApiException.class, () -> c.reportUsage("exports", 2, "job-2")).code());
        JsonNode m = c.checkForUpdate("stable");
        assertTrue(m.path("update_available").asBoolean());
        Path bin = dir.resolve("app.bin");
        c.download(m.path("latest"), bin);
        assertEquals("binary", Files.readString(bin));
        ObjectNode bad = ((ObjectNode) m.path("latest").deepCopy()).put("sha256", "0".repeat(64));
        assertThrows(ChecksumMismatchException.class, () -> c.download(bad, dir.resolve("bad.bin")));
        api.srv.stop(0);
    }

    @Test
    void offlineRequestAndImport(@TempDir Path dir) throws Exception {
        FakeApi api = new FakeApi();
        Path cache = dir.resolve("licence.json");
        LicenseClient c = make(api, "fp-air", cache, Duration.ZERO);
        JsonNode req = JSON.readTree(Base64.getDecoder().decode(c.offlineRequest(KEY)));
        assertEquals("offline_request", req.path("kind").asText());
        Instant now = Instant.now();
        java.util.function.Function<String, String> answer = nonce -> {
            try {
                ObjectNode f = JSON.createObjectNode().put("kind", "dirora_offline_licence").put("v", 1);
                f.set("token", api.sign(JSON.createObjectNode().put("v", 2).put("status", "valid").put("machine_fingerprint", "fp-air").put("nonce", nonce)
                        .put("offline", true).put("updates_policy", "lifetime").put("issued_at", now.toString())
                        .put("checkin_after", now.plus(Duration.ofDays(365)).toString()).put("valid_until", now.plus(Duration.ofDays(365)).toString())));
                return JSON.writeValueAsString(f);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        };
        assertThrows(BadSignatureException.class, () -> c.importOfflineLicence(answer.apply("other")));
        assertTrue(c.importOfflineLicence(answer.apply(req.path("nonce").asText())).offline);
        api.srv.stop(0);
        LicenseState st = make(api, "fp-air", cache, Duration.ZERO).check();
        assertTrue(st.canRun());
        assertNull(st.error());
    }

    @Test
    void hardwareIsHashed() {
        Machine.HardwareInfo hw = Machine.collect("shop");
        hw.components().values().forEach(v -> assertEquals(64, v.length()));
        assertTrue(Machine.looksVirtual("VMware Virtual Platform"));
        assertFalse(Machine.looksVirtual("ThinkPad X1"));
    }
}
