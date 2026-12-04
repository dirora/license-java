package com.dirora.license;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.function.Supplier;

/**
 * Talks to the licence API for one installation of your product.
 *
 * <pre>{@code
 * LicenseClient client = LicenseClient.builder("your-shop", "79b5…")   // Admin › Licences › For developers
 *     .appVersion("2.4.0")
 *     .buildDate(Instant.parse("2026-11-01T00:00:00Z"))
 *     .cachePath(Path.of(System.getProperty("user.home"), ".your-app", "licence.json"))
 *     .build();
 * client.activate("XXXXX-XXXXX-XXXXX-XXXXX-XXXXX");
 * LicenseState state = client.check();   // on every start
 * }</pre>
 */
public final class LicenseClient {
    public static final String DEFAULT_BASE_URL = "https://api.dirora.com/api/licenses/v";
    private static final ObjectMapper JSON = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    private static final SecureRandom RANDOM = new SecureRandom();

    private final String tenant;
    private final TokenVerifier verifier;
    private final String productId;
    private final String sku;
    private final String baseUrl;
    private final String fingerprint;
    private final String machineLabel;
    private final String appVersion;
    private final Instant buildDate;
    private final Path cachePath;
    private final boolean sendHardware;
    private final HttpClient http;
    private final Duration timeout;
    private final Supplier<Instant> now;
    private Machine.HardwareInfo hw;
    private String licenseKey = "";
    private String activationSecret = "";

    private LicenseClient(Builder b) {
        if (b.tenant == null || b.tenant.isEmpty()) throw new IllegalArgumentException("tenant is required");
        tenant = b.tenant;
        List<String> keys = new ArrayList<>();
        keys.add(b.publicKeyHex);
        keys.addAll(b.extraKeys);
        verifier = new TokenVerifier(keys);
        productId = b.productId;
        sku = b.sku;
        baseUrl = b.baseUrl.replaceAll("/+$", "");
        fingerprint = b.fingerprint != null && !b.fingerprint.isEmpty() ? b.fingerprint : Machine.fingerprint(tenant);
        machineLabel = b.machineLabel != null ? b.machineLabel : Machine.hostLabel();
        appVersion = b.appVersion;
        buildDate = b.buildDate;
        cachePath = b.cachePath;
        sendHardware = b.sendHardware;
        timeout = b.timeout;
        http = HttpClient.newBuilder().connectTimeout(b.timeout).build();
        now = b.now;
        JsonNode cached = loadCache();
        if (cached != null) {
            licenseKey = cached.path("license_key").asText("");
            activationSecret = cached.path("activation_secret").asText("");
        }
    }

    public static Builder builder(String tenant, String publicKeyHex) { return new Builder(tenant, publicKeyHex); }

    public String fingerprint() { return fingerprint; }
    public String licenseKey() { return licenseKey; }
    public boolean signedIn() { return !activationSecret.isEmpty(); }

    public Token verify(SignedToken signed) { return verifier.verify(signed); }

    private static String nonce() {
        byte[] b = new byte[12];
        RANDOM.nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    private HttpResponse<InputStream> post(String path, ObjectNode body) throws IOException {
        HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .timeout(timeout)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(JSON.writeValueAsBytes(body)))
                .build();
        HttpResponse<InputStream> res;
        try {
            res = http.send(req, HttpResponse.BodyHandlers.ofInputStream());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", e);
        }
        if (res.statusCode() >= 400) {
            String code = "", msg = "";
            try (InputStream in = res.body()) {
                JsonNode err = JSON.readTree(in);
                if (err != null) {
                    code = err.path("error").asText("");
                    msg = err.path("message").asText("");
                }
            } catch (IOException ignored) {
                // not JSON
            }
            throw new LicenseApiException(res.statusCode(), code, msg);
        }
        return res;
    }

    private JsonNode postData(String path, ObjectNode body) throws IOException {
        try (InputStream in = post(path, body).body()) {
            return JSON.readTree(in).path("data");
        }
    }

    private Machine.HardwareInfo hardware() {
        if (!sendHardware) return new Machine.HardwareInfo(java.util.Map.of(), false);
        if (hw == null) hw = Machine.collect(tenant);
        return hw;
    }

    private ObjectNode clientInfo(ObjectNode body, String nonce) {
        Machine.HardwareInfo h = hardware();
        body.put("tenant", tenant).put("machine_fingerprint", fingerprint).put("machine_label", machineLabel)
                .put("platform", Machine.platform()).put("app_version", appVersion).put("virtual", h.virtual());
        body.set("components", JSON.valueToTree(h.components()));
        if (nonce != null) body.put("nonce", nonce);
        return body;
    }

    private ObjectNode credential(ObjectNode body) {
        if (!activationSecret.isEmpty()) return body.put("activation_secret", activationSecret);
        if (!licenseKey.isEmpty()) return body.put("license_key", licenseKey);
        throw new LicenseApiException(0, ErrorCodes.MACHINE_NOT_ACTIVATED, "no licence activated on this machine");
    }

    private Token accept(JsonNode signedNode, String nonce, ObjectNode store) throws IOException {
        SignedToken signed = JSON.treeToValue(signedNode, SignedToken.class);
        Token tok = verifier.verify(signed);
        if (!nonce.equals(tok.nonce) || !fingerprint.equals(tok.machineFingerprint)) {
            throw new BadSignatureException("licence answer is not for this request");
        }
        store.set("token", JSON.valueToTree(signed));
        saveCache(store);
        return tok;
    }

    private Token tokenCall(String path, ObjectNode body, ObjectNode store) throws IOException {
        String n = nonce();
        return accept(postData(path, clientInfo(body, n)), n, store);
    }

    private JsonNode verifiedDocument(JsonNode signedNode, String kind, String n) throws IOException {
        JsonNode doc = JSON.readTree(verifier.verifyBytes(JSON.treeToValue(signedNode, SignedToken.class)));
        if (!kind.equals(doc.path("kind").asText()) || !n.equals(doc.path("nonce").asText()) || !fingerprint.equals(doc.path("machine_fingerprint").asText())) {
            throw new BadSignatureException("answer is not for this request");
        }
        return doc;
    }

    /** Register this machine (or take a floating seat) with a licence key. */
    public Token activate(String key) throws IOException { return activate(key, ""); }

    public Token activate(String key, String activationCode) throws IOException {
        String k = key.trim().toUpperCase(Locale.ROOT);
        Token t = tokenCall("/activate", JSON.createObjectNode().put("license_key", k).put("activation_code", activationCode),
                JSON.createObjectNode().put("license_key", k));
        licenseKey = k;
        activationSecret = "";
        return t;
    }

    /** Check in online (renews a floating seat). */
    public Token validate() throws IOException {
        ObjectNode store = JSON.createObjectNode();
        if (!licenseKey.isEmpty()) store.put("license_key", licenseKey);
        if (!activationSecret.isEmpty()) store.put("activation_secret", activationSecret);
        return tokenCall("/validate", credential(JSON.createObjectNode()), store);
    }

    /** Free a floating seat when the app closes (the licence stays on the machine). */
    public void release() throws IOException {
        if (licenseKey.isEmpty() && activationSecret.isEmpty()) return;
        postData("/deactivate", credential(JSON.createObjectNode().put("tenant", tenant).put("machine_fingerprint", fingerprint)));
    }

    /** Free this machine's place and forget the licence on it. */
    public void deactivate() throws IOException {
        release();
        licenseKey = "";
        activationSecret = "";
        if (cachePath != null) Files.deleteIfExists(cachePath);
    }

    /** Start-up routine: cached answer while fresh, online when due, cache as fallback within the offline grace. */
    public LicenseState check() {
        Instant t = now.get();
        Token cached = cachedToken();
        if (cached != null && (cached.offline || !cached.needsCheckin(t))) return new LicenseState(cached, cached.canRun(fingerprint, buildDate, t), false, null);
        Exception err;
        try {
            Token tok = validate();
            return new LicenseState(tok, tok.canRun(fingerprint, buildDate, now.get()), true, null);
        } catch (LicenseApiException e) {
            if (e.status() > 0 && e.status() < 500 && e.status() != 429) return new LicenseState(null, false, false, e);
            err = e;
        } catch (IOException | BadSignatureException | UncheckedIOException e) {
            err = e;
        }
        return cached != null
                ? new LicenseState(cached, cached.canRun(fingerprint, buildDate, t), false, err)
                : new LicenseState(null, false, false, err);
    }

    /** Start (or resume) this machine's free trial of the product (builder productId). */
    public Token startTrial(String email) throws IOException {
        if (productId == null || productId.isEmpty()) throw new IllegalStateException("productId is required for trials");
        String n = nonce();
        JsonNode d = postData("/trials/start", clientInfo(JSON.createObjectNode().put("product_id", productId).put("email", email == null ? "" : email), n));
        String key = d.path("license_key").asText().toUpperCase(Locale.ROOT);
        Token tok = accept(d.path("token"), n, JSON.createObjectNode().put("license_key", key));
        licenseKey = key;
        activationSecret = "";
        return tok;
    }

    /** Begin signing this machine in with a customer account: show userCode and open verificationUrl. */
    public SignIn startSignIn() throws IOException {
        ObjectNode product = JSON.createObjectNode();
        if (productId != null && !productId.isEmpty()) product.put("product_id", productId);
        else if (sku != null && !sku.isEmpty()) product.put("sku", sku);
        else throw new IllegalStateException("productId or sku is required for sign-in");
        JsonNode d = postData("/device/start", clientInfo(product, null));
        return new SignIn(d.path("device_code").asText(), d.path("user_code").asText(), d.path("verification_url").asText(),
                d.path("expires_in").asInt(), d.path("interval").asInt(), now.get());
    }

    /** Ask once; null while waiting for approval. */
    public Token pollSignIn(SignIn s) throws IOException {
        String n = nonce();
        JsonNode d = postData("/device/poll", JSON.createObjectNode().put("tenant", tenant).put("device_code", s.deviceCode()).put("nonce", n));
        String status = d.path("status").asText();
        if (status.equals("pending")) return null;
        if (status.equals("denied") || status.equals("expired")) throw new SignInException(status);
        String secret = d.path("activation_secret").asText();
        Token tok = accept(d.path("token"), n, JSON.createObjectNode().put("activation_secret", secret));
        licenseKey = "";
        activationSecret = secret;
        return tok;
    }

    public Token waitForSignIn(SignIn s) throws IOException, InterruptedException {
        while (true) {
            Token tok = pollSignIn(s);
            if (tok != null) return tok;
            if (now.get().isAfter(s.started().plusSeconds(s.expiresIn()))) throw new SignInException("expired");
            Thread.sleep(Math.max(s.interval(), 2) * 1000L);
        }
    }

    /** Request text for a machine without internet (save as a .req file). */
    public String offlineRequest(String key) throws IOException {
        if (cachePath == null) throw new IllegalStateException("cachePath is required for offline activation");
        String n = nonce();
        ObjectNode req = clientInfo(JSON.createObjectNode().put("v", 1).put("kind", "offline_request")
                .put("license_key", key.trim().toUpperCase(Locale.ROOT)).put("product_id", productId == null ? "" : productId), n);
        req.remove("tenant");
        JsonNode existing = loadCache();
        ObjectNode cache = existing instanceof ObjectNode o ? o : JSON.createObjectNode();
        cache.put("pending_offline_nonce", n);
        saveCache(cache);
        return Base64.getEncoder().encodeToString(JSON.writeValueAsBytes(req));
    }

    /** Check and store the licence file answering this machine's request. */
    public Token importOfflineLicence(String fileContent) throws IOException {
        JsonNode f;
        try {
            f = JSON.readTree(fileContent);
        } catch (IOException e) {
            throw new IllegalArgumentException("not a licence file");
        }
        if (f == null || !"dirora_offline_licence".equals(f.path("kind").asText())) throw new IllegalArgumentException("not a licence file");
        JsonNode cache = loadCache();
        String pending = cache == null ? "" : cache.path("pending_offline_nonce").asText("");
        if (pending.isEmpty()) throw new IllegalStateException("no offline request is pending on this machine");
        SignedToken signed = JSON.treeToValue(f.path("token"), SignedToken.class);
        Token tok = verifier.verify(signed);
        if (!tok.offline || !pending.equals(tok.nonce) || !fingerprint.equals(tok.machineFingerprint)) {
            throw new BadSignatureException("licence file is not for this request");
        }
        ObjectNode store = JSON.createObjectNode();
        store.set("token", JSON.valueToTree(signed));
        saveCache(store);
        licenseKey = "";
        activationSecret = "";
        return tok;
    }

    /** Count {@code amount} on a usage meter (0 reads it); the verified usage document. */
    public JsonNode reportUsage(String meter, long amount, String idempotencyKey) throws IOException {
        String n = nonce();
        JsonNode d = postData("/usage", credential(JSON.createObjectNode().put("tenant", tenant).put("machine_fingerprint", fingerprint)
                .put("meter", meter).put("amount", amount).put("idempotency_key", idempotencyKey == null ? "" : idempotencyKey).put("nonce", n)));
        return verifiedDocument(d, "usage", n);
    }

    /** The verified update manifest ({@code channel}: stable | beta): update_available, latest (file_id, sha256), newer_blocked. */
    public JsonNode checkForUpdate(String channel) throws IOException {
        String n = nonce();
        JsonNode d = postData("/updates/check", credential(JSON.createObjectNode().put("tenant", tenant).put("machine_fingerprint", fingerprint)
                .put("current_version", appVersion).put("platform", Machine.platform()).put("arch", Machine.arch()).put("channel", channel).put("nonce", n)));
        if (!d.path("manifest").isObject()) throw new BadSignatureException("no signed manifest");
        return verifiedDocument(d.path("manifest"), "update", n);
    }

    /** Download a release (from the manifest) to {@code destination}, moved into place only when the signed SHA-256 matches. */
    public void download(JsonNode release, Path destination) throws IOException {
        HttpResponse<InputStream> res = post("/releases/download", credential(JSON.createObjectNode().put("tenant", tenant)
                .put("machine_fingerprint", fingerprint).put("file_id", release.path("file_id").asText())));
        String want = release.path("sha256").asText("");
        if (want.isEmpty()) want = res.headers().firstValue("X-Checksum-SHA256").orElse("");
        want = want.toLowerCase(Locale.ROOT);
        Path tmp = destination.resolveSibling(destination.getFileName() + ".part");
        MessageDigest sha;
        try {
            sha = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        try (InputStream in = res.body(); OutputStream out = Files.newOutputStream(tmp)) {
            byte[] buf = new byte[1 << 16];
            int r;
            while ((r = in.read(buf)) > 0) {
                sha.update(buf, 0, r);
                out.write(buf, 0, r);
            }
        }
        if (!want.isEmpty() && !want.equals(HexFormat.of().formatHex(sha.digest()))) {
            Files.deleteIfExists(tmp);
            throw new ChecksumMismatchException();
        }
        Files.move(tmp, destination, StandardCopyOption.REPLACE_EXISTING);
    }

    private JsonNode loadCache() {
        if (cachePath == null || !Files.isRegularFile(cachePath)) return null;
        try {
            return JSON.readTree(Files.readString(cachePath, StandardCharsets.UTF_8));
        } catch (IOException e) {
            return null;
        }
    }

    private void saveCache(ObjectNode data) throws IOException {
        if (cachePath == null) return;
        Path dir = cachePath.toAbsolutePath().getParent();
        Files.createDirectories(dir);
        Path tmp = dir.resolve(cachePath.getFileName() + ".tmp");
        Files.write(tmp, JSON.writeValueAsBytes(data));
        Files.move(tmp, cachePath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }

    private Token cachedToken() {
        JsonNode c = loadCache();
        if (c == null || !c.has("token")) return null;
        try {
            return verifier.verify(JSON.treeToValue(c.get("token"), SignedToken.class));
        } catch (IOException | BadSignatureException e) {
            return null;
        }
    }

    /** Builder for {@link LicenseClient}. */
    public static final class Builder {
        private final String tenant;
        private final String publicKeyHex;
        private final List<String> extraKeys = new ArrayList<>();
        private String productId;
        private String sku;
        private String baseUrl = DEFAULT_BASE_URL;
        private String fingerprint;
        private String machineLabel;
        private String appVersion = "";
        private Instant buildDate;
        private Path cachePath;
        private boolean sendHardware = true;
        private Duration timeout = Duration.ofSeconds(30);
        private Supplier<Instant> now = Instant::now;

        private Builder(String tenant, String publicKeyHex) {
            this.tenant = tenant;
            this.publicKeyHex = publicKeyHex;
        }

        /** A further key to accept (ship old and new during a key rotation). */
        public Builder extraPublicKey(String hex) { extraKeys.add(hex); return this; }
        /** Product id: trials and sign-in need it. */
        public Builder productId(String v) { productId = v; return this; }
        /** Sign-in only, used when productId is empty: names the product by its SKU
         *  (it stays the same when the shop renames the product). */
        public Builder sku(String v) { sku = v; return this; }
        public Builder baseUrl(String v) { baseUrl = v; return this; }
        public Builder fingerprint(String v) { fingerprint = v; return this; }
        public Builder machineLabel(String v) { machineLabel = v; return this; }
        public Builder appVersion(String v) { appVersion = v; return this; }
        public Builder buildDate(Instant v) { buildDate = v; return this; }
        public Builder cachePath(Path v) { cachePath = v; return this; }
        public Builder sendHardwareInfo(boolean v) { sendHardware = v; return this; }
        public Builder timeout(Duration v) { timeout = v; return this; }
        public Builder clock(Supplier<Instant> v) { now = v; return this; }
        public LicenseClient build() { return new LicenseClient(this); }
    }
}
