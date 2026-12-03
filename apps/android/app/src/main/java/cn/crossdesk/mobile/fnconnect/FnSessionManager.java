package cn.crossdesk.mobile.fnconnect;

import android.content.Context;
import org.json.JSONObject;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.BiConsumer;

/**
 * Android on-demand FN Connect session manager (Section 6.5):
 *  - Checks & restores stored Keystore credentials on app launch, network change, and pre-connect.
 *  - Verifies server identity fingerprint across LAN and FN Connect endpoints.
 *  - Avoids permanent background keepalive services to conserve mobile battery.
 */
public final class FnSessionManager {
    private final FnCredentialStore store;
    private final ExecutorService io = Executors.newSingleThreadExecutor(r -> new Thread(r, "CrossDesk-FnAuth"));
    private volatile FnConnectConfig config = new FnConnectConfig();
    private volatile String fnosToken = "";
    private volatile String longToken = "";
    private volatile String secretB64 = "";
    private volatile String accessCodeSession = "";

    public FnSessionManager(Context context) {
        this.store = new FnCredentialStore(context);
        restoreFromKeystore();
    }

    public FnConnectConfig getConfig() { return config; }

    public void updateConfig(FnConnectConfig next) {
        this.config = next;
        persistQuietly();
    }

    public void setSessionTokens(String token, String longTok, String secret, String accessCodeSess) {
        this.fnosToken = token == null ? "" : token;
        this.longToken = longTok == null ? "" : longTok;
        this.secretB64 = secret == null ? "" : secret;
        this.accessCodeSession = accessCodeSess == null ? "" : accessCodeSess;
        persistQuietly();
    }

    public String gatewayCookieHeader(boolean useRelayMode) {
        StringBuilder sb = new StringBuilder();
        if (useRelayMode) sb.append("mode=relay");
        if (!accessCodeSession.isEmpty()) {
            if (sb.length() > 0) sb.append("; ");
            sb.append("os-access-code=").append(accessCodeSession);
        }
        if (!fnosToken.isEmpty()) {
            if (sb.length() > 0) sb.append("; ");
            sb.append("fnos-token=").append(fnosToken);
        }
        return sb.toString();
    }

    /**
     * Checks connectivity and server identity consistency across LAN (preferred) and FN Connect.
     * Enforces strict TLS certificate verification (never trusts all certificates).
     */
    public void verifyBeforeConnect(BiConsumer<FnConnectConfig.DiagnosticCode, String> callback) {
        io.execute(() -> {
            FnConnectConfig cfg = this.config;
            if (!cfg.isActive()) {
                callback.accept(FnConnectConfig.DiagnosticCode.OK, "UPSTREAM_ORIGINAL");
                return;
            }
            // Prefer LAN when enabled and configured
            if (cfg.preferLan && !cfg.lanAddress.isEmpty()
                    && cfg.strategy != FnConnectConfig.ConnectionStrategy.FN_CONNECT_RELAY) {
                ProbeResult lan = probeIdentity(cfg.lanAddress + "/api/identity", false, cfg.serverFingerprint);
                if (lan.code == FnConnectConfig.DiagnosticCode.OK) {
                    callback.accept(FnConnectConfig.DiagnosticCode.OK, "LAN_IP");
                    return;
                }
                if (lan.code == FnConnectConfig.DiagnosticCode.REMOTE_AUTH_FAILED) {
                    callback.accept(lan.code, lan.detail);
                    return;
                }
            }
            if (cfg.strategy == FnConnectConfig.ConnectionStrategy.DIRECT_ONLY || cfg.fnId.isEmpty()) {
                callback.accept(FnConnectConfig.DiagnosticCode.NAS_OFFLINE, "直连模式未探测到可用局域网或公网地址");
                return;
            }
            String fnBase = "https://" + cfg.fnId + ".fnos.net";
            ProbeResult fn = probeIdentity(fnBase + "/app/crossdesk/api/identity", true, cfg.serverFingerprint);
            callback.accept(fn.code, fn.code == FnConnectConfig.DiagnosticCode.OK ? "FN_CONNECT" : fn.detail);
        });
    }

    public void revokeAndUnbind() {
        fnosToken = "";
        longToken = "";
        secretB64 = "";
        accessCodeSession = "";
        config.enabled = false;
        store.clear();
    }

    private static final class ProbeResult {
        final FnConnectConfig.DiagnosticCode code;
        final String detail;
        ProbeResult(FnConnectConfig.DiagnosticCode code, String detail) {
            this.code = code;
            this.detail = detail;
        }
    }

    private ProbeResult probeIdentity(String endpoint, boolean useRelay, String expectedFingerprint) {
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(endpoint).openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(3500);
            conn.setReadTimeout(3500);
            conn.setRequestMethod("GET");
            if (useRelay) {
                conn.setRequestProperty("Cookie", gatewayCookieHeader(true));
            }
            int status = conn.getResponseCode();
            if ("1".equals(conn.getHeaderField("x-trim-safe-code-challenge"))) {
                return new ProbeResult(FnConnectConfig.DiagnosticCode.REAUTH_REQUIRED, "需要验证飞牛访问码");
            }
            StringBuilder body = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(
                    status >= 400 ? conn.getErrorStream() : conn.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while (br != null && (line = br.readLine()) != null && body.length() < 8192) {
                    body.append(line);
                }
            } catch (Exception ignored) { }
            String trimmed = body.toString().trim().toLowerCase();
            if (status == 401 || status == 403 || "invalid token".equals(trimmed)) {
                return new ProbeResult(FnConnectConfig.DiagnosticCode.FN_LOGIN_EXPIRED, "飞牛登录态已过期，请刷新或重新登录");
            }
            if (status == 404 || status == 502 || status == 503) {
                return new ProbeResult(FnConnectConfig.DiagnosticCode.NAS_OFFLINE, "NAS CrossDesk 服务端未运行");
            }
            if (status != 200) {
                return new ProbeResult(FnConnectConfig.DiagnosticCode.FN_CONNECT_UNAVAILABLE, "HTTP " + status);
            }
            JSONObject obj = new JSONObject(body.toString());
            String fp = obj.optString("server_fingerprint", "");
            if (!expectedFingerprint.isEmpty() && !fp.isEmpty() && !expectedFingerprint.equals(fp)) {
                return new ProbeResult(FnConnectConfig.DiagnosticCode.REMOTE_AUTH_FAILED, "服务器身份指纹不匹配");
            }
            if (expectedFingerprint.isEmpty() && !fp.isEmpty()) {
                config.serverFingerprint = fp;
                persistQuietly();
            }
            return new ProbeResult(FnConnectConfig.DiagnosticCode.OK, "OK");
        } catch (Exception e) {
            return new ProbeResult(FnConnectConfig.DiagnosticCode.FN_CONNECT_UNAVAILABLE,
                    FnConnectConfig.redactSensitive(e.getMessage()));
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private void restoreFromKeystore() {
        try {
            String raw = store.loadSessionJson();
            if (raw.isEmpty()) return;
            JSONObject o = new JSONObject(raw);
            FnConnectConfig c = new FnConnectConfig();
            c.enabled = o.optBoolean("enabled", false);
            c.strategy = FnConnectConfig.ConnectionStrategy.valueOf(o.optString("strategy", "AUTO"));
            c.fnId = o.optString("fn_id", "");
            c.lanAddress = o.optString("lan_address", "");
            c.publicAddress = o.optString("public_address", "");
            c.serverFingerprint = o.optString("server_fingerprint", "");
            c.autoLogin = o.optBoolean("auto_login", true);
            c.autoReconnect = o.optBoolean("auto_reconnect", true);
            c.preferLan = o.optBoolean("prefer_lan", true);
            this.config = c;
            this.fnosToken = o.optString("token", "");
            this.longToken = o.optString("long_token", "");
            this.secretB64 = o.optString("secret", "");
            this.accessCodeSession = o.optString("access_code_sess", "");
        } catch (Exception ignored) { }
    }

    private void persistQuietly() {
        try {
            JSONObject o = new JSONObject();
            o.put("enabled", config.enabled);
            o.put("strategy", config.strategy.name());
            o.put("fn_id", config.fnId);
            o.put("lan_address", config.lanAddress);
            o.put("public_address", config.publicAddress);
            o.put("server_fingerprint", config.serverFingerprint);
            o.put("auto_login", config.autoLogin);
            o.put("auto_reconnect", config.autoReconnect);
            o.put("prefer_lan", config.preferLan);
            o.put("token", fnosToken);
            o.put("long_token", longToken);
            o.put("secret", secretB64);
            o.put("access_code_sess", accessCodeSession);
            store.saveSessionJson(o.toString());
        } catch (Exception ignored) { }
    }
}
