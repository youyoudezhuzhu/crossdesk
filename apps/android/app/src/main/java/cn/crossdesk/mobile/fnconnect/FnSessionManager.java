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
 * Android FN Connect session & NAS server manager (v0.2.0):
 *  - Performs real FN Connect login (/websocket?type=main RSA+AES, Access Code, 2FA TOTP)
 *    and passwordless longToken session recovery.
 *  - Treats the user's Feiniu NAS (crossdeskfnos FPK) as a complete private CrossDesk server
 *    reachable from ANY network (4G/5G/external Wi-Fi) via https://<fn_id>.fnos.net/app/crossdesk.
 *  - Automatically manages the in-process loopback TURN-TCP<->WSS tunnel (127.0.0.1:13478)
 *    so MiniRTC falls back seamlessly to NAS TURN relay when P2P hole-punching fails.
 */
public final class FnSessionManager {
    private final FnCredentialStore store;
    private final FnTurnTunnelServer turnTunnel = new FnTurnTunnelServer();
    private final ExecutorService io = Executors.newSingleThreadExecutor(r -> new Thread(r, "CrossDesk-FnAuth"));
    private volatile FnConnectConfig config = new FnConnectConfig();
    private volatile String username = "";
    private volatile String deviceId = "";
    private volatile String fnosToken = "";
    private volatile String longToken = "";
    private volatile String secretB64 = "";
    private volatile String accessCodeSession = "";

    public FnSessionManager(Context context) {
        this.store = new FnCredentialStore(context);
        restoreFromKeystore();
        syncTurnTunnel();
    }

    // Reads just the persisted strategy without constructing a manager (no tunnel side effects).
    // Used by NativeSession to derive the native ICE turn mode before peers are created.
    // A disabled feature must not keep forcing a relay from a stale strategy,
    // matching the desktop IsFnConnectActive guard.
    public static FnConnectConfig.ConnectionStrategy loadStrategy(Context context) {
        try {
            JSONObject o = new JSONObject(new FnCredentialStore(context).loadSessionJson());
            if (!o.optBoolean("enabled", false)
                    || "UPSTREAM_ORIGINAL".equals(o.optString("strategy", "AUTO"))) {
                return FnConnectConfig.ConnectionStrategy.AUTO;
            }
            return FnConnectConfig.ConnectionStrategy.valueOf(o.optString("strategy", "AUTO"));
        } catch (Exception e) {
            return FnConnectConfig.ConnectionStrategy.AUTO;
        }
    }

    public FnConnectConfig getConfig() { return config; }
    public String getUsername() { return username; }
    public boolean hasSession() { return fnosToken != null && !fnosToken.isEmpty(); }

    public boolean isActiveForSignaling() {
        return config.isActive() && !config.fnId.isEmpty() && hasSession();
    }

    public String signalingServerUrl() {
        if (!isActiveForSignaling()) return "";
        return "https://" + FnAuthClient.fnHost(config.fnId) + "/app/crossdeskfnos/signal/ws";
    }

    public int signalingServerPort() {
        return 443;
    }

    public void updateConfig(FnConnectConfig next) {
        this.config = next;
        persistQuietly();
        syncTurnTunnel();
    }

    public void syncTurnTunnel() {
        if (isActiveForSignaling()
                && config.strategy != FnConnectConfig.ConnectionStrategy.DIRECT_ONLY
                && config.strategy != FnConnectConfig.ConnectionStrategy.NATIVE_TURN) {
            turnTunnel.start(FnAuthClient.fnHost(config.fnId), () -> gatewayCookieHeader(true));
        } else {
            turnTunnel.stop();
        }
    }

    public void setSessionTokens(String token, String longTok, String secret, String accessCodeSess) {
        this.fnosToken = token == null ? "" : token;
        this.longToken = longTok == null ? "" : longTok;
        this.secretB64 = secret == null ? "" : secret;
        this.accessCodeSession = accessCodeSess == null ? "" : accessCodeSess;
        persistQuietly();
        syncTurnTunnel();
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
     * Logs into FN Connect with NAS local account credentials (never stores plaintext password),
     * verifies the CrossDesk for fnOS server identity via Unified Gateway, and activates
     * direct WSS signaling + local TURN-over-WSS relay tunnel.
     */
    public void loginAndBind(FnConnectConfig nextCfg, String user, String password,
                             String accessCode, String totpCode,
                             BiConsumer<FnConnectConfig.DiagnosticCode, String> callback) {
        io.execute(() -> {
            FnAuthClient.AuthResult res = FnAuthClient.login(
                    nextCfg.fnId, user, password, accessCode, totpCode, deviceId);
            if (!res.ok) {
                callback.accept(res.code, res.message);
                return;
            }
            this.config = nextCfg;
            this.username = user == null ? "" : user.trim();
            this.deviceId = res.deviceId;
            this.fnosToken = res.token;
            this.longToken = res.longToken;
            this.secretB64 = res.secretB64;
            this.accessCodeSession = res.accessCodeSess;
            persistQuietly();
            syncTurnTunnel();

            // Verify CrossDesk for fnOS app is running behind Unified Gateway & pin fingerprint
            String fnBase = "https://" + FnAuthClient.fnHost(nextCfg.fnId);
            ProbeResult probe = probeIdentity(fnBase + "/app/crossdeskfnos/api/identity", true, nextCfg.serverFingerprint);
            if (probe.code == FnConnectConfig.DiagnosticCode.OK) {
                callback.accept(FnConnectConfig.DiagnosticCode.OK,
                        "已登录飞牛 NAS 并连通 CrossDesk 服务端（指纹：" + config.serverFingerprint + "）");
            } else {
                callback.accept(probe.code, "飞牛账号已登录，但 CrossDesk 服务端检查异常：" + probe.detail);
            }
        });
    }

    /**
     * Checks connectivity & server identity; automatically refreshes expired fnos-token via longToken.
     */
    public void verifyBeforeConnect(BiConsumer<FnConnectConfig.DiagnosticCode, String> callback) {
        io.execute(() -> {
            FnConnectConfig cfg = this.config;
            if (!cfg.isActive()) {
                callback.accept(FnConnectConfig.DiagnosticCode.OK, "UPSTREAM_ORIGINAL");
                return;
            }
            if (cfg.fnId.isEmpty()) {
                callback.accept(FnConnectConfig.DiagnosticCode.NAS_OFFLINE, "未配置飞牛 FN ID");
                return;
            }
            String fnBase = "https://" + FnAuthClient.fnHost(cfg.fnId);
            ProbeResult fn = probeIdentity(fnBase + "/app/crossdeskfnos/api/identity", true, cfg.serverFingerprint);
            if (fn.code == FnConnectConfig.DiagnosticCode.FN_LOGIN_EXPIRED
                    && cfg.autoLogin && !longToken.isEmpty() && !secretB64.isEmpty()) {
                FnAuthClient.AuthResult refreshed = FnAuthClient.refreshWithLongToken(
                        cfg.fnId, longToken, secretB64, accessCodeSession, deviceId);
                if (refreshed.ok) {
                    this.fnosToken = refreshed.token;
                    this.longToken = refreshed.longToken;
                    persistQuietly();
                    syncTurnTunnel();
                    fn = probeIdentity(fnBase + "/app/crossdeskfnos/api/identity", true, cfg.serverFingerprint);
                    if (fn.code == FnConnectConfig.DiagnosticCode.OK) {
                        callback.accept(FnConnectConfig.DiagnosticCode.OK, "FN_CONNECT_REFRESHED");
                        return;
                    }
                }
            }
            callback.accept(fn.code, fn.code == FnConnectConfig.DiagnosticCode.OK ? "FN_CONNECT" : fn.detail);
        });
    }

    public void revokeAndUnbind() {
        turnTunnel.stop();
        username = "";
        fnosToken = "";
        longToken = "";
        secretB64 = "";
        accessCodeSession = "";
        config.enabled = false;
        config.serverFingerprint = "";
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
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(5000);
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
                return new ProbeResult(FnConnectConfig.DiagnosticCode.NAS_OFFLINE, "NAS 上尚未启动 CrossDesk 服务端 FPK");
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
            this.username = o.optString("username", "");
            this.deviceId = o.optString("device_id", "");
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
            o.put("username", username);
            o.put("device_id", deviceId);
            o.put("token", fnosToken);
            o.put("long_token", longToken);
            o.put("secret", secretB64);
            o.put("access_code_sess", accessCodeSession);
            store.saveSessionJson(o.toString());
        } catch (Exception ignored) { }
    }
}
