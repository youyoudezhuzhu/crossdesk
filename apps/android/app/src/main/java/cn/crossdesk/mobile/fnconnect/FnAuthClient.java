package cn.crossdesk.mobile.fnconnect;

import android.util.Base64;
import org.json.JSONObject;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.X509EncodedKeySpec;
import java.util.List;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Complete FN Connect authentication client for Android (pure JDK + org.json):
 *  - Access Code verification (/access-code/verify -> os-access-code cookie)
 *  - /websocket?type=main RSA-PKCS1v15 + AES-256-CBC user.login + 2FA user.2fa.loginVerify
 *  - Passwordless HMAC-SHA256 user.tokenLogin session recovery using persisted longToken + secret
 *
 * Security: strict TLS verification; never stores plaintext user passwords.
 */
public final class FnAuthClient {
    private static final String BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    private static final SecureRandom RNG = new SecureRandom();

    public static final class AuthResult {
        public final boolean ok;
        public final FnConnectConfig.DiagnosticCode code;
        public final String message;
        public final String token;
        public final String longToken;
        public final String secretB64;
        public final String accessCodeSess;
        public final String deviceId;

        AuthResult(boolean ok, FnConnectConfig.DiagnosticCode code, String message,
                   String token, String longToken, String secretB64,
                   String accessCodeSess, String deviceId) {
            this.ok = ok;
            this.code = code;
            this.message = message;
            this.token = token;
            this.longToken = longToken;
            this.secretB64 = secretB64;
            this.accessCodeSess = accessCodeSess;
            this.deviceId = deviceId;
        }
    }

    private FnAuthClient() { }

    public static String fnHost(String fnId) {
        String clean = fnId == null ? "" : fnId.trim().toLowerCase();
        if (clean.startsWith("https://")) clean = clean.substring(8);
        if (clean.startsWith("http://")) clean = clean.substring(7);
        int slash = clean.indexOf('/');
        if (slash > 0) clean = clean.substring(0, slash);
        if (clean.contains(".")) return clean;
        return clean + ".fnos.net";
    }

    public static AuthResult login(String fnId, String username, String password,
                                   String accessCode, String totpCode, String existingDeviceId) {
        if (fnId == null || fnId.trim().isEmpty() || username == null || username.trim().isEmpty()
                || password == null || password.isEmpty()) {
            return fail(FnConnectConfig.DiagnosticCode.REMOTE_AUTH_FAILED, "请填写 FN ID、NAS 用户名和密码");
        }
        String host = fnHost(fnId);
        String deviceId = (existingDeviceId != null && !existingDeviceId.isEmpty())
                ? existingDeviceId : ("cd-and-" + randomHex(8));
        String accessCodeSess = "";
        if (accessCode != null && !accessCode.trim().isEmpty()) {
            try {
                accessCodeSess = verifyAccessCode(host, accessCode.trim());
            } catch (Exception e) {
                return fail(FnConnectConfig.DiagnosticCode.REAUTH_REQUIRED,
                        "飞牛访问码验证失败: " + FnConnectConfig.redactSensitive(e.getMessage()));
            }
        }

        String cookie = "mode=relay" + (accessCodeSess.isEmpty() ? "" : "; os-access-code=" + accessCodeSess);
        try (FnWebSocketClient ws = FnWebSocketClient.dial(host, 443, "/websocket?type=main", cookie, 10000, 15000)) {
            // 1. Fetch RSA public key + si
            JSONObject rsaReq = new JSONObject();
            String rsaReqId = randomHex(12);
            rsaReq.put("req", "util.crypto.getRSAPub");
            rsaReq.put("reqid", rsaReqId);
            JSONObject rsaResp = rpc(ws, rsaReq.toString(), rsaReqId);
            String pubPem = rsaResp.optString("pub", "");
            String si = rsaResp.optString("si", "");
            if (pubPem.isEmpty()) {
                return fail(FnConnectConfig.DiagnosticCode.FN_CONNECT_UNAVAILABLE, "NAS 未返回 RSA 公钥");
            }
            if (si.isEmpty()) {
                si = fetchSI(ws);
            }

            // 2. Encrypt user.login with random 32B AES-256 key + 16B IV
            byte[] aesKey = randomBase62(32);
            byte[] iv = new byte[16];
            RNG.nextBytes(iv);

            JSONObject inner = new JSONObject();
            inner.put("req", "user.login");
            inner.put("reqid", randomHex(12));
            inner.put("user", username.trim());
            inner.put("password", password);
            inner.put("stay", 1);
            inner.put("deviceName", "CrossDesk-Android");
            inner.put("deviceType", "Browser");
            inner.put("did", deviceId);
            inner.put("si", si);

            byte[] aesCipher = aesCbcEncrypt(aesKey, iv, inner.toString().getBytes(StandardCharsets.UTF_8));
            byte[] rsaCipher = rsaEncryptPkcs1(pubPem, aesKey);

            JSONObject wrapper = new JSONObject();
            wrapper.put("req", "encrypted");
            wrapper.put("iv", Base64.encodeToString(iv, Base64.NO_WRAP));
            wrapper.put("rsa", Base64.encodeToString(rsaCipher, Base64.NO_WRAP));
            wrapper.put("aes", Base64.encodeToString(aesCipher, Base64.NO_WRAP));

            JSONObject resp = rpc(ws, wrapper.toString(), "");

            // 3. Handle 2FA TOTP challenge if returned by fnOS
            String accessToken = resp.optString("accessToken", "");
            String token = resp.optString("token", "");
            boolean encryptedSecret = true;
            if (token.isEmpty() && !accessToken.isEmpty()) {
                if (totpCode == null || totpCode.trim().isEmpty()) {
                    return fail(FnConnectConfig.DiagnosticCode.REAUTH_REQUIRED,
                            "该账号已开启二次验证，请在上方填入 6 位动态验证码后重试");
                }
                if (si.isEmpty()) si = fetchSI(ws);
                String tfaReqId = randomHex(12);
                JSONObject tfaReq = new JSONObject();
                tfaReq.put("req", "user.2fa.loginVerify");
                tfaReq.put("reqid", tfaReqId);
                tfaReq.put("accessToken", accessToken);
                tfaReq.put("code", totpCode.trim());
                tfaReq.put("isTrustedDevice", true);
                tfaReq.put("stay", 1);
                tfaReq.put("deviceName", "CrossDesk-Android");
                tfaReq.put("deviceType", "Browser");
                tfaReq.put("did", deviceId);
                tfaReq.put("si", si);
                resp = rpc(ws, tfaReq.toString(), tfaReqId);
                token = resp.optString("token", "");
                encryptedSecret = false;
            }

            if (!isSucc(resp) || token.isEmpty()) {
                int errno = resp.optInt("errno", -1);
                String msg = resp.optString("msg", "用户名、密码或验证码错误");
                return fail(FnConnectConfig.DiagnosticCode.REMOTE_AUTH_FAILED,
                        "飞牛登录被拒绝 (errno=" + errno + "): " + FnConnectConfig.redactSensitive(msg));
            }

            String rawSecret = resp.optString("secret", "");
            String secretB64 = rawSecret;
            if (encryptedSecret && !rawSecret.isEmpty()) {
                try {
                    byte[] dec = aesCbcDecrypt(aesKey, iv, Base64.decode(rawSecret, Base64.DEFAULT));
                    String decStr = new String(dec, StandardCharsets.UTF_8).trim();
                    if (!decStr.isEmpty()) secretB64 = decStr;
                } catch (Exception ignored) { }
            }
            String longToken = resp.optString("longToken", "");
            return new AuthResult(true, FnConnectConfig.DiagnosticCode.OK, "飞牛登录成功",
                    token, longToken, secretB64, accessCodeSess, deviceId);
        } catch (IOException e) {
            if ("ACCESS_CODE_REQUIRED".equals(e.getMessage())) {
                return fail(FnConnectConfig.DiagnosticCode.REAUTH_REQUIRED,
                        "飞牛远程已开启访问码保护，请填写访问码后重试");
            }
            return fail(FnConnectConfig.DiagnosticCode.FN_CONNECT_UNAVAILABLE,
                    "连接飞牛网关失败: " + FnConnectConfig.redactSensitive(e.getMessage()));
        } catch (Exception e) {
            return fail(FnConnectConfig.DiagnosticCode.FN_CONNECT_UNAVAILABLE,
                    "登录异常: " + FnConnectConfig.redactSensitive(e.getMessage()));
        }
    }

    public static AuthResult refreshWithLongToken(String fnId, String longToken, String secretB64,
                                                  String accessCodeSess, String deviceId) {
        if (fnId == null || fnId.isEmpty() || longToken == null || longToken.isEmpty()
                || secretB64 == null || secretB64.isEmpty()) {
            return fail(FnConnectConfig.DiagnosticCode.FN_LOGIN_EXPIRED, "缺少自动续期凭据，请重新登录飞牛");
        }
        String host = fnHost(fnId);
        String cookie = "mode=relay" + (accessCodeSess == null || accessCodeSess.isEmpty()
                ? "" : "; os-access-code=" + accessCodeSess);
        try (FnWebSocketClient ws = FnWebSocketClient.dial(host, 443, "/websocket?type=main", cookie, 8000, 12000)) {
            String si = fetchSI(ws);
            String reqId = randomHex(12);
            JSONObject payload = new JSONObject();
            payload.put("req", "user.tokenLogin");
            payload.put("reqid", reqId);
            payload.put("token", longToken);
            payload.put("si", si);
            payload.put("deviceType", "Browser");
            payload.put("deviceName", "CrossDesk-Android");
            payload.put("did", deviceId == null ? "" : deviceId);

            String signed = signRpcMessage(secretB64, payload.toString());
            JSONObject resp = rpc(ws, signed, reqId);
            String newToken = resp.optString("token", "");
            if (!isSucc(resp) || newToken.isEmpty()) {
                return fail(FnConnectConfig.DiagnosticCode.FN_LOGIN_EXPIRED, "飞牛长期凭据已失效，请重新登录");
            }
            String nextLong = resp.optString("longToken", longToken);
            if (nextLong.isEmpty()) nextLong = longToken;
            return new AuthResult(true, FnConnectConfig.DiagnosticCode.OK, "飞牛登录态已自动刷新",
                    newToken, nextLong, secretB64, accessCodeSess == null ? "" : accessCodeSess, deviceId);
        } catch (Exception e) {
            return fail(FnConnectConfig.DiagnosticCode.FN_CONNECT_UNAVAILABLE,
                    "刷新登录态失败: " + FnConnectConfig.redactSensitive(e.getMessage()));
        }
    }

    private static String verifyAccessCode(String host, String accessCode) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL("https://" + host + "/access-code/verify").openConnection();
        conn.setConnectTimeout(8000);
        conn.setReadTimeout(8000);
        conn.setRequestMethod("POST");
        conn.setDoOutput(true);
        conn.setRequestProperty("Content-Type", "application/json");
        conn.setRequestProperty("Cookie", "mode=relay");
        byte[] body = new JSONObject().put("code", accessCode).toString().getBytes(StandardCharsets.UTF_8);
        try (OutputStream os = conn.getOutputStream()) {
            os.write(body);
        }
        int status = conn.getResponseCode();
        String extracted = "";
        for (Map.Entry<String, List<String>> e : conn.getHeaderFields().entrySet()) {
            if (e.getKey() != null && e.getKey().equalsIgnoreCase("Set-Cookie")) {
                for (String c : e.getValue()) {
                    for (String part : c.split(";")) {
                        String p = part.trim();
                        if (p.startsWith("os-access-code=")) {
                            extracted = p.substring("os-access-code=".length());
                        }
                    }
                }
            }
        }
        try (BufferedReader br = new BufferedReader(new InputStreamReader(
                status >= 400 ? conn.getErrorStream() : conn.getInputStream(), StandardCharsets.UTF_8))) {
            while (br != null && br.readLine() != null) { /* drain */ }
        } catch (Exception ignored) { }
        conn.disconnect();
        if (status >= 400 || extracted.isEmpty()) {
            throw new IOException("HTTP " + status);
        }
        return extracted;
    }

    private static String fetchSI(FnWebSocketClient ws) throws Exception {
        String reqId = randomHex(12);
        JSONObject req = new JSONObject().put("req", "util.getSI").put("reqid", reqId);
        JSONObject resp = rpc(ws, req.toString(), reqId);
        String si = resp.optString("si", "");
        if (si.isEmpty()) throw new IOException("util.getSI returned empty si");
        return si;
    }

    private static JSONObject rpc(FnWebSocketClient ws, String text, String expectedReqId) throws Exception {
        ws.sendText(text);
        for (int i = 0; i < 16; i++) {
            FnWebSocketClient.Frame f = ws.readFrame();
            if (f.opcode != FnWebSocketClient.OP_TEXT) continue;
            String raw = new String(f.payload, StandardCharsets.UTF_8).trim();
            int brace = raw.indexOf('{');
            if (brace < 0) continue;
            JSONObject obj = new JSONObject(raw.substring(brace));
            if (expectedReqId != null && !expectedReqId.isEmpty()) {
                String rid = obj.optString("reqid", "");
                if (!rid.isEmpty() && !rid.equals(expectedReqId)) continue;
            }
            return obj;
        }
        throw new IOException("Timed out waiting for fnOS RPC reply");
    }

    private static boolean isSucc(JSONObject obj) {
        String r = obj.optString("result", "");
        return "succ".equalsIgnoreCase(r) || "ok".equalsIgnoreCase(r) || obj.optBoolean("succ", false);
    }

    private static String signRpcMessage(String secretB64, String jsonBody) throws Exception {
        byte[] key = Base64.decode(secretB64, Base64.DEFAULT);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        byte[] sig = mac.doFinal(jsonBody.getBytes(StandardCharsets.UTF_8));
        return Base64.encodeToString(sig, Base64.NO_WRAP) + jsonBody;
    }

    private static byte[] aesCbcEncrypt(byte[] key, byte[] iv, byte[] plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        return c.doFinal(plain);
    }

    private static byte[] aesCbcDecrypt(byte[] key, byte[] iv, byte[] ct) throws Exception {
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        return c.doFinal(ct);
    }

    private static byte[] rsaEncryptPkcs1(String pem, byte[] plain) throws Exception {
        String clean = pem.replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] der = Base64.decode(clean, Base64.DEFAULT);
        PublicKey pk = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
        Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        c.init(Cipher.ENCRYPT_MODE, pk);
        return c.doFinal(plain);
    }

    private static byte[] randomBase62(int n) {
        byte[] out = new byte[n];
        for (int i = 0; i < n; i++) {
            out[i] = (byte) BASE62.charAt(RNG.nextInt(BASE62.length()));
        }
        return out;
    }

    private static String randomHex(int bytes) {
        byte[] b = new byte[bytes];
        RNG.nextBytes(b);
        StringBuilder sb = new StringBuilder(bytes * 2);
        for (byte v : b) sb.append(String.format("%02x", v & 0xFF));
        return sb.toString();
    }

    private static AuthResult fail(FnConnectConfig.DiagnosticCode code, String msg) {
        return new AuthResult(false, code, msg, "", "", "", "", "");
    }
}
