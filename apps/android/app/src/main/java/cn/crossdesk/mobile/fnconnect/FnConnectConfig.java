package cn.crossdesk.mobile.fnconnect;

import java.util.Locale;

/**
 * CrossDesk x FN Connect Android configuration, strategy selection (Section 5.1),
 * granular diagnostic error states (Section 9.3), and toolbar telemetry formatting (Section 5.2).
 */
public final class FnConnectConfig {
    public enum ConnectionStrategy {
        AUTO,              // LAN -> Public -> P2P -> FN Connect Relay -> Native TURN
        DIRECT_ONLY,       // Forbid all media relays
        FN_CONNECT_RELAY,  // Explicit FN Connect relay
        NATIVE_TURN,       // Upstream TURN relay
        UPSTREAM_ORIGINAL  // Completely disable FN Connect
    }

    public enum DiagnosticCode {
        OK("连接正常"),
        NAS_OFFLINE("飞牛 NAS 离线或 CrossDesk 服务端未运行"),
        FN_CONNECT_UNAVAILABLE("FN Connect 通道暂不可用"),
        FN_LOGIN_EXPIRED("飞牛登录态已过期，正在尝试自动恢复"),
        REAUTH_REQUIRED("需要重新登录或完成访问码/2FA 授权"),
        PEER_OFFLINE("目标被控设备离线"),
        P2P_FAILED("P2P 穿透失败"),
        TURN_UNAVAILABLE("原生 TURN 服务不可用"),
        RELAY_BANDWIDTH_LIMITED("中继带宽受限或达到并发上限"),
        SERVER_VERSION_INCOMPATIBLE("服务端版本不兼容"),
        REMOTE_AUTH_FAILED("远程桌面密码错误或服务器身份指纹不匹配");

        public final String zhMessage;
        DiagnosticCode(String zhMessage) { this.zhMessage = zhMessage; }
    }

    public boolean enabled = false;
    public ConnectionStrategy strategy = ConnectionStrategy.AUTO;
    public String fnId = "";
    public String lanAddress = "";
    public String publicAddress = "";
    public String serverFingerprint = "";
    public boolean autoLogin = true;
    public boolean autoReconnect = true;
    public boolean preferLan = true;

    public boolean isActive() {
        return enabled && strategy != ConnectionStrategy.UPSTREAM_ORIGINAL
                && (!fnId.isEmpty() || !lanAddress.isEmpty());
    }

    public static String formatToolbarStatus(
            String signalingPath,
            String mediaPath,
            boolean isRelayed,
            double rttMs,
            double bitrateKbps,
            double fps,
            String resolution,
            long sessionBytesEstimate) {
        String relayLabel = isRelayed ? "中继" : "直连";
        double mb = sessionBytesEstimate / (1024.0 * 1024.0);
        return String.format(
                Locale.CHINA,
                "信令:%s · 媒体:%s(%s) · %.0fms · %.0fkbps · %.0ffps · %s · 流量(估算):%.2fMB",
                signalingPath, mediaPath, relayLabel, rttMs, bitrateKbps, fps, resolution, mb);
    }

    public static String redactSensitive(String raw) {
        if (raw == null) return "";
        String[] markers = {"fnos-token=", "os-access-code=", "longToken", "Bearer ", "password="};
        String out = raw;
        for (String m : markers) {
            int idx = out.indexOf(m);
            if (idx >= 0) out = out.substring(0, idx + m.length()) + "[REDACTED]";
        }
        return out;
    }
}
