package cn.crossdesk.mobile.fnconnect;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Locale;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Minimal RFC 6455 TLS WebSocket client using pure JDK SSLSocket with strict system CA
 * and hostname verification (zero extra Gradle dependencies).
 */
final class FnWebSocketClient implements Closeable {
    static final int OP_TEXT = 0x1;
    static final int OP_BINARY = 0x2;
    static final int OP_CLOSE = 0x8;
    static final int OP_PING = 0x9;
    static final int OP_PONG = 0xA;

    static final class Frame {
        final int opcode;
        final byte[] payload;
        Frame(int opcode, byte[] payload) {
            this.opcode = opcode;
            this.payload = payload;
        }
    }

    private final Socket socket;
    private final DataInputStream in;
    private final OutputStream out;
    private final SecureRandom rng = new SecureRandom();
    private final Object writeLock = new Object();

    private FnWebSocketClient(Socket socket, DataInputStream in, OutputStream out) {
        this.socket = socket;
        this.in = in;
        this.out = out;
    }

    static FnWebSocketClient dial(String host, int port, String pathAndQuery, String cookieHeader,
                                  int connectTimeoutMs, int readTimeoutMs) throws IOException {
        SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
        SSLSocket ssl = (SSLSocket) factory.createSocket();
        try {
            ssl.connect(new InetSocketAddress(host, port), connectTimeoutMs);
            ssl.setSoTimeout(readTimeoutMs);
            ssl.setTcpNoDelay(true);
            ssl.startHandshake();
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, ssl.getSession())) {
                throw new IOException("TLS hostname verification failed for " + host);
            }

            byte[] nonce = new byte[16];
            new SecureRandom().nextBytes(nonce);
            String wsKey = Base64.getEncoder().encodeToString(nonce);

            StringBuilder req = new StringBuilder();
            req.append("GET ").append(pathAndQuery).append(" HTTP/1.1\r\n");
            req.append("Host: ").append(port == 443 ? host : host + ":" + port).append("\r\n");
            req.append("Upgrade: websocket\r\n");
            req.append("Connection: Upgrade\r\n");
            req.append("Sec-WebSocket-Key: ").append(wsKey).append("\r\n");
            req.append("Sec-WebSocket-Version: 13\r\n");
            req.append("Origin: https://").append(host).append("\r\n");
            if (cookieHeader != null && !cookieHeader.isEmpty()) {
                String clean = cookieHeader.replace("\r", "").replace("\n", "");
                req.append("Cookie: ").append(clean).append("\r\n");
            }
            req.append("\r\n");

            OutputStream out = ssl.getOutputStream();
            out.write(req.toString().getBytes(StandardCharsets.ISO_8859_1));
            out.flush();

            DataInputStream in = new DataInputStream(new BufferedInputStream(ssl.getInputStream(), 16384));
            String statusLine = readHeaderLine(in);
            if (statusLine == null || !statusLine.contains(" 101 ")) {
                StringBuilder hdrs = new StringBuilder();
                String h;
                while ((h = readHeaderLine(in)) != null && !h.isEmpty()) {
                    hdrs.append(h).append('\n');
                }
                if (hdrs.toString().toLowerCase(Locale.ROOT).contains("x-trim-safe-code-challenge: 1")) {
                    throw new IOException("ACCESS_CODE_REQUIRED");
                }
                throw new IOException("WebSocket upgrade rejected: " + statusLine);
            }
            String line;
            while ((line = readHeaderLine(in)) != null && !line.isEmpty()) {
                // Drain remaining HTTP 101 headers
            }
            return new FnWebSocketClient(ssl, in, out);
        } catch (IOException e) {
            try { ssl.close(); } catch (IOException ignored) { }
            throw e;
        }
    }

    void sendText(String text) throws IOException {
        sendFrame(OP_TEXT, text.getBytes(StandardCharsets.UTF_8));
    }

    void sendBinary(byte[] data, int offset, int length) throws IOException {
        byte[] copy = new byte[length];
        System.arraycopy(data, offset, copy, 0, length);
        sendFrame(OP_BINARY, copy);
    }

    void sendFrame(int opcode, byte[] payload) throws IOException {
        int len = payload == null ? 0 : payload.length;
        byte[] mask = new byte[4];
        rng.nextBytes(mask);
        ByteArrayOutputStream buf = new ByteArrayOutputStream(len + 14);
        buf.write(0x80 | (opcode & 0x0F));
        if (len < 126) {
            buf.write(0x80 | len);
        } else if (len <= 0xFFFF) {
            buf.write(0x80 | 126);
            buf.write((len >>> 8) & 0xFF);
            buf.write(len & 0xFF);
        } else {
            buf.write(0x80 | 127);
            for (int i = 7; i >= 0; i--) {
                buf.write((int) (((long) len >>> (i * 8)) & 0xFF));
            }
        }
        buf.write(mask);
        for (int i = 0; i < len; i++) {
            buf.write(payload[i] ^ mask[i & 3]);
        }
        synchronized (writeLock) {
            out.write(buf.toByteArray());
            out.flush();
        }
    }

    Frame readFrame() throws IOException {
        ByteArrayOutputStream fragBuf = null;
        int fragOpcode = 0;
        while (true) {
            int b0 = in.readUnsignedByte();
            int b1 = in.readUnsignedByte();
            boolean fin = (b0 & 0x80) != 0;
            int op = b0 & 0x0F;
            boolean masked = (b1 & 0x80) != 0;
            long len = b1 & 0x7F;
            if (len == 126) {
                len = in.readUnsignedShort();
            } else if (len == 127) {
                len = in.readLong();
            }
            if (len < 0 || len > 4 * 1024 * 1024) {
                throw new IOException("WebSocket frame too large: " + len);
            }
            byte[] mask = null;
            if (masked) {
                mask = new byte[4];
                in.readFully(mask);
            }
            byte[] data = new byte[(int) len];
            in.readFully(data);
            if (masked) {
                for (int i = 0; i < data.length; i++) {
                    data[i] ^= mask[i & 3];
                }
            }
            if (op == OP_PING) {
                sendFrame(OP_PONG, data);
                continue;
            }
            if (op == OP_PONG) {
                continue;
            }
            if (op == OP_CLOSE) {
                throw new IOException("WebSocket closed by peer");
            }
            if (op != 0) {
                if (fin) {
                    return new Frame(op, data);
                }
                fragOpcode = op;
                fragBuf = new ByteArrayOutputStream();
                fragBuf.write(data);
            } else if (fragBuf != null) {
                fragBuf.write(data);
                if (fin) {
                    return new Frame(fragOpcode, fragBuf.toByteArray());
                }
            }
        }
    }

    @Override
    public void close() {
        try { sendFrame(OP_CLOSE, new byte[0]); } catch (Exception ignored) { }
        try { socket.close(); } catch (Exception ignored) { }
    }

    private static String readHeaderLine(DataInputStream in) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        int prev = -1;
        while (true) {
            int b = in.read();
            if (b == -1) return line.size() == 0 ? null : line.toString(StandardCharsets.ISO_8859_1.name());
            if (b == '\n') {
                byte[] arr = line.toByteArray();
                int end = arr.length;
                if (end > 0 && arr[end - 1] == '\r') end--;
                return new String(arr, 0, end, StandardCharsets.ISO_8859_1);
            }
            line.write(b);
            if (line.size() > 16384) throw new IOException("HTTP header line too long");
            prev = b;
            if (prev == -2) break;
        }
        return "";
    }
}
