package cn.crossdesk.mobile.fnconnect;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Supplier;

/**
 * Lightweight loopback TURN-over-TCP to FN-Connect-WSS tunnel on 127.0.0.1:13478.
 *
 * When two off-LAN peers (e.g. remote Windows PC + 4G Android phone) fail direct P2P hole-punching,
 * MiniRTC's libnice connects to turn:127.0.0.1:13478?transport=tcp (advertised by the NAS server).
 * This tunnel forwards the TURN-TCP byte stream bidirectionally over an authenticated
 * wss://<fn_id>.fnos.net/app/crossdesk/turn/ws connection with strict TLS verification.
 */
public final class FnTurnTunnelServer {
    public static final int LOCAL_TURN_PORT = 13478;

    private volatile ServerSocket serverSocket;
    private volatile boolean running;
    private volatile String targetHost = "";
    private volatile Supplier<String> cookieSupplier;
    private final ExecutorService workers = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "CrossDesk-FnTurn");
        t.setDaemon(true);
        return t;
    });

    public synchronized void start(String fnHost, Supplier<String> cookieSupplier) {
        this.targetHost = fnHost;
        this.cookieSupplier = cookieSupplier;
        if (running && serverSocket != null && !serverSocket.isClosed()) {
            return;
        }
        try {
            ServerSocket ss = new ServerSocket(LOCAL_TURN_PORT, 16, InetAddress.getLoopbackAddress());
            this.serverSocket = ss;
            this.running = true;
            workers.execute(() -> acceptLoop(ss));
        } catch (IOException ignored) {
            // Port may already be bound by an active tunnel instance in this process
        }
    }

    public synchronized void stop() {
        running = false;
        ServerSocket ss = this.serverSocket;
        this.serverSocket = null;
        if (ss != null) {
            try { ss.close(); } catch (IOException ignored) { }
        }
    }

    private void acceptLoop(ServerSocket ss) {
        while (running && !ss.isClosed()) {
            try {
                Socket local = ss.accept();
                local.setTcpNoDelay(true);
                workers.execute(() -> bridgeConnection(local));
            } catch (IOException e) {
                if (!running) break;
            }
        }
    }

    private void bridgeConnection(Socket local) {
        String host = this.targetHost;
        Supplier<String> cs = this.cookieSupplier;
        String cookie = cs == null ? "mode=relay" : cs.get();
        if (host == null || host.isEmpty()) {
            closeQuietly(local);
            return;
        }
        FnWebSocketClient ws = null;
        try {
            ws = FnWebSocketClient.dial(host, 443, "/app/crossdeskfnos/turn/ws", cookie, 10000, 0);
            final FnWebSocketClient upstream = ws;
            final OutputStream localOut = local.getOutputStream();

            // Upstream WSS -> Local TURN-TCP
            Thread down = new Thread(() -> {
                try {
                    while (!local.isClosed()) {
                        FnWebSocketClient.Frame frame = upstream.readFrame();
                        if (frame.opcode == FnWebSocketClient.OP_BINARY && frame.payload.length > 0) {
                            localOut.write(frame.payload);
                            localOut.flush();
                        }
                    }
                } catch (IOException ignored) {
                } finally {
                    closeQuietly(local);
                }
            }, "CrossDesk-FnTurn-Down");
            down.setDaemon(true);
            down.start();

            // Local TURN-TCP -> Upstream WSS
            InputStream localIn = local.getInputStream();
            byte[] buf = new byte[16384];
            int n;
            while ((n = localIn.read(buf)) > 0) {
                upstream.sendBinary(buf, 0, n);
            }
        } catch (IOException ignored) {
        } finally {
            if (ws != null) ws.close();
            closeQuietly(local);
        }
    }

    private static void closeQuietly(Socket s) {
        try { s.close(); } catch (Exception ignored) { }
    }
}
