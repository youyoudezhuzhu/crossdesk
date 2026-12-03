package adapters_test

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	fc "github.com/crossdesk-fnconnect/network-adapters/fn-connect"
	rt "github.com/crossdesk-fnconnect/network-adapters/relay-transport"
	sm "github.com/crossdesk-fnconnect/network-adapters/session-manager"
)

func TestSessionManagerTransportAndRelayBridge(t *testing.T) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	hmacSecret := []byte("0123456789abcdef0123456789abcdef")

	var expireFirstToken atomic.Bool
	expireFirstToken.Store(true)

	// Mock FN Connect Unified Gateway + /websocket?type=main + /app/crossdesk/{signal,relay}/ws
	fnGateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/websocket":
			conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer conn.Close(websocket.StatusNormalClosure, "done")
			for {
				_, raw, err := conn.Read(r.Context())
				if err != nil {
					return
				}
				var msg map[string]any
				if idx := strings.IndexByte(string(raw), '{'); idx > 0 {
					sig := string(raw[:idx])
					mac := hmac.New(sha256.New, hmacSecret)
					mac.Write(raw[idx:])
					if sig != base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
						_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"result":"fail"}`))
						continue
					}
					_ = json.Unmarshal(raw[idx:], &msg)
				} else {
					_ = json.Unmarshal(raw, &msg)
				}
				switch msg["req"] {
				case "util.crypto.getRSAPub":
					b, _ := json.Marshal(map[string]any{"reqid": msg["reqid"], "pub": pubPEM, "si": "si-1"})
					_ = conn.Write(r.Context(), websocket.MessageText, b)
				case "util.getSI":
					b, _ := json.Marshal(map[string]any{"reqid": msg["reqid"], "si": "si-2"})
					_ = conn.Write(r.Context(), websocket.MessageText, b)
				case "encrypted":
					iv, _ := base64.StdEncoding.DecodeString(msg["iv"].(string))
					rsaCt, _ := base64.StdEncoding.DecodeString(msg["rsa"].(string))
					aesKey, _ := rsa.DecryptPKCS1v15(rand.Reader, priv, rsaCt)
					blk, _ := aes.NewCipher(aesKey)
					pad := aes.BlockSize - len(hmacSecret)%aes.BlockSize
					padded := append(append([]byte{}, hmacSecret...), make([]byte, pad)...)
					for i := len(hmacSecret); i < len(padded); i++ {
						padded[i] = byte(pad)
					}
					encSec := make([]byte, len(padded))
					cipher.NewCBCEncrypter(blk, iv).CryptBlocks(encSec, padded)
					b, _ := json.Marshal(map[string]any{
						"result":    "succ",
						"token":     "tok-v1",
						"longToken": "lt-v1",
						"secret":    base64.StdEncoding.EncodeToString(encSec),
						"uid":       1000,
						"admin":     true,
					})
					_ = conn.Write(r.Context(), websocket.MessageText, b)
				case "user.tokenLogin":
					b, _ := json.Marshal(map[string]any{
						"reqid":     msg["reqid"],
						"result":    "succ",
						"token":     "tok-v2",
						"longToken": "lt-v2",
					})
					_ = conn.Write(r.Context(), websocket.MessageText, b)
				}
			}

		case "/app/crossdesk/api/identity":
			ck := r.Header.Get("Cookie")
			if strings.Contains(ck, "fnos-token=tok-v1") && expireFirstToken.Load() {
				// Simulate fnOS HTTP 200 "invalid token"
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("invalid token"))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":                 true,
				"server_fingerprint": "fp-nas-n150-abc",
				"version":            "0.1.0",
			})

		case "/app/crossdesk/signal/ws":
			if !strings.Contains(r.Header.Get("Cookie"), "fnos-token=tok-v2") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer conn.Close(websocket.StatusNormalClosure, "done")
			for {
				typ, data, err := conn.Read(r.Context())
				if err != nil {
					return
				}
				_ = conn.Write(r.Context(), typ, data)
			}

		case "/app/crossdesk/relay/ws":
			conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer conn.Close(websocket.StatusNormalClosure, "done")
			for {
				typ, data, err := conn.Read(r.Context())
				if err != nil {
					return
				}
				_ = conn.Write(r.Context(), typ, data)
			}
		}
	}))
	defer fnGateway.Close()

	// Mock LAN server with SAME server fingerprint
	lanOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":                 true,
			"server_fingerprint": "fp-nas-n150-abc",
			"version":            "0.1.0",
		})
	}))
	defer lanOK.Close()

	// Mock spoofed LAN server with DIFFERENT server fingerprint
	lanSpoof := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":                 true,
			"server_fingerprint": "fp-spoofed-evil",
			"version":            "0.1.0",
		})
	}))
	defer lanSpoof.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. BindAndLogin + EnsureSession triggers passwordless longToken recovery on HTTP 200 "invalid token"
	store := &sm.FileCredentialStore{Dir: t.TempDir()}
	mgr := sm.NewFnSessionManager(sm.ManagerConfig{Store: store, HTTPClient: fnGateway.Client()})
	_, code, err := mgr.BindAndLogin(ctx, sm.BindRequest{
		FNID:           "mynas",
		GatewayBaseURL: fnGateway.URL,
		LANAddress:     lanOK.URL,
		Username:       "admin",
		Password:       "pw",
		AutoLogin:      true,
		PreferLAN:      true,
	})
	if err != nil || code != sm.DiagOK {
		t.Fatalf("BindAndLogin failed: code=%s err=%v", code, err)
	}

	b, code, err := mgr.EnsureSession(ctx)
	if err != nil || code != sm.DiagOK || b.Token != "tok-v2" {
		t.Fatalf("EnsureSession recovery failed: b=%+v code=%s err=%v", b, code, err)
	}
	if err := mgr.UpdateServerFingerprint("fp-nas-n150-abc"); err != nil {
		t.Fatal(err)
	}

	// 2. TransportManager prefers LAN when reachable and matching server fingerprint
	tm := fc.NewTransportManager(mgr, fnGateway.Client())
	winner, _, code, err := tm.SelectSignalingEndpoint(ctx)
	if err != nil || code != sm.DiagOK || winner.Candidate.Path != fc.SignalLAN {
		t.Fatalf("expected LAN_IP winner, got winner=%+v code=%s err=%v", winner, code, err)
	}

	// UPSTREAM_ORIGINAL completely disables FN Connect
	tm.SetStrategy(fc.StrategyUpstreamOriginal)
	if _, _, _, err := tm.SelectSignalingEndpoint(ctx); err == nil {
		t.Fatal("expected UPSTREAM_ORIGINAL to disable FN Connect endpoint selection")
	}

	// Spoofed LAN fingerprint must be rejected (and fail over to verified FN Connect)
	b2 := mgr.Binding()
	b2.LANAddress = lanSpoof.URL
	_ = store.Save(b2)
	mgr2 := sm.NewFnSessionManager(sm.ManagerConfig{Store: store, HTTPClient: fnGateway.Client()})
	tm2 := fc.NewTransportManager(mgr2, fnGateway.Client())
	winner2, all2, code2, err2 := tm2.SelectSignalingEndpoint(ctx)
	if err2 != nil || code2 != sm.DiagOK || winner2.Candidate.Path != fc.SignalFNConnect {
		t.Fatalf("expected failover to FN_CONNECT when LAN fingerprint mismatched, got winner=%+v all=%+v err=%v", winner2, all2, err2)
	}

	// 3. ReconnectManager anti-storm backoff
	rm := fc.NewReconnectManager()
	d1 := rm.NextDelay(2 * time.Second)
	d2 := rm.NextDelay(2 * time.Second)
	if d2 < 2*time.Second {
		t.Fatalf("expected backoff escalation, got d1=%v d2=%v", d1, d2)
	}
	dReset := rm.NextDelay(20 * time.Second)
	if dReset > 1500*time.Millisecond {
		t.Fatalf("expected backoff reset after healthyDuration, got %v", dReset)
	}

	// 4. FnConnectBridge signaling proxy + UDP-over-WSS media bridge
	bridge := rt.NewFnConnectBridge(mgr, fnGateway.Client())
	proxyAddr, err := bridge.StartSignalingProxy(ctx, "127.0.0.1:0", fnGateway.URL+"/app/crossdesk/signal/ws", true)
	if err != nil {
		t.Fatalf("StartSignalingProxy failed: %v", err)
	}
	sigConn, _, err := websocket.Dial(ctx, "ws://"+proxyAddr, nil)
	if err != nil {
		t.Fatalf("dial local signaling proxy failed: %v", err)
	}
	_ = sigConn.Write(ctx, websocket.MessageText, []byte(`{"type":"ping","nonce":1}`))
	_, gotSig, err := sigConn.Read(ctx)
	if err != nil || !strings.Contains(string(gotSig), `"ping"`) {
		t.Fatalf("signaling proxy echo failed: got=%q err=%v", string(gotSig), err)
	}
	sigConn.Close(websocket.StatusNormalClosure, "ok")

	udpAddr, stopBridge, err := bridge.RunUDPRelayBridge(ctx, fnGateway.URL+"/app/crossdesk/relay/ws", true)
	if err != nil {
		t.Fatalf("RunUDPRelayBridge failed: %v", err)
	}
	defer stopBridge()

	// Send a small control packet via local UDP and expect echo back over WSS relay
	raddr, _ := net.ResolveUDPAddr("udp4", udpAddr)
	clientUDP, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		t.Fatal(err)
	}
	defer clientUDP.Close()

	// Retry briefly until background WSS relay finishes dial
	gotEcho := false
	buf := make([]byte, 1024)
	for i := 0; i < 15 && !gotEcho; i++ {
		_, _ = clientUDP.Write([]byte("ctrl-dtls-pkt"))
		_ = clientUDP.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, err := clientUDP.Read(buf)
		if err == nil && string(buf[:n]) == "ctrl-dtls-pkt" {
			gotEcho = true
		}
	}
	if !gotEcho {
		t.Fatal("did not receive UDP-over-WSS relayed control datagram")
	}
	if st := bridge.Stats(); st.ControlFramesSent == 0 {
		t.Fatalf("expected ControlFramesSent > 0, got %+v", st)
	}
}
