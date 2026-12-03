package labserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/crossdesk-fnconnect/fn-connect-lab/pkg/protocol"
)

func TestSecurityBoundaryUnixVsLANTCP(t *testing.T) {
	srv, err := New(Config{
		GatewayPrefix: "/app/fnconnectlab",
		FNIDOverride:  "test-n150",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Real Unix Domain Socket emulating fnOS Unified Gateway
	sockPath := filepath.Join(t.TempDir(), "app.sock")
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	unixSrv := &http.Server{Handler: srv.GatewayHandler()}
	go func() { _ = unixSrv.Serve(unixLn) }()
	defer unixSrv.Close()

	unixClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}

	// Unauthenticated request on Unix socket must fail (401)
	resp, err := unixClient.Get("http://unix/app/fnconnectlab/api/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without X-Trim-Userid on Unix socket, got %d", resp.StatusCode)
	}

	// Authenticated request with fnOS gateway headers must succeed
	req, _ := http.NewRequest(http.MethodGet, "http://unix/app/fnconnectlab/api/health", nil)
	req.Header.Set("X-Trim-Userid", "1000")
	req.Header.Set("X-Trim-Username", "admin")
	req.Header.Set("X-Trim-Isadmin", "true")
	resp, err = unixClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with X-Trim-Userid, got %d", resp.StatusCode)
	}
	var h protocol.HealthResponse
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		t.Fatal(err)
	}
	if h.AuthMode != "fnos-gateway" || h.UserID != "1000" || h.FNID != "test-n150" {
		t.Fatalf("unexpected health response: %+v", h)
	}

	// 2. LAN TCP listener MUST REJECT spoofed X-Trim-Userid headers!
	tcpSrv := httptest.NewServer(srv.LANTCPHandler())
	defer tcpSrv.Close()

	spoofReq, _ := http.NewRequest(http.MethodGet, tcpSrv.URL+"/app/fnconnectlab/api/health", nil)
	spoofReq.Header.Set("X-Trim-Userid", "1000")
	spoofReq.Header.Set("X-Trim-Isadmin", "true")
	spoofResp, err := tcpSrv.Client().Do(spoofReq)
	if err != nil {
		t.Fatal(err)
	}
	spoofResp.Body.Close()
	if spoofResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("SECURITY FAILURE: LAN TCP accepted spoofed X-Trim-Userid (HTTP %d)", spoofResp.StatusCode)
	}

	// Valid Bearer token on LAN TCP must succeed
	okReq, _ := http.NewRequest(http.MethodGet, tcpSrv.URL+"/app/fnconnectlab/api/health", nil)
	okReq.Header.Set("Authorization", "Bearer "+srv.LANToken())
	okResp, err := tcpSrv.Client().Do(okReq)
	if err != nil {
		t.Fatal(err)
	}
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid Bearer token, got %d", okResp.StatusCode)
	}
}

func TestWSEchoStreamAndPairedRelay(t *testing.T) {
	srv, err := New(Config{GatewayPrefix: "/app/fnconnectlab"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.LANTCPHandler())
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")
	authHeader := http.Header{"Authorization": []string{"Bearer " + srv.LANToken()}}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. HTTPS Echo
	echoBody, _ := json.Marshal(protocol.EchoRequest{ClientTimeNs: time.Now().UnixNano(), Payload: "hello-fnconnect"})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/app/fnconnectlab/api/echo", bytes.NewReader(echoBody))
	req.Header.Set("Authorization", "Bearer "+srv.LANToken())
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS echo failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// 2. Binary WS Echo
	echoConn, _, err := websocket.Dial(ctx, wsBase+"/app/fnconnectlab/ws/echo", &websocket.DialOptions{
		HTTPHeader:      authHeader,
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		t.Fatalf("dial ws/echo failed: %v", err)
	}
	frame := protocol.EncodeFrame(nil, protocol.FrameHeader{
		Kind:       protocol.FrameKindProbeReq,
		Seq:        7,
		SendTimeNs: time.Now().UnixNano(),
	}, []byte("ping-bin"))
	if err := echoConn.Write(ctx, websocket.MessageBinary, frame); err != nil {
		t.Fatal(err)
	}
	typ, gotRaw, err := echoConn.Read(ctx)
	if err != nil || typ != websocket.MessageBinary {
		t.Fatalf("read ws/echo failed: typ=%v err=%v", typ, err)
	}
	h, payload, err := protocol.DecodeFrame(gotRaw)
	if err != nil || h.Kind != protocol.FrameKindProbeResp || h.Seq != 7 || string(payload) != "ping-bin" {
		t.Fatalf("unexpected echoed frame: header=%+v payload=%q err=%v", h, string(payload), err)
	}
	echoConn.Close(websocket.StatusNormalClosure, "ok")

	// 3. Create Paired Relay Room + Invalid Token Rejection + End-to-End Relay
	createBody := bytes.NewBufferString(`{"name":"test-pair","drop_oldest":true,"queue_depth":32}`)
	cReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/app/fnconnectlab/api/rooms", createBody)
	cReq.Header.Set("Authorization", "Bearer "+srv.LANToken())
	cResp, err := ts.Client().Do(cReq)
	if err != nil || cResp.StatusCode != http.StatusCreated {
		t.Fatalf("create room failed: resp=%v err=%v", cResp, err)
	}
	var created struct {
		OK   bool              `json:"ok"`
		Room protocol.RoomInfo `json:"room"`
	}
	_ = json.NewDecoder(cResp.Body).Decode(&created)
	cResp.Body.Close()

	// Wrong room token must be rejected
	_, badResp, err := websocket.Dial(ctx, wsBase+"/app/fnconnectlab/ws/relay?room="+created.Room.ID+"&token=wrong&role=a", &websocket.DialOptions{
		HTTPHeader: authHeader,
	})
	if err == nil || badResp == nil || badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for bad room token, got resp=%v err=%v", badResp, err)
	}

	// Connect Peer A and Peer B
	connA, _, err := websocket.Dial(ctx, wsBase+"/app/fnconnectlab/ws/relay?room="+created.Room.ID+"&token="+created.Room.Token+"&role=a", &websocket.DialOptions{
		HTTPHeader:      authHeader,
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		t.Fatalf("dial peer A failed: %v", err)
	}
	defer connA.Close(websocket.StatusNormalClosure, "done")

	connB, _, err := websocket.Dial(ctx, wsBase+"/app/fnconnectlab/ws/relay?room="+created.Room.ID+"&token="+created.Room.Token+"&role=b", &websocket.DialOptions{
		HTTPHeader:      authHeader,
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		t.Fatalf("dial peer B failed: %v", err)
	}
	defer connB.Close(websocket.StatusNormalClosure, "done")

	testFrame := protocol.EncodeFrame(nil, protocol.FrameHeader{
		Kind:       protocol.FrameKindVideoKey,
		Flags:      protocol.FlagDropEligible,
		Seq:        42,
		SendTimeNs: time.Now().UnixNano(),
	}, bytes.Repeat([]byte("V"), 2048))

	if err := connA.Write(ctx, websocket.MessageBinary, testFrame); err != nil {
		t.Fatal(err)
	}
	typ, relayed, err := connB.Read(ctx)
	if err != nil || typ != websocket.MessageBinary {
		t.Fatalf("peer B read failed: typ=%v err=%v", typ, err)
	}
	rh, rPayload, err := protocol.DecodeFrame(relayed)
	if err != nil || rh.Seq != 42 || len(rPayload) != 2048 {
		t.Fatalf("relayed frame mismatch: header=%+v len=%d err=%v", rh, len(rPayload), err)
	}
}
