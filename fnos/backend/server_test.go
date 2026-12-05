package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestCrossDeskFnServerSignalingRelayAndAdminSecurity(t *testing.T) {
	store, err := NewStateStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := NewCrossDeskFnServer(store, "/app/crossdesk")

	gwTS := httptest.NewServer(srv.GatewayHandler())
	defer gwTS.Close()
	directTS := httptest.NewServer(srv.DirectSignalHandler())
	defer directTS.Close()

	// 1. Direct TCP listener MUST block /api/admin/* even with spoofed X-Trim-* headers
	spoofReq, _ := http.NewRequest(http.MethodGet, directTS.URL+"/api/admin/overview", nil)
	spoofReq.Header.Set("X-Trim-Userid", "1000")
	spoofReq.Header.Set("X-Trim-Isadmin", "true")
	spoofResp, err := directTS.Client().Do(spoofReq)
	if err != nil || spoofResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for admin API on direct listener, got resp=%v err=%v", spoofResp, err)
	}
	spoofResp.Body.Close()

	// 2. Unified Gateway admin overview works with X-Trim-* headers
	admReq, _ := http.NewRequest(http.MethodGet, gwTS.URL+"/app/crossdesk/api/admin/overview", nil)
	admReq.Header.Set("X-Trim-Userid", "1000")
	admReq.Header.Set("X-Trim-Username", "admin")
	admReq.Header.Set("X-Trim-Isadmin", "true")
	admResp, err := gwTS.Client().Do(admReq)
	if err != nil || admResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on gateway admin overview, got resp=%v err=%v", admResp, err)
	}
	admResp.Body.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 3. Host connects on Direct LAN listener & registers with Ed25519 challenge-response
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pubHex := hex.EncodeToString(pub)
	hostWS, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(directTS.URL, "http")+"/signal/ws", nil)
	if err != nil {
		t.Fatalf("host dial direct signaling failed: %v", err)
	}
	defer hostWS.Close(websocket.StatusNormalClosure, "done")

	writeMsg(t, ctx, hostWS, map[string]any{
		"type":       "login",
		"user_id":    "",
		"device_key": map[string]any{"version": 1, "public_key": pubHex},
	})
	chMsg := readMsg(t, ctx, hostWS)
	if chMsg["type"] != "login_challenge" || chMsg["user_id"] != "" {
		t.Fatalf("expected login_challenge with user_id=\"\", got %+v", chMsg)
	}
	nonce := chMsg["nonce"].(string)
	transcript, _ := json.Marshal([]string{"crossdesk.device-login.v1", "", pubHex, nonce})
	sigHex := hex.EncodeToString(ed25519.Sign(priv, transcript))
	writeMsg(t, ctx, hostWS, map[string]any{
		"type":       "login",
		"user_id":    "",
		"device_key": map[string]any{"version": 1, "public_key": pubHex, "nonce": nonce, "signature": sigHex},
	})
	loginResp := readMsg(t, ctx, hostWS)
	if loginResp["status"] != "success" {
		t.Fatalf("host Ed25519 login failed: %+v", loginResp)
	}
	hostCred := loginResp["user_id"].(string) // "<9-digit>@<6-char>"
	hostID, _ := splitUserPassword(hostCred)

	// 3b. login_challenge must echo a non-empty user_id exactly (desktop device_login.cpp equality check)
	reWS, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(directTS.URL, "http")+"/signal/ws", nil)
	if err != nil {
		t.Fatalf("reconnect dial direct signaling failed: %v", err)
	}
	defer reWS.Close(websocket.StatusNormalClosure, "done")
	writeMsg(t, ctx, reWS, map[string]any{
		"type":       "login",
		"user_id":    hostID,
		"device_key": map[string]any{"version": 1, "public_key": pubHex},
	})
	reCh := readMsg(t, ctx, reWS)
	if reCh["type"] != "login_challenge" || reCh["user_id"] != hostID {
		t.Fatalf("expected login_challenge echoing user_id=%q, got %+v", hostID, reCh)
	}

	// 4. Guest connects via FN Connect Unified Gateway & joins host transmission
	gwHeaders := http.Header{"X-Trim-Userid": []string{"1000"}, "X-Trim-Username": []string{"admin"}}
	guestWS, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(gwTS.URL, "http")+"/app/crossdesk/signal/ws", &websocket.DialOptions{
		HTTPHeader: gwHeaders,
	})
	if err != nil {
		t.Fatalf("guest dial gateway signaling failed: %v", err)
	}
	defer guestWS.Close(websocket.StatusNormalClosure, "done")

	writeMsg(t, ctx, guestWS, map[string]any{"type": "login", "user_id": "cli"})
	guestLogin := readMsg(t, ctx, guestWS)
	if guestLogin["status"] != "success" {
		t.Fatalf("guest login failed: %+v", guestLogin)
	}
	guestID := guestLogin["user_id"].(string)

	// Wrong password must fail with MiniRTC user_join_transmission failed
	writeMsg(t, ctx, guestWS, map[string]any{"type": "join_transmission", "transmission_id": hostID + "@WRONG!"})
	badJoin := readMsg(t, ctx, guestWS)
	if badJoin["type"] != "user_join_transmission" || badJoin["status"] != "failed" {
		t.Fatalf("expected failed user_join_transmission on wrong host password, got %+v", badJoin)
	}

	// Correct password notifies host with user_join_transmission + ICE config & delivers join_delivery to guest
	writeMsg(t, ctx, guestWS, map[string]any{"type": "join_transmission", "transmission_id": hostCred, "request_id": "req-1"})
	joinDelivery := readMsg(t, ctx, guestWS)
	hostNotif := readMsg(t, ctx, hostWS)
	if joinDelivery["type"] != "join_delivery" || hostNotif["type"] != "user_join_transmission" || hostNotif["status"] != "success" {
		t.Fatalf("join failed: guest=%+v host=%+v", joinDelivery, hostNotif)
	}
	fnRelay := hostNotif["fn_relay"].(map[string]any)
	sessID := fnRelay["session"].(string)
	relayTok := fnRelay["token"].(string)

	// Host sends SDP offer -> server swaps remote_user_id to hostID and attaches guest ICE config
	writeMsg(t, ctx, hostWS, map[string]any{
		"type":            "offer",
		"transmission_id": hostID,
		"remote_user_id":  guestID,
		"sdp":             "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n",
	})
	guestOffer := readMsg(t, ctx, guestWS)
	if guestOffer["type"] != "offer" || guestOffer["remote_user_id"] != hostID || guestOffer["ice"] == nil {
		t.Fatalf("forwarded offer missing swapped remote_user_id or ice: %+v", guestOffer)
	}

	// 5. Media relay rejects bad token (403) and forwards binary frames between LAN Host & FN Connect Guest!
	_, badRelayResp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(gwTS.URL, "http")+"/app/crossdesk/relay/ws?session="+sessID+"&token=bad&role=guest", &websocket.DialOptions{HTTPHeader: gwHeaders})
	if err == nil || badRelayResp == nil || badRelayResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for bad relay token, got resp=%v err=%v", badRelayResp, err)
	}

	hostRelay, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(directTS.URL, "http")+"/relay/ws?session="+sessID+"&token="+relayTok+"&role=host", nil)
	if err != nil {
		t.Fatalf("host relay dial failed: %v", err)
	}
	defer hostRelay.Close(websocket.StatusNormalClosure, "done")

	guestRelay, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(gwTS.URL, "http")+"/app/crossdesk/relay/ws?session="+sessID+"&token="+relayTok+"&role=guest", &websocket.DialOptions{HTTPHeader: gwHeaders})
	if err != nil {
		t.Fatalf("guest relay dial failed: %v", err)
	}
	defer guestRelay.Close(websocket.StatusNormalClosure, "done")

	frame := bytes.Repeat([]byte("S"), 1024)
	if err := hostRelay.Write(ctx, websocket.MessageBinary, frame); err != nil {
		t.Fatal(err)
	}
	typ, got, err := guestRelay.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || !bytes.Equal(got, frame) {
		t.Fatalf("relayed media frame mismatch: typ=%v len=%d err=%v", typ, len(got), err)
	}

	// 6. Revoking device authorization via Admin API blocks future logins
	revBody := bytes.NewBufferString(`{"authorized":false,"note":"revoked test"}`)
	revReq, _ := http.NewRequest(http.MethodPatch, gwTS.URL+"/app/crossdesk/api/admin/devices/"+hostID, revBody)
	revReq.Header.Set("X-Trim-Userid", "1000")
	revReq.Header.Set("X-Trim-Isadmin", "true")
	revResp, err := gwTS.Client().Do(revReq)
	if err != nil || revResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke device failed: resp=%v err=%v", revResp, err)
	}
	revResp.Body.Close()

	if store.VerifyHostPassword(hostID, strings.Split(hostCred, "@")[1]) {
		t.Fatal("revoked device must fail password verification")
	}
}

func writeMsg(t *testing.T, ctx context.Context, c *websocket.Conn, m map[string]any) {
	t.Helper()
	b, _ := json.Marshal(m)
	if err := c.Write(ctx, websocket.MessageText, b); err != nil {
		t.Fatalf("ws write failed: %v", err)
	}
}

func readMsg(t *testing.T, ctx context.Context, c *websocket.Conn) map[string]any {
	t.Helper()
	_, b, err := c.Read(ctx)
	if err != nil {
		t.Fatalf("ws read failed: %v", err)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}
