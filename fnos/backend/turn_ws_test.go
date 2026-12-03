package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestTurnWSRelayEndToEndRFC5766(t *testing.T) {
	store, err := NewStateStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatalf("NewStateStore: %v", err)
	}
	srv := NewCrossDeskFnServer(store, "/app/crossdesk")
	ts := httptest.NewServer(srv.GatewayHandler())
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/app/crossdesk/turn/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Unauthenticated Gateway call must be rejected
	if _, resp, err := websocket.Dial(ctx, wsURL, nil); err == nil {
		t.Fatalf("expected 401 without X-Trim-Userid")
	} else if resp != nil && resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	dialTurn := func(uid string) *websocket.Conn {
		c, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"X-Trim-Userid": {uid}},
		})
		if err != nil {
			t.Fatalf("dial turn %s: %v", uid, err)
		}
		return c
	}

	peerA := dialTurn("1001")
	defer peerA.Close(websocket.StatusNormalClosure, "")
	peerB := dialTurn("1001")
	defer peerB.Close(websocket.StatusNormalClosure, "")

	secret := store.EffectiveTURNSecret()
	allocPeer := func(c *websocket.Conn, label string) (netip.AddrPort, []byte, string) {
		tx1 := []byte("tx01_" + label + "000000")[:12]
		// 1. Unauthenticated Allocate -> expect 401 with REALM + NONCE
		req1 := buildSTUNMessage(turnAllocateRequest, tx1, []stunAttr{
			{typ: attrRequestedTransport, val: []byte{17, 0, 0, 0}},
		}, nil)
		if err := c.Write(ctx, websocket.MessageBinary, req1); err != nil {
			t.Fatalf("write alloc1: %v", err)
		}
		_, resp1, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("read alloc1: %v", err)
		}
		if binary.BigEndian.Uint16(resp1[0:2]) != turnAllocateError {
			t.Fatalf("expected 401 AllocateError, got 0x%04x", binary.BigEndian.Uint16(resp1[0:2]))
		}
		attrs1 := parseSTUNAttrs(resp1[stunHeaderSize:])
		realm := string(attrs1[attrRealm])
		nonce := string(attrs1[attrNonce])
		if realm != turnRealm || nonce == "" {
			t.Fatalf("missing realm/nonce: realm=%q nonce=%q", realm, nonce)
		}

		// 2. Authenticated Allocate with HMAC-SHA1 ephemeral credential
		username := fmt.Sprintf("%d:%s:test", time.Now().Unix()+3600, label)
		password := computeTURNPassword(secret, username)
		keySum := md5.Sum([]byte(username + ":" + realm + ":" + password))
		key := keySum[:]

		tx2 := []byte("tx02_" + label + "000000")[:12]
		req2 := buildSTUNMessage(turnAllocateRequest, tx2, []stunAttr{
			{typ: attrRequestedTransport, val: []byte{17, 0, 0, 0}},
			{typ: attrUsername, val: []byte(username)},
			{typ: attrRealm, val: []byte(realm)},
			{typ: attrNonce, val: []byte(nonce)},
		}, key)
		if err := c.Write(ctx, websocket.MessageBinary, req2); err != nil {
			t.Fatalf("write alloc2: %v", err)
		}
		_, resp2, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("read alloc2: %v", err)
		}
		if binary.BigEndian.Uint16(resp2[0:2]) != turnAllocateSuccess {
			t.Fatalf("expected AllocateSuccess, got 0x%04x", binary.BigEndian.Uint16(resp2[0:2]))
		}
		relayed := parseAllXorAddrAttrs(resp2[stunHeaderSize:], attrXorRelayedAddress, tx2)
		if len(relayed) != 1 {
			t.Fatalf("missing XOR-RELAYED-ADDRESS")
		}
		return relayed[0], key, username
	}

	addrA, keyA, userA := allocPeer(peerA, "winA")
	addrB, keyB, userB := allocPeer(peerB, "andB")
	if addrA == addrB {
		t.Fatalf("expected distinct virtual relay addresses, got %s", addrA)
	}

	// Both peers bind Channel 0x4001 to each other's virtual relay address
	bindCh := func(c *websocket.Conn, key []byte, username string, peer netip.AddrPort, ch uint16) {
		tx := []byte("tx03_bind000")[:12]
		chBytes := make([]byte, 4)
		binary.BigEndian.PutUint16(chBytes[0:2], ch)
		req := buildSTUNMessage(turnChannelBindRequest, tx, []stunAttr{
			{typ: attrChannelNumber, val: chBytes},
			encodeXorAddrAttr(attrXorPeerAddress, peer, tx),
			{typ: attrUsername, val: []byte(username)},
			{typ: attrRealm, val: []byte(turnRealm)},
		}, key)
		if err := c.Write(ctx, websocket.MessageBinary, req); err != nil {
			t.Fatalf("write ChannelBind: %v", err)
		}
		_, resp, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("read ChannelBind: %v", err)
		}
		if binary.BigEndian.Uint16(resp[0:2]) != turnChannelBindSuccess {
			t.Fatalf("expected ChannelBindSuccess, got 0x%04x", binary.BigEndian.Uint16(resp[0:2]))
		}
	}

	bindCh(peerA, keyA, userA, addrB, 0x4001)
	bindCh(peerB, keyB, userB, addrA, 0x4001)

	// Peer A (off-LAN Windows PC) sends simulated DTLS-SRTP packet via ChannelData -> Peer B (4G Android)
	dtlsPayload := []byte("DTLS-SRTP-ENCRYPTED-H264-FRAME-FROM-WINDOWS-PC-OVER-FN-CONNECT")
	if err := peerA.Write(ctx, websocket.MessageBinary, encodeChannelDataTCP(0x4001, dtlsPayload)); err != nil {
		t.Fatalf("write ChannelData A->B: %v", err)
	}
	_, gotB, err := peerB.Read(ctx)
	if err != nil {
		t.Fatalf("read ChannelData on B: %v", err)
	}
	gotCh := binary.BigEndian.Uint16(gotB[0:2])
	gotLen := binary.BigEndian.Uint16(gotB[2:4])
	if gotCh != 0x4001 || !bytes.Equal(gotB[4:4+gotLen], dtlsPayload) {
		t.Fatalf("payload mismatch A->B: ch=0x%04x len=%d", gotCh, gotLen)
	}

	// Peer B (4G Android) sends mouse/keyboard control packet via Send Indication -> Peer A
	inputPayload := []byte("KCP-MOUSE-MOVE-X120-Y480")
	txInd := []byte("tx04_send000")[:12]
	sendInd := buildSTUNMessage(turnSendIndication, txInd, []stunAttr{
		encodeXorAddrAttr(attrXorPeerAddress, addrA, txInd),
		{typ: attrData, val: inputPayload},
	}, nil)
	if err := peerB.Write(ctx, websocket.MessageBinary, sendInd); err != nil {
		t.Fatalf("write SendIndication B->A: %v", err)
	}
	_, gotA, err := peerA.Read(ctx)
	if err != nil {
		t.Fatalf("read ChannelData on A: %v", err)
	}
	gotLenA := binary.BigEndian.Uint16(gotA[2:4])
	if !bytes.Equal(gotA[4:4+gotLenA], inputPayload) {
		t.Fatalf("payload mismatch B->A")
	}

	// Refresh(0) deletes allocation cleanly
	txDel := []byte("tx05_del0000")[:12]
	delReq := buildSTUNMessage(turnRefreshRequest, txDel, []stunAttr{
		{typ: attrLifetime, val: []byte{0, 0, 0, 0}},
		{typ: attrUsername, val: []byte(userA)},
		{typ: attrRealm, val: []byte(turnRealm)},
	}, keyA)
	if err := peerA.Write(ctx, websocket.MessageBinary, delReq); err != nil {
		t.Fatalf("write Refresh(0): %v", err)
	}
	_, delResp, err := peerA.Read(ctx)
	if err != nil || binary.BigEndian.Uint16(delResp[0:2]) != turnRefreshSuccess {
		t.Fatalf("expected RefreshSuccess, err=%v", err)
	}
	if srv.turnRelay.ActiveAllocations() != 1 {
		t.Fatalf("expected 1 remaining allocation, got %d", srv.turnRelay.ActiveAllocations())
	}
}
