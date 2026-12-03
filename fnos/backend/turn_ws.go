package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	stunMagicCookie   uint32 = 0x2112A442
	stunHeaderSize           = 20
	turnRealm                = "crossdesk.fnos"
	turnDefaultLife          = 600
	turnMaxFrameBytes        = 65536
	turnSendQueueCap         = 128

	// STUN / TURN message types (RFC 5389 & RFC 5766)
	stunBindingRequest           uint16 = 0x0001
	stunBindingSuccess           uint16 = 0x0101
	turnAllocateRequest          uint16 = 0x0003
	turnAllocateSuccess          uint16 = 0x0103
	turnAllocateError            uint16 = 0x0113
	turnRefreshRequest           uint16 = 0x0004
	turnRefreshSuccess           uint16 = 0x0104
	turnRefreshError             uint16 = 0x0114
	turnCreatePermissionRequest  uint16 = 0x0008
	turnCreatePermissionSuccess  uint16 = 0x0108
	turnCreatePermissionError    uint16 = 0x0118
	turnChannelBindRequest       uint16 = 0x0009
	turnChannelBindSuccess       uint16 = 0x0109
	turnChannelBindError         uint16 = 0x0119
	turnSendIndication           uint16 = 0x0016
	turnDataIndication           uint16 = 0x0017

	// STUN / TURN attribute types
	attrUsername           uint16 = 0x0006
	attrMessageIntegrity   uint16 = 0x0008
	attrErrorCode          uint16 = 0x0009
	attrChannelNumber      uint16 = 0x000C
	attrLifetime           uint16 = 0x000D
	attrXorPeerAddress     uint16 = 0x0012
	attrData               uint16 = 0x0013
	attrRealm              uint16 = 0x0014
	attrNonce              uint16 = 0x0015
	attrXorRelayedAddress  uint16 = 0x0016
	attrRequestedTransport uint16 = 0x0019
	attrXorMappedAddress   uint16 = 0x0020
)

// TurnWSRelay is an in-process RFC 5766 TURN-over-TCP relay engine tunneled over
// authenticated fnOS Unified Gateway WebSockets (/app/crossdesk/turn/ws).
//
// Two off-LAN CrossDesk clients (e.g. a remote Windows PC and a 4G/5G Android phone)
// both connect to the NAS via FN Connect and allocate virtual in-memory relay endpoints
// (10.250.x.y:<port>). Encrypted DTLS-SRTP media packets bounce directly inside NAS RAM
// with zero external UDP ports, zero Docker, and zero Coturn required.
type TurnWSRelay struct {
	server *CrossDeskFnServer

	mu         sync.RWMutex
	allocs     map[netip.AddrPort]*turnAllocation
	nextIPSeq  uint32
	nextPort   uint16
	activeConn atomic.Int64
	bytesRelayed atomic.Int64
}

type turnAllocation struct {
	addr       netip.AddrPort
	username   string
	authKey    []byte
	conn       *websocket.Conn
	sendCh     chan []byte
	expiresAt  time.Time
	mu         sync.RWMutex
	perms      map[netip.Addr]time.Time
	chToPeer   map[uint16]netip.AddrPort
	peerToCh   map[netip.AddrPort]uint16
}

func NewTurnWSRelay(server *CrossDeskFnServer) *TurnWSRelay {
	return &TurnWSRelay{
		server:    server,
		allocs:    make(map[netip.AddrPort]*turnAllocation),
		nextIPSeq: 1,
		nextPort:  40000,
	}
}

func (r *TurnWSRelay) ActiveAllocations() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.allocs)
}

func (r *TurnWSRelay) allocateVirtualAddr() netip.AddrPort {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := 0; i < 65536; i++ {
		seq := r.nextIPSeq
		r.nextIPSeq++
		if r.nextIPSeq > 65000 {
			r.nextIPSeq = 1
		}
		port := r.nextPort
		r.nextPort++
		if r.nextPort > 60000 {
			r.nextPort = 40000
		}
		hi := byte((seq >> 8) & 0xFF)
		lo := byte(seq & 0xFF)
		if lo == 0 {
			lo = 1
		}
		ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 250, hi, lo}), port)
		if _, exists := r.allocs[ap]; !exists {
			return ap
		}
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 250, 0, 1}), 40001)
}

func (r *TurnWSRelay) HandleWS(w http.ResponseWriter, req *http.Request) {
	conn, err := websocket.Accept(w, req, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // FN Connect rewrites Host header; auth is enforced by X-Trim-Userid + TURN HMAC-SHA1
		CompressionMode:    websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "turn closed")
	conn.SetReadLimit(turnMaxFrameBytes * 2)

	r.activeConn.Add(1)
	defer r.activeConn.Add(-1)

	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()

	sendCh := make(chan []byte, turnSendQueueCap)
	var writeDone sync.WaitGroup
	writeDone.Add(1)
	go func() {
		defer writeDone.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case frame := <-sendCh:
				wCtx, wCancel := context.WithTimeout(ctx, 10*time.Second)
				err := conn.Write(wCtx, websocket.MessageBinary, frame)
				wCancel()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()

	var alloc *turnAllocation
	nonce := randomHexBytes(16)
	var streamBuf []byte

	// Simple token-bucket rate limiter per TURN stream based on admin MaxRelayMbps
	var bucketBytes float64 = 256 * 1024
	lastRefill := time.Now()

	defer func() {
		if alloc != nil {
			r.removeAllocation(alloc.addr)
		}
		cancel()
		writeDone.Wait()
	}()

	enqueue := func(frame []byte) {
		select {
		case sendCh <- frame:
		default:
			// Drop oldest frame under backpressure to protect interactive latency
			select {
			case <-sendCh:
			default:
			}
			select {
			case sendCh <- frame:
			default:
			}
		}
	}

	for {
		typ, payload, err := conn.Read(ctx)
		if err != nil {
			return
		}
		if typ != websocket.MessageBinary || len(payload) == 0 {
			continue
		}
		streamBuf = append(streamBuf, payload...)

		// Consume all complete RFC 5766 TURN-TCP framed messages from streamBuf
		for len(streamBuf) >= 4 {
			firstTwoBits := streamBuf[0] >> 6
			if firstTwoBits == 0 {
				// STUN/TURN message (20-byte header + length, 4-byte padded)
				if len(streamBuf) < stunHeaderSize {
					break
				}
				msgLen := int(binary.BigEndian.Uint16(streamBuf[2:4]))
				totalLen := stunHeaderSize + msgLen
				if totalLen > turnMaxFrameBytes {
					return
				}
				if len(streamBuf) < totalLen {
					break
				}
				pkt := make([]byte, totalLen)
				copy(pkt, streamBuf[:totalLen])
				streamBuf = streamBuf[totalLen:]

				if binary.BigEndian.Uint32(pkt[4:8]) != stunMagicCookie {
					return
				}
				alloc = r.handleSTUNPacket(pkt, alloc, nonce, conn, sendCh, enqueue)
			} else if firstTwoBits == 1 {
				// RFC 5766 ChannelData over TCP: 4-byte header + length padded to multiple of 4
				chNum := binary.BigEndian.Uint16(streamBuf[0:2])
				dataLen := int(binary.BigEndian.Uint16(streamBuf[2:4]))
				paddedLen := (dataLen + 3) &^ 3
				totalLen := 4 + paddedLen
				if totalLen > turnMaxFrameBytes {
					return
				}
				if len(streamBuf) < totalLen {
					break
				}
				data := make([]byte, dataLen)
				copy(data, streamBuf[4:4+dataLen])
				streamBuf = streamBuf[totalLen:]

				if alloc == nil {
					continue
				}
				// Apply configured bandwidth cap
				maxMbps := r.server.store.NetworkConfig().RelayBandwidthMbps
				if maxMbps <= 0 {
					maxMbps = 12
				}
				now := time.Now()
				elapsed := now.Sub(lastRefill).Seconds()
				lastRefill = now
				rateBytesPerSec := maxMbps * 1000 * 1000 / 8.0
				bucketBytes += elapsed * rateBytesPerSec
				if bucketBytes > rateBytesPerSec {
					bucketBytes = rateBytesPerSec
				}
				if bucketBytes < float64(len(data)) {
					// Pace lightly rather than severing DTLS/TURN TCP stream
					waitSec := (float64(len(data)) - bucketBytes) / rateBytesPerSec
					if waitSec > 0 && waitSec < 0.25 {
						time.Sleep(time.Duration(waitSec * float64(time.Second)))
						bucketBytes = 0
					}
				} else {
					bucketBytes -= float64(len(data))
				}

				alloc.mu.RLock()
				peerAddr, ok := alloc.chToPeer[chNum]
				alloc.mu.RUnlock()
				if ok {
					r.relayDatagram(alloc, peerAddr, data)
				}
			} else {
				// Invalid framing
				return
			}
		}
	}
}

func (r *TurnWSRelay) removeAllocation(ap netip.AddrPort) {
	r.mu.Lock()
	delete(r.allocs, ap)
	r.mu.Unlock()
}

func (r *TurnWSRelay) handleSTUNPacket(
	pkt []byte,
	alloc *turnAllocation,
	nonce string,
	conn *websocket.Conn,
	sendCh chan []byte,
	enqueue func([]byte),
) *turnAllocation {
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	txID := pkt[8:20]
	attrs := parseSTUNAttrs(pkt[stunHeaderSize:])

	switch msgType {
	case stunBindingRequest:
		mapped := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 13478)
		if alloc != nil {
			mapped = alloc.addr
		}
		resp := buildSTUNMessage(stunBindingSuccess, txID, []stunAttr{
			encodeXorAddrAttr(attrXorMappedAddress, mapped, txID),
		}, nil)
		enqueue(resp)
		return alloc

	case turnAllocateRequest:
		if _, hasMI := attrs[attrMessageIntegrity]; !hasMI {
			resp := buildSTUNMessage(turnAllocateError, txID, []stunAttr{
				encodeErrorCodeAttr(401, "Unauthorized"),
				{typ: attrRealm, val: []byte(turnRealm)},
				{typ: attrNonce, val: []byte(nonce)},
			}, nil)
			enqueue(resp)
			return alloc
		}
		username := string(attrs[attrUsername])
		key, ok := r.verifyMessageIntegrity(pkt, username)
		if !ok {
			resp := buildSTUNMessage(turnAllocateError, txID, []stunAttr{
				encodeErrorCodeAttr(401, "Invalid Credentials"),
				{typ: attrRealm, val: []byte(turnRealm)},
				{typ: attrNonce, val: []byte(nonce)},
			}, nil)
			enqueue(resp)
			return alloc
		}
		if alloc == nil {
			cfg := r.server.store.NetworkConfig()
			maxAllocs := cfg.MaxConcurrentRelays * 4
			if maxAllocs < 8 {
				maxAllocs = 8
			}
			if r.ActiveAllocations() >= maxAllocs {
				resp := buildSTUNMessage(turnAllocateError, txID, []stunAttr{
					encodeErrorCodeAttr(486, "Allocation Quota Reached"),
				}, key)
				enqueue(resp)
				return nil
			}
			ap := r.allocateVirtualAddr()
			alloc = &turnAllocation{
				addr:      ap,
				username:  username,
				authKey:   key,
				conn:      conn,
				sendCh:    sendCh,
				expiresAt: time.Now().Add(turnDefaultLife * time.Second),
				perms:     make(map[netip.Addr]time.Time),
				chToPeer:  make(map[uint16]netip.AddrPort),
				peerToCh:  make(map[netip.AddrPort]uint16),
			}
			r.mu.Lock()
			r.allocs[ap] = alloc
			r.mu.Unlock()
			r.server.logf("INFO", "turn.allocate", "user=%s relay_addr=%s", username, ap.String())
		}
		life := uint32(turnDefaultLife)
		if lv, ok := attrs[attrLifetime]; ok && len(lv) == 4 {
			reqLife := binary.BigEndian.Uint32(lv)
			if reqLife > 0 && reqLife < life {
				life = reqLife
			}
		}
		alloc.expiresAt = time.Now().Add(time.Duration(life) * time.Second)
		lifeBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(lifeBytes, life)
		resp := buildSTUNMessage(turnAllocateSuccess, txID, []stunAttr{
			encodeXorAddrAttr(attrXorRelayedAddress, alloc.addr, txID),
			encodeXorAddrAttr(attrXorMappedAddress, alloc.addr, txID),
			{typ: attrLifetime, val: lifeBytes},
		}, key)
		enqueue(resp)
		return alloc

	case turnRefreshRequest:
		if alloc == nil {
			enqueue(buildSTUNMessage(turnRefreshError, txID, []stunAttr{
				encodeErrorCodeAttr(437, "Allocation Mismatch"),
			}, nil))
			return nil
		}
		if _, ok := r.verifyMessageIntegrity(pkt, alloc.username); !ok {
			enqueue(buildSTUNMessage(turnRefreshError, txID, []stunAttr{
				encodeErrorCodeAttr(401, "Unauthorized"),
				{typ: attrRealm, val: []byte(turnRealm)},
				{typ: attrNonce, val: []byte(nonce)},
			}, nil))
			return alloc
		}
		life := uint32(turnDefaultLife)
		if lv, ok := attrs[attrLifetime]; ok && len(lv) == 4 {
			life = binary.BigEndian.Uint32(lv)
		}
		if life == 0 {
			r.removeAllocation(alloc.addr)
			lifeBytes := make([]byte, 4)
			enqueue(buildSTUNMessage(turnRefreshSuccess, txID, []stunAttr{
				{typ: attrLifetime, val: lifeBytes},
			}, alloc.authKey))
			return nil
		}
		if life > turnDefaultLife {
			life = turnDefaultLife
		}
		alloc.expiresAt = time.Now().Add(time.Duration(life) * time.Second)
		lifeBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(lifeBytes, life)
		enqueue(buildSTUNMessage(turnRefreshSuccess, txID, []stunAttr{
			{typ: attrLifetime, val: lifeBytes},
		}, alloc.authKey))
		return alloc

	case turnCreatePermissionRequest:
		if alloc == nil {
			enqueue(buildSTUNMessage(turnCreatePermissionError, txID, []stunAttr{
				encodeErrorCodeAttr(437, "Allocation Mismatch"),
			}, nil))
			return nil
		}
		if _, ok := r.verifyMessageIntegrity(pkt, alloc.username); !ok {
			enqueue(buildSTUNMessage(turnCreatePermissionError, txID, []stunAttr{
				encodeErrorCodeAttr(401, "Unauthorized"),
				{typ: attrRealm, val: []byte(turnRealm)},
				{typ: attrNonce, val: []byte(nonce)},
			}, nil))
			return alloc
		}
		peers := parseAllXorAddrAttrs(pkt[stunHeaderSize:], attrXorPeerAddress, txID)
		alloc.mu.Lock()
		for _, p := range peers {
			alloc.perms[p.Addr()] = time.Now().Add(5 * time.Minute)
		}
		alloc.mu.Unlock()
		enqueue(buildSTUNMessage(turnCreatePermissionSuccess, txID, nil, alloc.authKey))
		return alloc

	case turnChannelBindRequest:
		if alloc == nil {
			enqueue(buildSTUNMessage(turnChannelBindError, txID, []stunAttr{
				encodeErrorCodeAttr(437, "Allocation Mismatch"),
			}, nil))
			return nil
		}
		if _, ok := r.verifyMessageIntegrity(pkt, alloc.username); !ok {
			enqueue(buildSTUNMessage(turnChannelBindError, txID, []stunAttr{
				encodeErrorCodeAttr(401, "Unauthorized"),
				{typ: attrRealm, val: []byte(turnRealm)},
				{typ: attrNonce, val: []byte(nonce)},
			}, nil))
			return alloc
		}
		chBytes := attrs[attrChannelNumber]
		peers := parseAllXorAddrAttrs(pkt[stunHeaderSize:], attrXorPeerAddress, txID)
		if len(chBytes) < 4 || len(peers) == 0 {
			enqueue(buildSTUNMessage(turnChannelBindError, txID, []stunAttr{
				encodeErrorCodeAttr(400, "Bad Request"),
			}, alloc.authKey))
			return alloc
		}
		chNum := binary.BigEndian.Uint16(chBytes[0:2])
		if chNum < 0x4000 || chNum > 0x7FFF {
			enqueue(buildSTUNMessage(turnChannelBindError, txID, []stunAttr{
				encodeErrorCodeAttr(400, "Invalid Channel Number"),
			}, alloc.authKey))
			return alloc
		}
		peer := peers[0]
		alloc.mu.Lock()
		alloc.perms[peer.Addr()] = time.Now().Add(10 * time.Minute)
		alloc.chToPeer[chNum] = peer
		alloc.peerToCh[peer] = chNum
		alloc.mu.Unlock()
		enqueue(buildSTUNMessage(turnChannelBindSuccess, txID, nil, alloc.authKey))
		return alloc

	case turnSendIndication:
		if alloc == nil {
			return nil
		}
		peers := parseAllXorAddrAttrs(pkt[stunHeaderSize:], attrXorPeerAddress, txID)
		data := attrs[attrData]
		if len(peers) > 0 && len(data) > 0 {
			r.relayDatagram(alloc, peers[0], data)
		}
		return alloc
	}

	return alloc
}

func (r *TurnWSRelay) relayDatagram(sender *turnAllocation, targetAddr netip.AddrPort, data []byte) {
	// Verify sender has permission for target IP
	sender.mu.RLock()
	permExp, ok := sender.perms[targetAddr.Addr()]
	sender.mu.RUnlock()
	if !ok || time.Now().After(permExp) {
		return
	}

	r.mu.RLock()
	target := r.allocs[targetAddr]
	r.mu.RUnlock()
	if target == nil {
		return
	}

	// Verify target also has permission for sender IP (RFC 5766 bidirectional check)
	target.mu.RLock()
	tPerm, tOk := target.perms[sender.addr.Addr()]
	boundCh, hasCh := target.peerToCh[sender.addr]
	target.mu.RUnlock()
	if !tOk || time.Now().After(tPerm) {
		return
	}

	var outFrame []byte
	if hasCh {
		outFrame = encodeChannelDataTCP(boundCh, data)
	} else {
		var txID [12]byte
		binary.BigEndian.PutUint64(txID[0:8], uint64(time.Now().UnixNano()))
		outFrame = buildSTUNMessage(turnDataIndication, txID[:], []stunAttr{
			encodeXorAddrAttr(attrXorPeerAddress, sender.addr, txID[:]),
			{typ: attrData, val: data},
		}, nil)
	}

	r.bytesRelayed.Add(int64(len(data)))
	r.server.totalBytesIn.Add(int64(len(data)))
	r.server.totalBytesOut.Add(int64(len(data)))

	select {
	case target.sendCh <- outFrame:
	default:
		select {
		case <-target.sendCh:
		default:
		}
		select {
		case target.sendCh <- outFrame:
		default:
		}
	}
}

func (r *TurnWSRelay) verifyMessageIntegrity(pkt []byte, username string) ([]byte, bool) {
	if username == "" {
		return nil, false
	}
	// Validate timestamp prefix in Coturn/RFC ephemeral username ("<expiry>:<id>")
	parts := strings.SplitN(username, ":", 2)
	if len(parts) < 2 {
		return nil, false
	}
	var expiry int64
	for _, ch := range parts[0] {
		if ch < '0' || ch > '9' {
			return nil, false
		}
		expiry = expiry*10 + int64(ch-'0')
	}
	if time.Now().Unix() > expiry+30 {
		return nil, false
	}

	secret := r.server.store.EffectiveTURNSecret()
	password := computeTURNPassword(secret, username)
	keySum := md5.Sum([]byte(username + ":" + turnRealm + ":" + password))
	key := keySum[:]

	// Locate MESSAGE-INTEGRITY attribute offset inside pkt
	miOffset, miVal, found := findMessageIntegrityOffset(pkt)
	if !found || len(miVal) != 20 {
		return nil, false
	}
	// RFC 5389 §15.4: length field in header must cover up to and including MESSAGE-INTEGRITY (24 bytes)
	checkBuf := make([]byte, miOffset)
	copy(checkBuf, pkt[:miOffset])
	binary.BigEndian.PutUint16(checkBuf[2:4], uint16(miOffset-stunHeaderSize+24))

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(checkBuf)
	expected := mac.Sum(nil)
	if !hmac.Equal(expected, miVal) {
		return nil, false
	}
	return key, true
}

type stunAttr struct {
	typ uint16
	val []byte
}

func parseSTUNAttrs(body []byte) map[uint16][]byte {
	res := make(map[uint16][]byte)
	for off := 0; off+4 <= len(body); {
		t := binary.BigEndian.Uint16(body[off : off+2])
		l := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+l > len(body) {
			break
		}
		res[t] = body[off : off+l]
		off += (l + 3) &^ 3
	}
	return res
}

func findMessageIntegrityOffset(pkt []byte) (int, []byte, bool) {
	off := stunHeaderSize
	for off+4 <= len(pkt) {
		t := binary.BigEndian.Uint16(pkt[off : off+2])
		l := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		if off+4+l > len(pkt) {
			return 0, nil, false
		}
		if t == attrMessageIntegrity {
			return off, pkt[off+4 : off+4+l], true
		}
		off += 4 + ((l + 3) &^ 3)
	}
	return 0, nil, false
}

func buildSTUNMessage(msgType uint16, txID []byte, attrs []stunAttr, integrityKey []byte) []byte {
	var body bytes.Buffer
	for _, a := range attrs {
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], a.typ)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(a.val)))
		body.Write(hdr[:])
		body.Write(a.val)
		if pad := (4 - (len(a.val) % 4)) % 4; pad > 0 {
			body.Write(make([]byte, pad))
		}
	}

	msgLen := body.Len()
	if len(integrityKey) > 0 {
		msgLen += 24
	}
	out := make([]byte, stunHeaderSize+body.Len())
	binary.BigEndian.PutUint16(out[0:2], msgType)
	binary.BigEndian.PutUint16(out[2:4], uint16(msgLen))
	binary.BigEndian.PutUint32(out[4:8], stunMagicCookie)
	copy(out[8:20], txID[:12])
	copy(out[stunHeaderSize:], body.Bytes())

	if len(integrityKey) > 0 {
		mac := hmac.New(sha1.New, integrityKey)
		_, _ = mac.Write(out)
		sum := mac.Sum(nil)
		var miHdr [4]byte
		binary.BigEndian.PutUint16(miHdr[0:2], attrMessageIntegrity)
		binary.BigEndian.PutUint16(miHdr[2:4], 20)
		out = append(out, miHdr[:]...)
		out = append(out, sum...)
	}
	return out
}

func encodeErrorCodeAttr(code int, reason string) stunAttr {
	class := byte(code / 100)
	number := byte(code % 100)
	val := make([]byte, 4+len(reason))
	val[2] = class & 0x07
	val[3] = number
	copy(val[4:], reason)
	return stunAttr{typ: attrErrorCode, val: val}
}

func encodeXorAddrAttr(attrType uint16, ap netip.AddrPort, txID []byte) stunAttr {
	v4 := ap.Addr().As4()
	val := make([]byte, 8)
	val[1] = 0x01 // IPv4
	xPort := ap.Port() ^ uint16(stunMagicCookie>>16)
	binary.BigEndian.PutUint16(val[2:4], xPort)
	var cookieBytes [4]byte
	binary.BigEndian.PutUint32(cookieBytes[:], stunMagicCookie)
	for i := 0; i < 4; i++ {
		val[4+i] = v4[i] ^ cookieBytes[i]
	}
	_ = txID
	return stunAttr{typ: attrType, val: val}
}

func parseAllXorAddrAttrs(body []byte, targetType uint16, txID []byte) []netip.AddrPort {
	var out []netip.AddrPort
	var cookieBytes [4]byte
	binary.BigEndian.PutUint32(cookieBytes[:], stunMagicCookie)
	for off := 0; off+4 <= len(body); {
		t := binary.BigEndian.Uint16(body[off : off+2])
		l := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+l > len(body) {
			break
		}
		if t == targetType && l >= 8 && body[off+1] == 0x01 {
			xPort := binary.BigEndian.Uint16(body[off+2 : off+4])
			port := xPort ^ uint16(stunMagicCookie>>16)
			var ip [4]byte
			for i := 0; i < 4; i++ {
				ip[i] = body[off+4+i] ^ cookieBytes[i]
			}
			out = append(out, netip.AddrPortFrom(netip.AddrFrom4(ip), port))
		}
		off += (l + 3) &^ 3
	}
	_ = txID
	return out
}

func encodeChannelDataTCP(chNum uint16, data []byte) []byte {
	paddedLen := (len(data) + 3) &^ 3
	out := make([]byte, 4+paddedLen)
	binary.BigEndian.PutUint16(out[0:2], chNum)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(data)))
	copy(out[4:4+len(data)], data)
	return out
}

// Compile-time check for unused imports
var (
	_ = errors.New
	_ = io.EOF
	_ = net.IPv4
)
