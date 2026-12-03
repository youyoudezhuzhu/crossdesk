package labserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/crossdesk-fnconnect/fn-connect-lab/pkg/fnauth"
	"github.com/crossdesk-fnconnect/fn-connect-lab/pkg/protocol"
)

//go:embed web/index.html
var webFS embed.FS

const (
	AppName    = "FN Connect Lab"
	AppVersion = "0.1.0"

	maxConcurrentWS = 32
	maxActiveRooms  = 8
	maxLogEntries   = 500
	defaultRoomTTL  = 30 * time.Minute
	maxRoomTTL      = 6 * time.Hour
	defaultQueueCap = 128
	maxQueueCap     = 512
)

// Config configures the FN Connect Lab server.
type Config struct {
	GatewayPrefix string // e.g. "/app/fnconnectlab"
	LANToken      string // Bearer token required on direct LAN TCP listener
	TokenFile     string // optional path to persist generated LANToken (0600)
	FNIDOverride  string // optional override for testing
}

type authContext struct {
	Mode     string // "fnos-gateway" | "lan-token"
	UserID   string
	Username string
	IsAdmin  bool
}

type logEntry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Event   string    `json:"event"`
	Message string    `json:"message"`
}

type relayPeer struct {
	role    string
	uid     string
	conn    *websocket.Conn
	sendCh  chan []byte
	cancel  context.CancelFunc
	dropped atomic.Int64
}

type relayRoom struct {
	mu          sync.Mutex
	id          string
	name        string
	token       string
	ownerUID    string
	createdAt   time.Time
	expiresAt   time.Time
	dropOldest  bool
	queueDepth  int
	peerA       *relayPeer
	peerB       *relayPeer
	bytesAToB   atomic.Int64
	bytesBToA   atomic.Int64
	framesAToB  atomic.Int64
	framesBToA  atomic.Int64
	droppedAToB atomic.Int64
	droppedBToA atomic.Int64
}

func (r *relayRoom) snapshot(includeToken bool) protocol.RoomInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	info := protocol.RoomInfo{
		ID:          r.id,
		Name:        r.name,
		OwnerUID:    r.ownerUID,
		CreatedAt:   r.createdAt,
		ExpiresAt:   r.expiresAt,
		DropOldest:  r.dropOldest,
		QueueDepth:  r.queueDepth,
		PeerAConn:   r.peerA != nil,
		PeerBConn:   r.peerB != nil,
		BytesAToB:   r.bytesAToB.Load(),
		BytesBToA:   r.bytesBToA.Load(),
		FramesAToB:  r.framesAToB.Load(),
		FramesBToA:  r.framesBToA.Load(),
		DroppedAToB: r.droppedAToB.Load(),
		DroppedBToA: r.droppedBToA.Load(),
	}
	if includeToken {
		info.Token = r.token
	}
	return info
}

// Server implements the FN Connect Lab HTTP & WebSocket diagnostic backend.
type Server struct {
	cfg       Config
	startedAt time.Time
	lanToken  string
	sampler   SystemSampler

	activeWS         atomic.Int64
	totalDisconnects atomic.Int64
	bytesIn          atomic.Int64
	bytesOut         atomic.Int64

	roomsMu sync.Mutex
	rooms   map[string]*relayRoom

	logsMu sync.Mutex
	logs   []logEntry
}

// New creates a new lab Server, loading or generating the LAN bearer token.
func New(cfg Config) (*Server, error) {
	if cfg.GatewayPrefix == "" {
		cfg.GatewayPrefix = "/app/fnconnectlab"
	}
	cfg.GatewayPrefix = "/" + strings.Trim(cfg.GatewayPrefix, "/")

	token := strings.TrimSpace(cfg.LANToken)
	if token == "" && cfg.TokenFile != "" {
		if raw, err := os.ReadFile(cfg.TokenFile); err == nil {
			token = strings.TrimSpace(string(raw))
		}
	}
	if token == "" {
		token = randomHex(24)
		if cfg.TokenFile != "" {
			if err := os.MkdirAll(filepath.Dir(cfg.TokenFile), 0o700); err != nil {
				return nil, err
			}
			if err := os.WriteFile(cfg.TokenFile, []byte(token+"\n"), 0o600); err != nil {
				return nil, err
			}
		}
	}

	s := &Server{
		cfg:       cfg,
		startedAt: time.Now(),
		lanToken:  token,
		rooms:     make(map[string]*relayRoom),
		logs:      make([]logEntry, 0, maxLogEntries),
	}
	s.logf("INFO", "server.start", "FN Connect Lab initialized (prefix=%s)", cfg.GatewayPrefix)
	return s, nil
}

// LANToken returns the generated/configured bearer token used by the optional LAN TCP listener.
func (s *Server) LANToken() string { return s.lanToken }

// GatewayHandler returns an http.Handler strictly for the fnOS Unified Gateway Unix socket.
// It trusts X-Trim-* headers injected by fnOS Unified Gateway.
func (s *Server) GatewayHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serveHTTP(w, r, true)
	})
}

// LANTCPHandler returns an http.Handler strictly for the optional LAN TCP listener.
// Security rule: NEVER trusts X-Trim-* headers on TCP; requires Bearer LANToken authentication.
func (s *Server) LANTCPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serveHTTP(w, r, false)
	})
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request, fromGatewaySocket bool) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")

	ac, ok := s.authenticate(r, fromGatewaySocket)
	if !ok {
		s.logf("WARN", "auth.rejected", "unauthorized %s %s (gateway=%v)", r.Method, r.URL.Path, fromGatewaySocket)
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"ok":    false,
			"error": "unauthorized: valid fnOS gateway session or LAN bearer token required",
		})
		return
	}

	path := s.stripPrefix(r.URL.Path)
	switch {
	case path == "/" || path == "" || path == "/index.html":
		s.handleIndex(w, r)
	case path == "/api/health" && r.Method == http.MethodGet:
		s.handleHealth(w, r, ac)
	case path == "/api/auth-check" && r.Method == http.MethodGet:
		s.handleAuthCheck(w, r, ac)
	case path == "/api/echo" && r.Method == http.MethodPost:
		s.handleEcho(w, r, ac)
	case path == "/api/metrics" && r.Method == http.MethodGet:
		s.handleHealth(w, r, ac)
	case path == "/api/logs" && r.Method == http.MethodGet:
		s.handleLogs(w, r, false)
	case path == "/api/logs/export" && r.Method == http.MethodGet:
		s.handleLogs(w, r, true)
	case path == "/api/rooms" && r.Method == http.MethodGet:
		s.handleListRooms(w, r, ac)
	case path == "/api/rooms" && r.Method == http.MethodPost:
		s.handleCreateRoom(w, r, ac)
	case strings.HasPrefix(path, "/api/rooms/") && r.Method == http.MethodDelete:
		roomID := strings.TrimPrefix(path, "/api/rooms/")
		s.handleDeleteRoom(w, r, ac, roomID)
	case path == "/ws/echo":
		s.handleWSEcho(w, r, ac)
	case path == "/ws/stream":
		s.handleWSStream(w, r, ac)
	case path == "/ws/relay":
		s.handleWSRelay(w, r, ac)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "not found"})
	}
}

func (s *Server) authenticate(r *http.Request, fromGatewaySocket bool) (authContext, bool) {
	if fromGatewaySocket {
		uid := strings.TrimSpace(r.Header.Get("X-Trim-Userid"))
		if uid != "" {
			return authContext{
				Mode:     "fnos-gateway",
				UserID:   uid,
				Username: strings.TrimSpace(r.Header.Get("X-Trim-Username")),
				IsAdmin:  strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Trim-Isadmin")), "true"),
			}, true
		}
		// Fallback on Unix socket only if valid LAN bearer token explicitly presented (useful for local CLI checks).
	}

	// Never trust X-Trim-* headers on non-gateway TCP listener!
	token := extractBearerToken(r)
	if token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.lanToken)) == 1 {
		return authContext{
			Mode:     "lan-token",
			UserID:   "lan-token",
			Username: "lan-client",
			IsAdmin:  true,
		}, true
	}
	return authContext{}, false
}

func extractBearerToken(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	if t := strings.TrimSpace(r.Header.Get("X-Lab-Token")); t != "" {
		return t
	}
	// Allow query token ONLY on WebSocket upgrade where browser WebSocket API cannot set Authorization header.
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return strings.TrimSpace(r.URL.Query().Get("lab_token"))
	}
	return ""
}

func (s *Server) stripPrefix(p string) string {
	if p == s.cfg.GatewayPrefix {
		return "/"
	}
	if strings.HasPrefix(p, s.cfg.GatewayPrefix+"/") {
		return strings.TrimPrefix(p, s.cfg.GatewayPrefix)
	}
	return p
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		http.Error(w, "ui asset missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request, ac authContext) {
	s.pruneExpiredRooms()
	cpuPct, memMB, goroutines := s.sampler.Sample()
	fnID := s.cfg.FNIDOverride
	if fnID == "" {
		fnID = ReadLocalFNID(r.Context())
	}
	s.roomsMu.Lock()
	roomCount := len(s.rooms)
	s.roomsMu.Unlock()

	resp := protocol.HealthResponse{
		OK:               true,
		App:              AppName,
		Version:          AppVersion,
		ServerTime:       time.Now().UTC(),
		UptimeSeconds:    time.Since(s.startedAt).Seconds(),
		AuthMode:         ac.Mode,
		UserID:           ac.UserID,
		Username:         ac.Username,
		IsAdmin:          ac.IsAdmin,
		FNID:             fnID,
		ActiveWS:         s.activeWS.Load(),
		ActiveRooms:      roomCount,
		TotalDisconnects: s.totalDisconnects.Load(),
		BytesIn:          s.bytesIn.Load(),
		BytesOut:         s.bytesOut.Load(),
		CPUPercent:       cpuPct,
		MemoryMB:         memMB,
		Goroutines:       goroutines,
		GatewayPrefix:    s.cfg.GatewayPrefix,
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthCheck(w http.ResponseWriter, r *http.Request, ac authContext) {
	payload := map[string]any{
		"ok":         true,
		"auth_mode":  ac.Mode,
		"user_id":    ac.UserID,
		"username":   ac.Username,
		"is_admin":   ac.IsAdmin,
		"server_now": time.Now().UTC(),
	}
	// Expose LAN bearer token ONLY to an authenticated NAS admin browsing via Unified Gateway so they can run LAN benchmarks.
	if ac.Mode == "fnos-gateway" && ac.IsAdmin {
		payload["lan_token"] = s.lanToken
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleEcho(w http.ResponseWriter, r *http.Request, ac authContext) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "read body failed"})
		return
	}
	s.bytesIn.Add(int64(len(raw)))

	var req protocol.EchoRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
		return
	}
	sum := sha256.Sum256([]byte(req.Payload))
	resp := protocol.EchoResponse{
		OK:            true,
		ClientTimeNs:  req.ClientTimeNs,
		ServerTimeNs:  time.Now().UnixNano(),
		PayloadBytes:  len(req.Payload),
		PayloadSHA256: hex.EncodeToString(sum[:]),
		UserID:        ac.UserID,
		AuthMode:      ac.Mode,
	}
	outBytes, _ := json.Marshal(resp)
	s.bytesOut.Add(int64(len(outBytes)))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(outBytes)
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request, download bool) {
	s.logsMu.Lock()
	snapshot := make([]logEntry, len(s.logs))
	copy(snapshot, s.logs)
	s.logsMu.Unlock()

	if download {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="fn-connect-lab-%s.log"`, time.Now().Format("20060102-150405")))
		for _, e := range snapshot {
			fmt.Fprintf(w, "%s [%s] %s: %s\n", e.Time.Format(time.RFC3339Nano), e.Level, e.Event, e.Message)
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "logs": snapshot})
}

func (s *Server) handleListRooms(w http.ResponseWriter, r *http.Request, ac authContext) {
	s.pruneExpiredRooms()
	s.roomsMu.Lock()
	list := make([]protocol.RoomInfo, 0, len(s.rooms))
	for _, rm := range s.rooms {
		if ac.IsAdmin || rm.ownerUID == ac.UserID {
			list = append(list, rm.snapshot(false))
		}
	}
	s.roomsMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rooms": list})
}

func (s *Server) handleCreateRoom(w http.ResponseWriter, r *http.Request, ac authContext) {
	s.pruneExpiredRooms()
	var req protocol.CreateRoomRequest
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req)
	}
	if req.QueueDepth <= 0 {
		req.QueueDepth = defaultQueueCap
	}
	if req.QueueDepth > maxQueueCap {
		req.QueueDepth = maxQueueCap
	}
	ttl := defaultRoomTTL
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
		if ttl > maxRoomTTL {
			ttl = maxRoomTTL
		}
		if ttl < time.Minute {
			ttl = time.Minute
		}
	}
	name := strings.TrimSpace(req.Name)
	if len(name) > 48 {
		name = name[:48]
	}

	s.roomsMu.Lock()
	if len(s.rooms) >= maxActiveRooms {
		s.roomsMu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "max active relay rooms reached"})
		return
	}
	id := randomHex(6)
	token := randomHex(24)
	if name == "" {
		name = "room-" + id[:6]
	}
	now := time.Now().UTC()
	rm := &relayRoom{
		id:         id,
		name:       name,
		token:      token,
		ownerUID:   ac.UserID,
		createdAt:  now,
		expiresAt:  now.Add(ttl),
		dropOldest: req.DropOldest,
		queueDepth: req.QueueDepth,
	}
	s.rooms[id] = rm
	s.roomsMu.Unlock()

	s.logf("INFO", "room.create", "created room %s by uid=%s (drop_oldest=%v, queue=%d)", id, ac.UserID, req.DropOldest, req.QueueDepth)
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "room": rm.snapshot(true)})
}

func (s *Server) handleDeleteRoom(w http.ResponseWriter, r *http.Request, ac authContext, roomID string) {
	s.roomsMu.Lock()
	rm, ok := s.rooms[roomID]
	if !ok {
		s.roomsMu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "room not found"})
		return
	}
	if !ac.IsAdmin && rm.ownerUID != ac.UserID {
		s.roomsMu.Unlock()
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "forbidden"})
		return
	}
	delete(s.rooms, roomID)
	s.roomsMu.Unlock()

	rm.mu.Lock()
	if rm.peerA != nil {
		rm.peerA.cancel()
	}
	if rm.peerB != nil {
		rm.peerB.cancel()
	}
	rm.mu.Unlock()
	s.logf("INFO", "room.delete", "deleted room %s by uid=%s", roomID, ac.UserID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) acceptWS(w http.ResponseWriter, r *http.Request) (*websocket.Conn, error) {
	if s.activeWS.Add(1) > maxConcurrentWS {
		s.activeWS.Add(-1)
		http.Error(w, "too many websocket connections", http.StatusTooManyRequests)
		return nil, errors.New("max websocket connections exceeded")
	}
	// FN Connect rewrites Host header during edge relay, so Origin==Host check must be disabled;
	// access control is strictly enforced prior to upgrade via X-Trim-Userid or LAN Bearer token.
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
		CompressionMode:    websocket.CompressionDisabled,
	})
	if err != nil {
		s.activeWS.Add(-1)
		return nil, err
	}
	conn.SetReadLimit(protocol.MaxFrameSize)
	return conn, nil
}

func (s *Server) releaseWS(reason string) {
	s.activeWS.Add(-1)
	if reason != "" {
		s.totalDisconnects.Add(1)
	}
}

func (s *Server) handleWSEcho(w http.ResponseWriter, r *http.Request, ac authContext) {
	conn, err := s.acceptWS(w, r)
	if err != nil {
		return
	}
	s.logf("INFO", "ws.echo.open", "uid=%s mode=%s", ac.UserID, ac.Mode)
	abnormal := true
	defer func() {
		conn.Close(websocket.StatusNormalClosure, "bye")
		if abnormal {
			s.releaseWS("echo-closed")
		} else {
			s.releaseWS("")
		}
		s.logf("INFO", "ws.echo.close", "uid=%s", ac.UserID)
	}()

	ctx := r.Context()
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			if websocket.CloseStatus(err) == websocket.StatusNormalClosure || websocket.CloseStatus(err) == websocket.StatusGoingAway {
				abnormal = false
			}
			return
		}
		s.bytesIn.Add(int64(len(data)))

		out := data
		if typ == websocket.MessageBinary && len(data) >= protocol.FrameHeaderSize {
			if h, payload, err := protocol.DecodeFrame(data); err == nil && h.Kind == protocol.FrameKindProbeReq {
				h.Kind = protocol.FrameKindProbeResp
				h.EchoTimeNs = time.Now().UnixNano()
				out = protocol.EncodeFrame(nil, h, payload)
			}
		}
		wCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = conn.Write(wCtx, typ, out)
		cancel()
		if err != nil {
			return
		}
		s.bytesOut.Add(int64(len(out)))
	}
}

func (s *Server) handleWSStream(w http.ResponseWriter, r *http.Request, ac authContext) {
	q := r.URL.Query()
	dir := strings.ToLower(strings.TrimSpace(q.Get("dir")))
	if dir == "" {
		dir = "bi"
	}
	if dir != "up" && dir != "down" && dir != "bi" {
		http.Error(w, "invalid dir (expected up|down|bi)", http.StatusBadRequest)
		return
	}
	mbps := parseFloatBounded(q.Get("mbps"), 2.0, 0.1, 40.0)
	durationSec := parseIntBounded(q.Get("duration"), 10, 1, 86400)
	frameBytes := parseIntBounded(q.Get("frame_bytes"), 1200, 256, 60000)
	simVideo := q.Get("video") == "1" || strings.EqualFold(q.Get("video"), "true")
	fps := parseIntBounded(q.Get("fps"), 30, 5, 120)

	conn, err := s.acceptWS(w, r)
	if err != nil {
		return
	}
	s.logf("INFO", "ws.stream.open", "uid=%s dir=%s mbps=%.2f dur=%ds frame=%dB video=%v", ac.UserID, dir, mbps, durationSec, frameBytes, simVideo)
	abnormal := true
	defer func() {
		conn.Close(websocket.StatusNormalClosure, "stream complete")
		if abnormal {
			s.releaseWS("stream-closed")
		} else {
			s.releaseWS("")
		}
		s.logf("INFO", "ws.stream.close", "uid=%s dir=%s", ac.UserID, dir)
	}()

	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(durationSec+5)*time.Second)
	defer cancel()

	writeMu := sync.Mutex{}
	writeFrame := func(typ websocket.MessageType, data []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		wCtx, c := context.WithTimeout(ctx, 10*time.Second)
		defer c()
		if err := conn.Write(wCtx, typ, data); err != nil {
			return err
		}
		s.bytesOut.Add(int64(len(data)))
		return nil
	}

	var wg sync.WaitGroup
	// Downlink generator for "down" and "bi"
	if dir == "down" || dir == "bi" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload := make([]byte, frameBytes)
			for i := range payload {
				payload[i] = byte(i & 0xFF)
			}
			endAt := time.Now().Add(time.Duration(durationSec) * time.Second)
			var seq uint64
			bytesPerSec := (mbps * 1_000_000.0) / 8.0
			started := time.Now()
			var sentBytes int64
			var buf []byte

			for time.Now().Before(endAt) {
				select {
				case <-ctx.Done():
					return
				default:
				}
				seq++
				kind := protocol.FrameKindData
				curSize := frameBytes
				if simVideo {
					if seq%uint64(fps*2) == 1 {
						kind = protocol.FrameKindVideoKey
						curSize = minInt(frameBytes*3, 56000)
					} else {
						kind = protocol.FrameKindVideoP
					}
					if len(payload) < curSize {
						payload = make([]byte, curSize)
					}
				}
				buf = protocol.EncodeFrame(buf, protocol.FrameHeader{
					Kind:       kind,
					Flags:      protocol.FlagDropEligible,
					Seq:        seq,
					SendTimeNs: time.Now().UnixNano(),
				}, payload[:curSize])
				if err := writeFrame(websocket.MessageBinary, buf); err != nil {
					cancel()
					return
				}
				sentBytes += int64(len(buf))
				expectedElapsed := time.Duration(float64(sentBytes) / bytesPerSec * float64(time.Second))
				actualElapsed := time.Since(started)
				if wait := expectedElapsed - actualElapsed; wait > time.Millisecond {
					timer := time.NewTimer(wait)
					select {
					case <-ctx.Done():
						timer.Stop()
						return
					case <-timer.C:
					}
				}
			}
			abnormal = false
			// Notify client stream finished cleanly.
			_ = writeFrame(websocket.MessageText, []byte(`{"event":"stream_done"}`))
		}()
	}

	// Reader loop: consumes uplink data & replies to embedded RTT probe requests immediately.
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			if websocket.CloseStatus(err) == websocket.StatusNormalClosure || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				abnormal = false
			}
			cancel()
			break
		}
		s.bytesIn.Add(int64(len(data)))
		if typ == websocket.MessageBinary && len(data) >= protocol.FrameHeaderSize {
			if h, payload, err := protocol.DecodeFrame(data); err == nil && h.Kind == protocol.FrameKindProbeReq {
				h.Kind = protocol.FrameKindProbeResp
				h.EchoTimeNs = time.Now().UnixNano()
				resp := protocol.EncodeFrame(nil, h, payload)
				if err := writeFrame(websocket.MessageBinary, resp); err != nil {
					cancel()
					break
				}
			}
		}
	}
	wg.Wait()
}

func (s *Server) handleWSRelay(w http.ResponseWriter, r *http.Request, ac authContext) {
	q := r.URL.Query()
	roomID := strings.TrimSpace(q.Get("room"))
	roomToken := strings.TrimSpace(q.Get("token"))
	role := strings.ToLower(strings.TrimSpace(q.Get("role")))
	if roomID == "" || roomToken == "" || (role != "a" && role != "b") {
		http.Error(w, "missing or invalid room, token, or role (a|b)", http.StatusBadRequest)
		return
	}

	s.pruneExpiredRooms()
	s.roomsMu.Lock()
	rm, ok := s.rooms[roomID]
	s.roomsMu.Unlock()
	if !ok {
		http.Error(w, "room not found or expired", http.StatusNotFound)
		return
	}
	if subtle.ConstantTimeCompare([]byte(roomToken), []byte(rm.token)) != 1 {
		s.logf("WARN", "ws.relay.auth_fail", "invalid room token for room=%s uid=%s", roomID, ac.UserID)
		http.Error(w, "invalid room token", http.StatusForbidden)
		return
	}

	conn, err := s.acceptWS(w, r)
	if err != nil {
		return
	}

	peerCtx, peerCancel := context.WithCancel(r.Context())
	peer := &relayPeer{
		role:   role,
		uid:    ac.UserID,
		conn:   conn,
		sendCh: make(chan []byte, rm.queueDepth),
		cancel: peerCancel,
	}

	rm.mu.Lock()
	var prev *relayPeer
	if role == "a" {
		prev = rm.peerA
		rm.peerA = peer
	} else {
		prev = rm.peerB
		rm.peerB = peer
	}
	rm.mu.Unlock()
	if prev != nil {
		prev.cancel()
	}

	s.logf("INFO", "ws.relay.join", "room=%s role=%s uid=%s mode=%s", roomID, role, ac.UserID, ac.Mode)

	abnormal := true
	defer func() {
		peerCancel()
		rm.mu.Lock()
		if role == "a" && rm.peerA == peer {
			rm.peerA = nil
		}
		if role == "b" && rm.peerB == peer {
			rm.peerB = nil
		}
		rm.mu.Unlock()
		conn.Close(websocket.StatusNormalClosure, "relay closed")
		if abnormal {
			s.releaseWS("relay-closed")
		} else {
			s.releaseWS("")
		}
		s.logf("INFO", "ws.relay.leave", "room=%s role=%s", roomID, role)
	}()

	// Writer goroutine for this peer
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-peerCtx.Done():
				return
			case msg := <-peer.sendCh:
				wCtx, cancel := context.WithTimeout(peerCtx, 10*time.Second)
				err := conn.Write(wCtx, websocket.MessageBinary, msg)
				cancel()
				if err != nil {
					peerCancel()
					return
				}
				s.bytesOut.Add(int64(len(msg)))
			}
		}
	}()

	// Reader loop: forward binary frames to paired peer with bounded queue & optional oldest-drop
	for {
		typ, data, err := conn.Read(peerCtx)
		if err != nil {
			if websocket.CloseStatus(err) == websocket.StatusNormalClosure || websocket.CloseStatus(err) == websocket.StatusGoingAway {
				abnormal = false
			}
			peerCancel()
			break
		}
		s.bytesIn.Add(int64(len(data)))
		if typ != websocket.MessageBinary {
			continue
		}

		rm.mu.Lock()
		var target *relayPeer
		if role == "a" {
			target = rm.peerB
		} else {
			target = rm.peerA
		}
		rm.mu.Unlock()

		if target == nil {
			if role == "a" {
				rm.droppedAToB.Add(1)
			} else {
				rm.droppedBToA.Add(1)
			}
			continue
		}

		cp := make([]byte, len(data))
		copy(cp, data)

		delivered := false
		select {
		case target.sendCh <- cp:
			delivered = true
		default:
			if rm.dropOldest {
				select {
				case <-target.sendCh:
				default:
				}
				select {
				case target.sendCh <- cp:
					delivered = true
				default:
				}
			}
		}

		if delivered {
			if role == "a" {
				rm.bytesAToB.Add(int64(len(cp)))
				rm.framesAToB.Add(1)
			} else {
				rm.bytesBToA.Add(int64(len(cp)))
				rm.framesBToA.Add(1)
			}
		} else {
			if role == "a" {
				rm.droppedAToB.Add(1)
			} else {
				rm.droppedBToA.Add(1)
			}
		}
	}
	wg.Wait()
}

func (s *Server) pruneExpiredRooms() {
	now := time.Now().UTC()
	s.roomsMu.Lock()
	defer s.roomsMu.Unlock()
	for id, rm := range s.rooms {
		if now.After(rm.expiresAt) {
			rm.mu.Lock()
			if rm.peerA != nil {
				rm.peerA.cancel()
			}
			if rm.peerB != nil {
				rm.peerB.cancel()
			}
			rm.mu.Unlock()
			delete(s.rooms, id)
		}
	}
}

func (s *Server) logf(level, event, format string, args ...any) {
	msg := fnauth.RedactSensitive(fmt.Sprintf(format, args...))
	entry := logEntry{
		Time:    time.Now().UTC(),
		Level:   level,
		Event:   event,
		Message: msg,
	}
	s.logsMu.Lock()
	if len(s.logs) >= maxLogEntries {
		copy(s.logs, s.logs[1:])
		s.logs[len(s.logs)-1] = entry
	} else {
		s.logs = append(s.logs, entry)
	}
	s.logsMu.Unlock()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func parseFloatBounded(raw string, def, minV, maxV float64) float64 {
	if raw == "" {
		return def
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return def
	}
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

func parseIntBounded(raw string, def, minV, maxV int) int {
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
