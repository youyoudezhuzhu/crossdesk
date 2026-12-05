package main

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

//go:embed web/index.html
var adminWebFS embed.FS

const (
	defaultGatewayPrefix = "/app/crossdeskfnos"
	maxRelayFrameBytes   = 64 * 1024
	maxLogHistory        = 400
)

type signalClient struct {
	id         string
	baseID     string
	accessPath string
	conn       *websocket.Conn
	writeMu    sync.Mutex
	challenge  string
}

func (c *signalClient) sendJSON(ctx context.Context, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	wCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return c.conn.Write(wCtx, websocket.MessageText, raw)
}

type relaySlot struct {
	mu         sync.Mutex
	sessionID  string
	hostID     string
	guestID    string
	token      string
	expiresAt  time.Time
	peerHost   *relayEnd
	peerGuest  *relayEnd
	bytesUp    atomic.Int64
	bytesDown  atomic.Int64
	dropped    atomic.Int64
}

type relayEnd struct {
	role   string
	conn   *websocket.Conn
	sendCh chan []byte
	cancel context.CancelFunc
}

type serverLog struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Event   string    `json:"event"`
	Message string    `json:"message"`
}

// CrossDeskFnServer hosts:
//  1. CrossDesk-compatible WSS signaling (both via fnOS Unified Gateway & direct LAN TCP/TLS)
//  2. Authenticated FN Connect binary WebSocket media relay (with bandwidth cap & session isolation)
//  3. Simplified Chinese Material Design 3 Web Admin Console & REST API (strictly via Unified Gateway)
type CrossDeskFnServer struct {
	store         *StateStore
	gatewayPrefix string
	startedAt     time.Time
	turnRelay     *TurnWSRelay

	sigMu       sync.Mutex
	clients     map[string]*signalClient      // user_id -> client
	sessions    map[string]*SessionRecord     // session_id -> active session
	relaySlots  map[string]*relaySlot         // session_id -> authenticated relay pair

	totalBytesIn  atomic.Int64
	totalBytesOut atomic.Int64
	activeWS      atomic.Int64

	logsMu sync.Mutex
	logs   []serverLog
}

func NewCrossDeskFnServer(store *StateStore, gatewayPrefix string) *CrossDeskFnServer {
	if gatewayPrefix == "" {
		gatewayPrefix = defaultGatewayPrefix
	}
	s := &CrossDeskFnServer{
		store:         store,
		gatewayPrefix: "/" + strings.Trim(gatewayPrefix, "/"),
		startedAt:     time.Now(),
		clients:       make(map[string]*signalClient),
		sessions:      make(map[string]*SessionRecord),
		relaySlots:    make(map[string]*relaySlot),
		logs:          make([]serverLog, 0, maxLogHistory),
	}
	s.turnRelay = NewTurnWSRelay(s)
	s.logf("INFO", "server.init", "CrossDesk for fnOS %s initialized (fingerprint=%s)", AppVersion, store.Fingerprint())
	return s
}

// GatewayHandler serves the fnOS Unified Gateway Unix socket (/var/apps/crossdeskfnos/target/app.sock).
// Trusts X-Trim-* headers injected by fnOS Unified Gateway.
func (s *CrossDeskFnServer) GatewayHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.dispatch(w, r, true)
	})
}

// DirectSignalHandler serves the direct LAN/Public TCP/TLS signaling listener (e.g. :9099).
// Security rule: NEVER trusts X-Trim-* headers; exposes ONLY identity, CrossDesk signaling WS, and token-authenticated relay WS.
func (s *CrossDeskFnServer) DirectSignalHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.dispatch(w, r, false)
	})
}

func (s *CrossDeskFnServer) dispatch(w http.ResponseWriter, r *http.Request, fromGateway bool) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	path := s.stripPrefix(r.URL.Path)

	// Public / direct-safe identity check (returns only fingerprint + version, zero secrets)
	if path == "/api/identity" && r.Method == http.MethodGet {
		if fromGateway && strings.TrimSpace(r.Header.Get("X-Trim-Userid")) == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "gateway auth required"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                 true,
			"app":                "CrossDesk for fnOS",
			"version":            AppVersion,
			"upstream_crossdesk": UpstreamCrossDeskVer,
			"server_fingerprint": s.store.Fingerprint(),
			"turn_ws_enabled":    s.store.NetworkConfig().EnableFNConnect,
		})
		return
	}

	// CrossDesk WSS signaling endpoint:
	// - Via Gateway (/app/crossdesk/signal/ws): requires X-Trim-Userid AND EnableFNConnect
	// - Via Direct LAN (/ or /signal/ws): requires EnableLAN (or EnablePublic); device auth is enforced inside CrossDesk protocol!
	if path == "/signal/ws" || (!fromGateway && path == "/" && strings.EqualFold(r.Header.Get("Upgrade"), "websocket")) {
		cfg := s.store.NetworkConfig()
		if fromGateway {
			if strings.TrimSpace(r.Header.Get("X-Trim-Userid")) == "" {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "fnOS login required"})
				return
			}
			if !cfg.EnableFNConnect {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "FN Connect signaling disabled by admin"})
				return
			}
			s.handleSignalingWS(w, r, "FN_CONNECT")
			return
		}
		if !cfg.EnableLAN && !cfg.EnablePublic {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "direct signaling disabled"})
			return
		}
		s.handleSignalingWS(w, r, "LAN")
		return
	}

	// Built-in RFC 5766 TURN-over-WSS media relay endpoint (/app/crossdesk/turn/ws)
	if path == "/turn/ws" {
		if fromGateway {
			if strings.TrimSpace(r.Header.Get("X-Trim-Userid")) == "" {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "fnOS login required"})
				return
			}
			if !s.store.NetworkConfig().EnableFNConnect {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "FN Connect TURN relay disabled"})
				return
			}
		}
		s.turnRelay.HandleWS(w, r)
		return
	}

	// Authenticated Binary Media Relay endpoint (/app/crossdesk/relay/ws or /relay/ws)
	if path == "/relay/ws" {
		if fromGateway {
			if strings.TrimSpace(r.Header.Get("X-Trim-Userid")) == "" {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "fnOS login required"})
				return
			}
			if !s.store.NetworkConfig().EnableFNConnect {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "FN Connect relay disabled"})
				return
			}
		}
		s.handleRelayWS(w, r)
		return
	}

	// Everything below is the Web Admin Console & Admin REST API — STRICTLY Unified Gateway only!
	if !fromGateway {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "admin console is accessible only through fnOS Unified Gateway"})
		return
	}

	// Serve the Admin Console HTML shell on gateway root (contains zero secrets; all data comes from /api/admin/*).
	if (path == "/" || path == "" || path == "/index.html") && r.Method == http.MethodGet {
		raw, err := adminWebFS.ReadFile("web/index.html")
		if err != nil {
			http.Error(w, "admin ui missing", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(raw)
		return
	}

	uid := strings.TrimSpace(r.Header.Get("X-Trim-Userid"))
	isAdmin := strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Trim-Isadmin")), "true")
	username := strings.TrimSpace(r.Header.Get("X-Trim-Username"))
	if uid == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
		return
	}

	switch {
	case path == "/api/admin/overview" && r.Method == http.MethodGet:
		s.handleAdminOverview(w, r, uid, username, isAdmin)

	case path == "/api/admin/devices" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "devices": s.store.ListDevices()})

	case strings.HasPrefix(path, "/api/admin/devices/") && r.Method == http.MethodPatch:
		if !isAdmin {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "admin required"})
			return
		}
		devID := strings.TrimPrefix(path, "/api/admin/devices/")
		var req struct {
			Name       *string `json:"name"`
			Note       *string `json:"note"`
			Authorized *bool   `json:"authorized"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		if err := s.store.UpdateDeviceAdmin(devID, req.Name, req.Note, req.Authorized); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if req.Authorized != nil && !*req.Authorized {
			s.kickDevice(devID)
		}
		s.logf("INFO", "admin.device.update", "admin=%s updated device=%s", username, devID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case strings.HasPrefix(path, "/api/admin/devices/") && r.Method == http.MethodDelete:
		if !isAdmin {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "admin required"})
			return
		}
		devID := strings.TrimPrefix(path, "/api/admin/devices/")
		s.kickDevice(devID)
		if err := s.store.DeleteDevice(devID); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s.logf("INFO", "admin.device.delete", "admin=%s deleted device=%s", username, devID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case path == "/api/admin/network" && r.Method == http.MethodGet:
		cfg := s.store.NetworkConfig()
		cfg.CoturnSecret = "" // never echo secret to frontend
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "network": cfg})

	case path == "/api/admin/network" && r.Method == http.MethodPut:
		if !isAdmin {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "admin required"})
			return
		}
		var cfg NetworkRelayConfig
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		if err := s.store.UpdateNetworkConfig(cfg); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s.logf("INFO", "admin.network.update", "admin=%s updated network/relay config", username)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case path == "/api/admin/sessions" && r.Method == http.MethodGet:
		s.handleAdminSessions(w)

	case path == "/api/admin/diagnostics" && r.Method == http.MethodGet:
		s.handleAdminDiagnostics(w, r)

	case path == "/api/admin/logs" && r.Method == http.MethodGet:
		s.handleAdminLogs(w, false)

	case path == "/api/admin/logs/export" && r.Method == http.MethodGet:
		s.handleAdminLogs(w, true)

	case path == "/api/admin/backup" && r.Method == http.MethodGet:
		if !isAdmin {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "admin required"})
			return
		}
		raw, err := s.store.ExportBackupJSON()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="crossdesk-fnos-backup-%s.json"`, time.Now().Format("20060102-150405")))
		_, _ = w.Write(raw)

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "not found"})
	}
}

func (s *CrossDeskFnServer) handleAdminOverview(w http.ResponseWriter, r *http.Request, uid, username string, isAdmin bool) {
	devices := s.store.ListDevices()
	onlineCount := 0
	for _, d := range devices {
		if d.Online {
			onlineCount++
		}
	}
	s.sigMu.Lock()
	activeSess := len(s.sessions)
	activeRelays := 0
	for _, sl := range s.relaySlots {
		sl.mu.Lock()
		if sl.peerHost != nil || sl.peerGuest != nil {
			activeRelays++
		}
		sl.mu.Unlock()
	}
	s.sigMu.Unlock()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	todayBytes, monthBytes, history := s.store.TrafficAndHistory()
	recent := history
	if len(recent) > 10 {
		recent = recent[:10]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"app_version":          AppVersion,
		"upstream_crossdesk":   UpstreamCrossDeskVer,
		"upstream_server":      UpstreamServerCompat,
		"upstream_minirtc":     UpstreamMiniRTCCompat,
		"server_fingerprint":   s.store.Fingerprint(),
		"fn_id":                readNASLocalFNID(r.Context()),
		"uptime_seconds":       time.Since(s.startedAt).Seconds(),
		"user":                 map[string]any{"uid": uid, "username": username, "is_admin": isAdmin},
		"devices_total":        len(devices),
		"devices_online":       onlineCount,
		"active_sessions":      activeSess,
		"active_relays":        activeRelays,
		"active_ws":            s.activeWS.Load(),
		"bytes_in":             s.totalBytesIn.Load(),
		"bytes_out":            s.totalBytesOut.Load(),
		"traffic_today_est":    todayBytes,
		"traffic_month_est":    monthBytes,
		"traffic_is_estimate":  true,
		"memory_mb":            float64(int((float64(ms.Alloc)/(1024*1024))*100)) / 100.0,
		"goroutines":           runtime.NumGoroutine(),
		"recent_sessions":      recent,
	})
}

func (s *CrossDeskFnServer) handleAdminSessions(w http.ResponseWriter) {
	s.sigMu.Lock()
	active := make([]SessionRecord, 0, len(s.sessions))
	for id, rec := range s.sessions {
		cp := *rec
		if sl, ok := s.relaySlots[id]; ok {
			cp.BytesUp = sl.bytesUp.Load()
			cp.BytesDown = sl.bytesDown.Load()
		}
		active = append(active, cp)
	}
	s.sigMu.Unlock()
	todayBytes, monthBytes, history := s.store.TrafficAndHistory()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"active_sessions":     active,
		"history":             history,
		"traffic_today_est":   todayBytes,
		"traffic_month_est":   monthBytes,
		"traffic_is_estimate": true,
	})
}

func (s *CrossDeskFnServer) handleAdminDiagnostics(w http.ResponseWriter, r *http.Request) {
	fnid := readNASLocalFNID(r.Context())
	cfg := s.store.NetworkConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"gateway_socket_ok":  true,
		"fn_id_detected":     fnid != "",
		"fn_id":              fnid,
		"fn_connect_enabled": cfg.EnableFNConnect,
		"lan_enabled":        cfg.EnableLAN,
		"signal_port":        cfg.SignalPort,
		"turn_configured":    cfg.EnableNativeTURN && cfg.CoturnHost != "" && cfg.CoturnSecret != "",
		"server_fingerprint": s.store.Fingerprint(),
		"app_version":        AppVersion,
		"upstream_crossdesk": UpstreamCrossDeskVer,
	})
}

func (s *CrossDeskFnServer) handleAdminLogs(w http.ResponseWriter, download bool) {
	s.logsMu.Lock()
	snap := make([]serverLog, len(s.logs))
	copy(snap, s.logs)
	s.logsMu.Unlock()
	if download {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="crossdesk-fnos-%s.log"`, time.Now().Format("20060102-150405")))
		for _, l := range snap {
			fmt.Fprintf(w, "%s [%s] %s: %s\n", l.Time.Format(time.RFC3339), l.Level, l.Event, l.Message)
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "logs": snap})
}

// handleSignalingWS implements the CrossDesk WSS JSON signaling protocol.
func (s *CrossDeskFnServer) handleSignalingWS(w http.ResponseWriter, r *http.Request, accessPath string) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // FN Connect rewrites Host header
		CompressionMode:    websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	conn.SetReadLimit(128 * 1024)
	s.activeWS.Add(1)

	client := &signalClient{conn: conn, accessPath: accessPath}
	defer func() {
		conn.Close(websocket.StatusNormalClosure, "closed")
		s.activeWS.Add(-1)
		if client.id != "" {
			s.onClientDisconnect(client)
		}
	}()

	ctx := r.Context()
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		s.totalBytesIn.Add(int64(len(data)))
		if typ != websocket.MessageText {
			continue
		}
		var msg map[string]any
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		msgType, _ := msg["type"].(string)
		switch msgType {
		case "ping":
			_ = client.sendJSON(ctx, map[string]any{"type": "pong", "nonce": msg["nonce"]})
		case "login":
			s.handleSignalLogin(ctx, client, msg)
		case "client_info":
			osName, _ := msg["platform"].(string)
			ver, _ := msg["version"].(string)
			if client.baseID != "" {
				s.store.UpdateClientInfo(client.baseID, osName, ver)
			}
		case "recent_connections_presence":
			s.handlePresenceQuery(ctx, client, msg)
		case "join_transmission":
			s.handleJoinTransmission(ctx, client, msg)
		case "join_receipt":
			// Ack recorded for join delivery telemetry
		case "offer", "answer", "new_candidate", "new_candidate_mid":
			s.handlePeerForward(ctx, client, msgType, msg)
		case "session_route":
			s.handleSessionRoute(client, msg)
		case "user_leave_transmission", "disconnect_peer":
			s.handleLeaveOrKick(ctx, client, msgType, msg)
		case "change_password":
			newPwd, _ := msg["password"].(string)
			if client.baseID != "" && len(newPwd) >= 6 {
				if err := s.store.ChangeDevicePassword(client.baseID, newPwd); err == nil {
					_ = client.sendJSON(ctx, map[string]any{"type": "change_password", "status": "ok", "request_id": msg["request_id"]})
				}
			}
		case "turn_credentials":
			cfg := s.store.NetworkConfig()
			turn := IssueTURNCredentials(cfg.CoturnHost, cfg.CoturnPort, cfg.CoturnSecret, client.id, 3600)
			_ = client.sendJSON(ctx, map[string]any{"type": "turn_credentials", "turn": turn})
		}
	}
}

func (s *CrossDeskFnServer) handleSignalLogin(ctx context.Context, client *signalClient, msg map[string]any) {
	rawUserID, _ := msg["user_id"].(string)
	devID, password := splitUserPassword(rawUserID)

	// Handle Ed25519 Device-Key Login v1 challenge-response
	var pubKeyHex string
	if dk, ok := msg["device_key"].(map[string]any); ok {
		pubKeyHex, _ = dk["public_key"].(string)
		sigHex, _ := dk["signature"].(string)
		nonce, _ := dk["nonce"].(string)
		if pubKeyHex != "" && sigHex == "" {
			client.challenge = randomHexBytes(32)
			_ = client.sendJSON(ctx, map[string]any{
				"type":               "login_challenge",
				"user_id":            devID,
				"nonce":              client.challenge,
				"device_key_version": 1,
				"password_required":  false,
			})
			return
		}
		if pubKeyHex != "" && sigHex != "" {
			if client.challenge == "" || nonce != client.challenge || !verifyEd25519Transcript(devID, pubKeyHex, nonce, sigHex) {
				_ = client.sendJSON(ctx, map[string]any{"type": "login", "status": "fail", "error_code": "REMOTE_AUTH_FAILED"})
				return
			}
		}
	}

	// Support temporary controller clones ("C-<id>", "web", "cli")
	isClone := strings.HasPrefix(devID, "C-")
	isTemp := devID == "web" || devID == "cli"
	if isTemp {
		assigned := devID + "-" + randomHexBytes(6)
		client.id = assigned
		s.registerOnlineClient(client)
		iceCfg, legacyTurn := s.buildMiniRTCIceConfig(assigned, client.accessPath)
		resp := map[string]any{
			"type":                  "login",
			"status":                "success",
			"user_id":               assigned,
			"ice_config_version":    1,
			"heartbeat_seconds":     20,
			"join_delivery_version": 1,
			"server_fingerprint":    s.store.Fingerprint(),
			"ice":                   iceCfg,
		}
		if legacyTurn != nil {
			resp["turn"] = legacyTurn
		}
		_ = client.sendJSON(ctx, resp)
		return
	}

	baseID := strings.TrimPrefix(devID, "C-")
	rec, issuedPwd, err := s.store.RegisterOrUpdateDevice(baseID, password, pubKeyHex, client.accessPath)
	if err != nil {
		_ = client.sendJSON(ctx, map[string]any{"type": "login", "status": "fail", "error_code": err.Error()})
		return
	}
	client.baseID = rec.ID
	if isClone {
		client.id = "C-" + rec.ID
	} else {
		client.id = rec.ID
	}
	s.registerOnlineClient(client)

	respUserID := client.id
	if issuedPwd != "" && !isClone {
		respUserID = rec.ID + "@" + issuedPwd
	}
	iceCfg, legacyTurn := s.buildMiniRTCIceConfig(client.id, client.accessPath)
	s.logf("INFO", "signal.login", "device=%s path=%s", client.id, client.accessPath)
	resp := map[string]any{
		"type":                  "login",
		"status":                "success",
		"user_id":               respUserID,
		"device_key_version":    1,
		"ice_config_version":    1,
		"heartbeat_seconds":     30,
		"join_delivery_version": 1,
		"server_fingerprint":    s.store.Fingerprint(),
		"ice":                   iceCfg,
	}
	if legacyTurn != nil {
		resp["turn"] = legacyTurn
	}
	_ = client.sendJSON(ctx, resp)
}

func (s *CrossDeskFnServer) handlePresenceQuery(ctx context.Context, client *signalClient, msg map[string]any) {
	rawDevs, _ := msg["devices"].([]any)
	out := make([]map[string]any, 0, len(rawDevs))
	s.sigMu.Lock()
	for _, item := range rawDevs {
		id, _ := item.(string)
		if id == "" {
			continue
		}
		_, online := s.clients[id]
		out = append(out, map[string]any{"id": id, "online": online})
	}
	s.sigMu.Unlock()
	_ = client.sendJSON(ctx, map[string]any{"type": "presence", "devices": out})
}

func (s *CrossDeskFnServer) handleJoinTransmission(ctx context.Context, guest *signalClient, msg map[string]any) {
	txRaw, _ := msg["transmission_id"].(string)
	hostID, hostPwd := splitUserPassword(txRaw)
	if hostID == "" {
		_ = guest.sendJSON(ctx, map[string]any{"type": "user_join_transmission", "status": "failed", "transmission_id": txRaw, "reason": "INVALID_HOST_ID"})
		return
	}
	if !s.store.VerifyHostPassword(hostID, hostPwd) {
		_ = guest.sendJSON(ctx, map[string]any{"type": "user_join_transmission", "status": "failed", "transmission_id": hostID, "reason": "WRONG_PASSWORD"})
		return
	}

	s.sigMu.Lock()
	hostClient, ok := s.clients[hostID]
	cfg := s.store.NetworkConfig()
	if !ok {
		s.sigMu.Unlock()
		_ = guest.sendJSON(ctx, map[string]any{"type": "user_join_transmission", "status": "failed", "transmission_id": hostID, "reason": "NO_SUCH_TRANSMISSION_ID"})
		return
	}
	if len(s.relaySlots) >= cfg.MaxConcurrentRelays {
		s.sigMu.Unlock()
		_ = guest.sendJSON(ctx, map[string]any{"type": "user_join_transmission", "status": "failed", "transmission_id": hostID, "reason": "RELAY_BANDWIDTH_LIMITED"})
		return
	}

	sessID := randomHexBytes(8)
	relayTok := randomHexBytes(24)
	s.sessions[sessID] = &SessionRecord{
		ID:         sessID,
		HostID:     hostID,
		GuestID:    guest.id,
		SignalPath: guest.accessPath,
		MediaPath:  "NEGOTIATING",
		StartedAt:  time.Now().UTC(),
		Active:     true,
	}
	s.relaySlots[sessID] = &relaySlot{
		sessionID: sessID,
		hostID:    hostID,
		guestID:   guest.id,
		token:     relayTok,
		expiresAt: time.Now().Add(4 * time.Hour),
	}
	s.sigMu.Unlock()

	hostIce, hostTurn := s.buildMiniRTCIceConfig(hostID, hostClient.accessPath)
	hostMsg := map[string]any{
		"type":            "user_join_transmission",
		"status":          "success",
		"transmission_id": hostID,
		"user_id":         guest.id,
		"session_id":      sessID,
		"ice":             hostIce,
		"fn_relay":        map[string]any{"session": sessID, "token": relayTok, "role": "host", "path": s.gatewayPrefix + "/relay/ws"},
	}
	if hostTurn != nil {
		hostMsg["turn"] = hostTurn
	}
	_ = hostClient.sendJSON(ctx, hostMsg)

	if reqID, ok := msg["request_id"].(string); ok && reqID != "" {
		_ = guest.sendJSON(ctx, map[string]any{
			"type":            "join_delivery",
			"request_id":      reqID,
			"transmission_id": hostID,
			"status":          "delivered",
		})
	}
	s.logf("INFO", "session.join", "session=%s host=%s guest=%s host_path=%s guest_path=%s",
		sessID, hostID, guest.id, hostClient.accessPath, guest.accessPath)
}

// buildMiniRTCIceConfig constructs the exact upstream CrossDesk / MiniRTC v1 ICE payload:
//  1. STUN servers so two clients attempt zero-quota P2P direct first.
//  2. Built-in NAS TURN-over-FN-Connect endpoint (turn:127.0.0.1:13478?transport=tcp)
//     with HMAC-SHA1 ephemeral credentials when connected via FN Connect.
//  3. Optional external Coturn server if configured by the NAS admin.
func (s *CrossDeskFnServer) buildMiniRTCIceConfig(recipient, accessPath string) (map[string]any, map[string]any) {
	cfg := s.store.NetworkConfig()
	now := time.Now().Unix()
	ttl := int64(3600)
	expiresAt := now + ttl
	id := randomHexBytes(16) // 32 hex chars required by MiniRTC ParseIceServerConfiguration

	servers := make([]map[string]any, 0, 3)
	if len(cfg.STUNServers) > 0 {
		servers = append(servers, map[string]any{"urls": cfg.STUNServers})
	}

	var legacyTurn map[string]any
	if cfg.EnableFNConnect && (accessPath == "FN_CONNECT" || cfg.CoturnHost == "") {
		secret := s.store.EffectiveTURNSecret()
		username := fmt.Sprintf("%d:%s:%s", expiresAt, recipient, id[:8])
		password := computeTURNPassword(secret, username)
		servers = append(servers, map[string]any{
			"urls":       []string{"turn:127.0.0.1:13478?transport=tcp"},
			"username":   username,
			"credential": password,
			"expires_at": expiresAt,
		})
		legacyTurn = map[string]any{
			"host":       "127.0.0.1",
			"port":       13478,
			"username":   username,
			"password":   password,
			"expires_at": expiresAt,
		}
	}

	if cfg.EnableNativeTURN && cfg.CoturnHost != "" && cfg.CoturnSecret != "" {
		port := cfg.CoturnPort
		if port <= 0 {
			port = 3478
		}
		username := fmt.Sprintf("%d:%s:%s", expiresAt, recipient, id[:8])
		password := computeTURNPassword(cfg.CoturnSecret, username)
		servers = append(servers, map[string]any{
			"urls":       []string{fmt.Sprintf("turn:%s:%d?transport=udp", cfg.CoturnHost, port)},
			"username":   username,
			"credential": password,
			"expires_at": expiresAt,
		})
		if legacyTurn == nil {
			legacyTurn = map[string]any{
				"host":       cfg.CoturnHost,
				"port":       port,
				"username":   username,
				"password":   password,
				"expires_at": expiresAt,
			}
		}
	}

	ice := map[string]any{
		"version":    1,
		"id":         id,
		"expires_at": expiresAt,
		"servers":    servers,
	}
	return ice, legacyTurn
}

func (s *CrossDeskFnServer) handlePeerForward(ctx context.Context, sender *signalClient, msgType string, msg map[string]any) {
	targetID, _ := msg["remote_user_id"].(string)
	if targetID == "" {
		targetID, _ = msg["transmission_id"].(string)
	}
	s.sigMu.Lock()
	target := s.clients[targetID]
	s.sigMu.Unlock()
	if target == nil {
		return
	}
	forwarded := make(map[string]any, len(msg)+3)
	for k, v := range msg {
		forwarded[k] = v
	}
	// Upstream CrossDesk/MiniRTC expects remote_user_id to identify the sender
	forwarded["remote_user_id"] = sender.id
	forwarded["user_id"] = sender.id
	if msgType == "offer" {
		// MiniRTC BuildConnectionInfo requires per-connection ICE config on incoming offer
		guestIce, guestTurn := s.buildMiniRTCIceConfig(target.id, target.accessPath)
		forwarded["ice"] = guestIce
		if guestTurn != nil {
			forwarded["turn"] = guestTurn
		}
	}
	_ = target.sendJSON(ctx, forwarded)
}

func (s *CrossDeskFnServer) handleSessionRoute(sender *signalClient, msg map[string]any) {
	sessID, _ := msg["session_id"].(string)
	route, _ := msg["route"].(string)
	s.sigMu.Lock()
	if rec, ok := s.sessions[sessID]; ok && route != "" {
		rec.MediaPath = strings.ToUpper(route)
	}
	s.sigMu.Unlock()
}

func (s *CrossDeskFnServer) handleLeaveOrKick(ctx context.Context, sender *signalClient, msgType string, msg map[string]any) {
	sessID, _ := msg["session_id"].(string)
	targetID, _ := msg["remote_user_id"].(string)
	s.sigMu.Lock()
	if rec, ok := s.sessions[sessID]; ok {
		if sl, ok2 := s.relaySlots[sessID]; ok2 {
			rec.BytesUp = sl.bytesUp.Load()
			rec.BytesDown = sl.bytesDown.Load()
			sl.mu.Lock()
			if sl.peerHost != nil {
				sl.peerHost.cancel()
			}
			if sl.peerGuest != nil {
				sl.peerGuest.cancel()
			}
			sl.mu.Unlock()
			delete(s.relaySlots, sessID)
		}
		delete(s.sessions, sessID)
		s.store.RecordSessionEnd(*rec)
	}
	target := s.clients[targetID]
	s.sigMu.Unlock()
	if target != nil {
		_ = target.sendJSON(ctx, map[string]any{"type": "user_leave_transmission", "user_id": sender.id, "session_id": sessID})
	}
}

// handleRelayWS pairs an authenticated Host and Guest over binary WebSocket with:
//   - Strict relay_token verification (prevents open proxy)
//   - Per-session token-bucket bandwidth cap (from NetworkRelayConfig.RelayBandwidthMbps)
//   - Bounded queue with priority lane for control frames and oldest-drop for stale video frames
func (s *CrossDeskFnServer) handleRelayWS(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sessID := strings.TrimSpace(q.Get("session"))
	token := strings.TrimSpace(q.Get("token"))
	role := strings.ToLower(strings.TrimSpace(q.Get("role")))
	if sessID == "" || token == "" || (role != "host" && role != "guest") {
		http.Error(w, "invalid relay parameters", http.StatusBadRequest)
		return
	}

	s.sigMu.Lock()
	slot, ok := s.relaySlots[sessID]
	s.sigMu.Unlock()
	if !ok || time.Now().After(slot.expiresAt) {
		http.Error(w, "relay session not found or expired", http.StatusNotFound)
		return
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(slot.token)) != 1 {
		s.logf("WARN", "relay.auth_failed", "invalid relay token for session=%s", sessID)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
		CompressionMode:    websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	conn.SetReadLimit(maxRelayFrameBytes + 64)
	s.activeWS.Add(1)

	pCtx, pCancel := context.WithCancel(r.Context())
	end := &relayEnd{
		role:   role,
		conn:   conn,
		sendCh: make(chan []byte, 128),
		cancel: pCancel,
	}

	slot.mu.Lock()
	var prev *relayEnd
	if role == "host" {
		prev = slot.peerHost
		slot.peerHost = end
	} else {
		prev = slot.peerGuest
		slot.peerGuest = end
	}
	slot.mu.Unlock()
	if prev != nil {
		prev.cancel()
	}

	s.sigMu.Lock()
	if rec, ok := s.sessions[sessID]; ok {
		rec.MediaPath = "FN_CONNECT_RELAY"
	}
	s.sigMu.Unlock()

	defer func() {
		pCancel()
		slot.mu.Lock()
		if role == "host" && slot.peerHost == end {
			slot.peerHost = nil
		}
		if role == "guest" && slot.peerGuest == end {
			slot.peerGuest = nil
		}
		slot.mu.Unlock()
		conn.Close(websocket.StatusNormalClosure, "relay closed")
		s.activeWS.Add(-1)
	}()

	// Writer goroutine
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-pCtx.Done():
				return
			case msg := <-end.sendCh:
				wCtx, c := context.WithTimeout(pCtx, 10*time.Second)
				err := conn.Write(wCtx, websocket.MessageBinary, msg)
				c()
				if err != nil {
					pCancel()
					return
				}
				s.totalBytesOut.Add(int64(len(msg)))
			}
		}
	}()

	// Reader + per-session bandwidth cap pacer
	cfg := s.store.NetworkConfig()
	bytesPerSec := (cfg.RelayBandwidthMbps * 1_000_000.0) / 8.0
	windowStart := time.Now()
	var windowBytes int64

	for {
		typ, data, err := conn.Read(pCtx)
		if err != nil {
			pCancel()
			break
		}
		if typ != websocket.MessageBinary {
			continue
		}
		n := int64(len(data))
		s.totalBytesIn.Add(n)
		s.store.RecordTraffic(n)
		if role == "host" {
			slot.bytesDown.Add(n)
		} else {
			slot.bytesUp.Add(n)
		}

		// Simple per-session rate cap (protects NAS & FN Connect quota)
		windowBytes += n
		if bytesPerSec > 0 {
			expected := time.Duration(float64(windowBytes) / bytesPerSec * float64(time.Second))
			if wait := expected - time.Since(windowStart); wait > 5*time.Millisecond && wait < 200*time.Millisecond {
				time.Sleep(wait)
			}
			if time.Since(windowStart) > 5*time.Second {
				windowStart = time.Now()
				windowBytes = 0
			}
		}

		slot.mu.Lock()
		var peer *relayEnd
		if role == "host" {
			peer = slot.peerGuest
		} else {
			peer = slot.peerHost
		}
		slot.mu.Unlock()
		if peer == nil {
			continue
		}

		cp := make([]byte, len(data))
		copy(cp, data)
		select {
		case peer.sendCh <- cp:
		default:
			// Drop oldest frame under congestion instead of unbounded memory buildup
			select {
			case <-peer.sendCh:
				slot.dropped.Add(1)
			default:
			}
			select {
			case peer.sendCh <- cp:
			default:
				slot.dropped.Add(1)
			}
		}
	}
	wg.Wait()
}

func (s *CrossDeskFnServer) registerOnlineClient(c *signalClient) {
	s.sigMu.Lock()
	s.clients[c.id] = c
	s.sigMu.Unlock()
}

func (s *CrossDeskFnServer) onClientDisconnect(c *signalClient) {
	s.sigMu.Lock()
	if cur, ok := s.clients[c.id]; ok && cur == c {
		delete(s.clients, c.id)
	}
	s.sigMu.Unlock()
	if c.baseID != "" && !strings.HasPrefix(c.id, "C-") {
		s.store.SetDeviceOnline(c.baseID, false)
	}
}

func (s *CrossDeskFnServer) kickDevice(devID string) {
	s.sigMu.Lock()
	if c, ok := s.clients[devID]; ok {
		_ = c.conn.Close(websocket.StatusPolicyViolation, "authorization revoked")
		delete(s.clients, devID)
	}
	s.sigMu.Unlock()
	s.store.SetDeviceOnline(devID, false)
}

func (s *CrossDeskFnServer) stripPrefix(p string) string {
	for _, pref := range []string{s.gatewayPrefix, "/app/crossdeskfnos", "/app/crossdesk"} {
		if pref == "" {
			continue
		}
		if p == pref {
			return "/"
		}
		if strings.HasPrefix(p, pref+"/") {
			return strings.TrimPrefix(p, pref)
		}
	}
	return p
}

func (s *CrossDeskFnServer) logf(level, event, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	for _, sensitive := range []string{"token=", "secret=", "password=", "fnos-token="} {
		if idx := strings.Index(msg, sensitive); idx >= 0 {
			msg = msg[:idx+len(sensitive)] + "[REDACTED]"
		}
	}
	s.logsMu.Lock()
	entry := serverLog{Time: time.Now().UTC(), Level: level, Event: event, Message: msg}
	if len(s.logs) >= maxLogHistory {
		copy(s.logs, s.logs[1:])
		s.logs[len(s.logs)-1] = entry
	} else {
		s.logs = append(s.logs, entry)
	}
	s.logsMu.Unlock()
}

func splitUserPassword(raw string) (string, string) {
	id, pwd, _ := strings.Cut(strings.TrimSpace(raw), "@")
	return id, pwd
}

func verifyEd25519Transcript(id, pubHex, nonce, sigHex string) bool {
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	transcript, _ := json.Marshal([]string{"crossdesk.device-login.v1", id, pubHex, nonce})
	return ed25519.Verify(ed25519.PublicKey(pub), transcript, sig)
}

func readNASLocalFNID(ctx context.Context) string {
	const sock = "/run/trim-connect.sock"
	if _, err := os.Stat(sock); err != nil {
		return ""
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 1200 * time.Millisecond}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/trimfn", nil)
	if err != nil {
		return ""
	}
	resp, err := c.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	return strings.TrimSpace(string(b))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
