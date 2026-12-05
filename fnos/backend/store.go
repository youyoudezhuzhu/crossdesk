package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	AppVersion             = "0.2.2"
	UpstreamCrossDeskVer   = "v1.7.8 (commit 1ace8b44)"
	UpstreamServerCompat   = "v1.1.43 (commit 17804840)"
	UpstreamMiniRTCCompat  = "fnconnect commit da7429c1"
)

// NetworkRelayConfig holds administrator-configurable network & relay policies (Section 8.2).
type NetworkRelayConfig struct {
	EnableLAN           bool     `json:"enable_lan"`
	EnablePublic        bool     `json:"enable_public"`
	EnableNativeTURN    bool     `json:"enable_native_turn"`
	EnableFNConnect     bool     `json:"enable_fn_connect"`
	ListenAddr          string   `json:"listen_addr"`
	SignalPort          int      `json:"signal_port"`
	STUNServers         []string `json:"stun_servers,omitempty"`
	CoturnHost          string   `json:"coturn_host"`
	CoturnPort          int      `json:"coturn_port"`
	CoturnSecret        string   `json:"coturn_secret,omitempty"`
	RelayBandwidthMbps  float64  `json:"relay_bandwidth_mbps"`
	MaxConnsPerDevice   int      `json:"max_conns_per_device"`
	MaxConcurrentRelays int      `json:"max_concurrent_relays"`
}

func defaultNetworkConfig() NetworkRelayConfig {
	return NetworkRelayConfig{
		EnableLAN:        true,
		EnablePublic:     false,
		EnableNativeTURN: true,
		EnableFNConnect:  true,
		ListenAddr:       "0.0.0.0",
		SignalPort:       9099,
		STUNServers: []string{
			"stun:stun.miwifi.com:3478",
			"stun:stun.qq.com:3478",
		},
		CoturnPort:          3478,
		RelayBandwidthMbps:  10.0,
		MaxConnsPerDevice:   2,
		MaxConcurrentRelays: 16,
	}
}

// DeviceRecord tracks a registered CrossDesk device (persisted across upgrades & reboots).
type DeviceRecord struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	OS            string    `json:"os"`
	ClientVersion string    `json:"client_version"`
	PasswordSalt  string    `json:"password_salt,omitempty"`
	PasswordHash  string    `json:"password_hash,omitempty"`
	PublicKeyHex  string    `json:"public_key_hex,omitempty"`
	Authorized    bool      `json:"authorized"`
	Note          string    `json:"note"`
	Online        bool      `json:"online"`
	AccessPath    string    `json:"access_path"` // "LAN" | "FN_CONNECT" | "PUBLIC"
	LastSeenAt    time.Time `json:"last_seen_at"`
	CreatedAt     time.Time `json:"created_at"`
}

// PublicDeviceView strips secret password salt/hash before returning to Admin UI.
type PublicDeviceView struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	OS            string    `json:"os"`
	ClientVersion string    `json:"client_version"`
	HasDeviceKey  bool      `json:"has_device_key"`
	Authorized    bool      `json:"authorized"`
	Note          string    `json:"note"`
	Online        bool      `json:"online"`
	AccessPath    string    `json:"access_path"`
	LastSeenAt    time.Time `json:"last_seen_at"`
	CreatedAt     time.Time `json:"created_at"`
}

func (d *DeviceRecord) PublicView() PublicDeviceView {
	return PublicDeviceView{
		ID:            d.ID,
		Name:          d.Name,
		OS:            d.OS,
		ClientVersion: d.ClientVersion,
		HasDeviceKey:  d.PublicKeyHex != "",
		Authorized:    d.Authorized,
		Note:          d.Note,
		Online:        d.Online,
		AccessPath:    d.AccessPath,
		LastSeenAt:    d.LastSeenAt,
		CreatedAt:     d.CreatedAt,
	}
}

// SessionRecord captures active or historical remote desktop sessions & estimated traffic.
type SessionRecord struct {
	ID            string    `json:"id"`
	HostID        string    `json:"host_id"`
	GuestID       string    `json:"guest_id"`
	SignalPath    string    `json:"signal_path"`
	MediaPath     string    `json:"media_path"` // "P2P" | "FN_CONNECT_RELAY" | "NATIVE_TURN" | "NEGOTIATING"
	StartedAt     time.Time `json:"started_at"`
	EndedAt       time.Time `json:"ended_at,omitempty"`
	Active        bool      `json:"active"`
	BytesUp       int64     `json:"bytes_up"`
	BytesDown     int64     `json:"bytes_down"`
	AvgLatencyMs  float64   `json:"avg_latency_ms"`
	CurrentKbps   float64   `json:"current_kbps"`
}

// TrafficCounters tracks daily and monthly server-estimated transfer volume.
type TrafficCounters struct {
	Daily   map[string]int64 `json:"daily"`   // YYYY-MM-DD -> bytes (estimate)
	Monthly map[string]int64 `json:"monthly"` // YYYY-MM -> bytes (estimate)
}

// PersistentState is atomically saved to ${TRIM_PKGVAR}/state.json (0600).
type PersistentState struct {
	ServerFingerprint  string                   `json:"server_fingerprint"`
	InternalTURNSecret string                   `json:"internal_turn_secret,omitempty"`
	Network            NetworkRelayConfig       `json:"network"`
	Devices            map[string]*DeviceRecord `json:"devices"`
	History            []SessionRecord          `json:"history"`
	Traffic            TrafficCounters          `json:"traffic"`
}

// StateStore manages durable server state safely across goroutines.
type StateStore struct {
	mu    sync.Mutex
	path  string
	state PersistentState
}

func NewStateStore(path string) (*StateStore, error) {
	st := &StateStore{
		path: path,
		state: PersistentState{
			ServerFingerprint:  generateFingerprint(),
			InternalTURNSecret: randomHexBytes(24),
			Network:            defaultNetworkConfig(),
			Devices:            make(map[string]*DeviceRecord),
			History:            make([]SessionRecord, 0, 100),
			Traffic: TrafficCounters{
				Daily:   make(map[string]int64),
				Monthly: make(map[string]int64),
			},
		},
	}
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			var loaded PersistentState
			if err := json.Unmarshal(raw, &loaded); err == nil {
				if loaded.ServerFingerprint == "" {
					loaded.ServerFingerprint = st.state.ServerFingerprint
				}
				if loaded.InternalTURNSecret == "" {
					loaded.InternalTURNSecret = st.state.InternalTURNSecret
				}
				if len(loaded.Network.STUNServers) == 0 {
					loaded.Network.STUNServers = defaultNetworkConfig().STUNServers
				}
				if loaded.Devices == nil {
					loaded.Devices = make(map[string]*DeviceRecord)
				}
				if loaded.Traffic.Daily == nil {
					loaded.Traffic.Daily = make(map[string]int64)
				}
				if loaded.Traffic.Monthly == nil {
					loaded.Traffic.Monthly = make(map[string]int64)
				}
				// Reset ephemeral online flags after server restart
				for _, d := range loaded.Devices {
					d.Online = false
				}
				st.state = loaded
			}
		}
		if err := st.saveLocked(); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// EffectiveTURNSecret returns the NAS secret used for in-process TURN-over-WSS HMAC-SHA1 credentials.
func (s *StateStore) EffectiveTURNSecret() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.InternalTURNSecret == "" {
		s.state.InternalTURNSecret = randomHexBytes(24)
		_ = s.saveLocked()
	}
	return s.state.InternalTURNSecret
}

func computeTURNPassword(secret, username string) string {
	mac := hmac.New(sha1.New, []byte(secret))
	_, _ = mac.Write([]byte(username))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func (s *StateStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *StateStore) Fingerprint() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.ServerFingerprint
}

func (s *StateStore) NetworkConfig() NetworkRelayConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.Network
}

func (s *StateStore) UpdateNetworkConfig(cfg NetworkRelayConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.RelayBandwidthMbps < 0.5 {
		cfg.RelayBandwidthMbps = 0.5
	}
	if cfg.RelayBandwidthMbps > 100 {
		cfg.RelayBandwidthMbps = 100
	}
	if cfg.MaxConnsPerDevice < 1 {
		cfg.MaxConnsPerDevice = 1
	}
	if cfg.MaxConcurrentRelays < 1 {
		cfg.MaxConcurrentRelays = 1
	}
	if cfg.CoturnSecret == "" {
		cfg.CoturnSecret = s.state.Network.CoturnSecret
	}
	s.state.Network = cfg
	return s.saveLocked()
}

func (s *StateStore) RegisterOrUpdateDevice(id, password, pubKeyHex, accessPath string) (*DeviceRecord, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()

	if id == "" {
		// Allocate fresh 9-digit CrossDesk device ID + 6-char password
		id = s.generateUniqueDeviceIDLocked()
		password = generateDevicePassword(6)
		salt := randomHexBytes(16)
		rec := &DeviceRecord{
			ID:           id,
			Name:         "Device-" + id[len(id)-4:],
			PasswordSalt: salt,
			PasswordHash: hashPassword(salt, password),
			PublicKeyHex: pubKeyHex,
			Authorized:   true,
			Online:       true,
			AccessPath:   accessPath,
			LastSeenAt:   now,
			CreatedAt:    now,
		}
		s.state.Devices[id] = rec
		_ = s.saveLocked()
		cp := *rec
		return &cp, password, nil
	}

	rec, exists := s.state.Devices[id]
	if !exists {
		if password == "" {
			password = generateDevicePassword(6)
		}
		salt := randomHexBytes(16)
		rec = &DeviceRecord{
			ID:           id,
			Name:         "Device-" + id[maxInt(0, len(id)-4):],
			PasswordSalt: salt,
			PasswordHash: hashPassword(salt, password),
			PublicKeyHex: pubKeyHex,
			Authorized:   true,
			Online:       true,
			AccessPath:   accessPath,
			LastSeenAt:   now,
			CreatedAt:    now,
		}
		s.state.Devices[id] = rec
		_ = s.saveLocked()
		cp := *rec
		return &cp, password, nil
	}

	if !rec.Authorized {
		return nil, "", fmt.Errorf("device %s authorization revoked", id)
	}
	if pubKeyHex != "" {
		if rec.PublicKeyHex != "" && rec.PublicKeyHex != pubKeyHex {
			return nil, "", fmt.Errorf("device %s Ed25519 key mismatch", id)
		}
		rec.PublicKeyHex = pubKeyHex
	} else if password != "" && rec.PasswordHash != "" {
		if !verifyPassword(rec.PasswordSalt, password, rec.PasswordHash) {
			return nil, "", fmt.Errorf("invalid device password")
		}
	}
	rec.Online = true
	rec.AccessPath = accessPath
	rec.LastSeenAt = now
	_ = s.saveLocked()
	cp := *rec
	return &cp, "", nil
}

func (s *StateStore) VerifyHostPassword(hostID, password string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.state.Devices[hostID]
	if !ok || !rec.Authorized {
		return false
	}
	return verifyPassword(rec.PasswordSalt, password, rec.PasswordHash)
}

func (s *StateStore) ChangeDevicePassword(id, newPassword string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.state.Devices[id]
	if !ok {
		return fmt.Errorf("device not found")
	}
	salt := randomHexBytes(16)
	rec.PasswordSalt = salt
	rec.PasswordHash = hashPassword(salt, newPassword)
	return s.saveLocked()
}

func (s *StateStore) UpdateClientInfo(id, osName, version string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.state.Devices[id]; ok {
		if osName != "" {
			rec.OS = osName
		}
		if version != "" {
			rec.ClientVersion = version
		}
		rec.LastSeenAt = time.Now().UTC()
		_ = s.saveLocked()
	}
}

func (s *StateStore) SetDeviceOnline(id string, online bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.state.Devices[id]; ok {
		rec.Online = online
		rec.LastSeenAt = time.Now().UTC()
	}
}

func (s *StateStore) ListDevices() []PublicDeviceView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]PublicDeviceView, 0, len(s.state.Devices))
	for _, d := range s.state.Devices {
		out = append(out, d.PublicView())
	}
	return out
}

func (s *StateStore) UpdateDeviceAdmin(id string, name, note *string, authorized *bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.state.Devices[id]
	if !ok {
		return fmt.Errorf("device not found")
	}
	if name != nil && *name != "" {
		rec.Name = *name
	}
	if note != nil {
		rec.Note = *note
	}
	if authorized != nil {
		rec.Authorized = *authorized
	}
	return s.saveLocked()
}

func (s *StateStore) DeleteDevice(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Devices[id]; !ok {
		return fmt.Errorf("device not found")
	}
	delete(s.state.Devices, id)
	return s.saveLocked()
}

func (s *StateStore) RecordTraffic(bytes int64) {
	if bytes <= 0 {
		return
	}
	now := time.Now().UTC()
	day := now.Format("2006-01-02")
	month := now.Format("2006-01")
	s.mu.Lock()
	s.state.Traffic.Daily[day] += bytes
	s.state.Traffic.Monthly[month] += bytes
	s.mu.Unlock()
}

func (s *StateStore) RecordSessionEnd(rec SessionRecord) {
	s.mu.Lock()
	rec.Active = false
	rec.EndedAt = time.Now().UTC()
	s.state.History = append([]SessionRecord{rec}, s.state.History...)
	if len(s.state.History) > 200 {
		s.state.History = s.state.History[:200]
	}
	_ = s.saveLocked()
	s.mu.Unlock()
}

func (s *StateStore) TrafficAndHistory() (todayBytes, monthBytes int64, history []SessionRecord) {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	todayBytes = s.state.Traffic.Daily[now.Format("2006-01-02")]
	monthBytes = s.state.Traffic.Monthly[now.Format("2006-01")]
	history = make([]SessionRecord, len(s.state.History))
	copy(history, s.state.History)
	return
}

func (s *StateStore) ExportBackupJSON() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Strip CoturnSecret and device password hashes from downloadable backup? Keep sanitized copy for safety.
	cp := s.state
	cp.Network.CoturnSecret = ""
	return json.MarshalIndent(cp, "", "  ")
}

// IssueTURNCredentials generates standard Coturn --use-auth-secret HMAC-SHA1 ephemeral credentials.
func IssueTURNCredentials(host string, port int, secret, recipient string, ttlSec int64) map[string]any {
	if host == "" || secret == "" {
		return nil
	}
	if port <= 0 {
		port = 3478
	}
	if ttlSec < 60 {
		ttlSec = 3600
	}
	exp := time.Now().Unix() + ttlSec
	username := fmt.Sprintf("%d:%s:%s", exp, recipient, randomHexBytes(8))
	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write([]byte(username))
	password := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return map[string]any{
		"username":   username,
		"credential": password,
		"expires_at": exp,
		"urls": []string{
			fmt.Sprintf("stun:%s:%d", host, port),
			fmt.Sprintf("turn:%s:%d?transport=udp", host, port),
			fmt.Sprintf("turn:%s:%d?transport=tcp", host, port),
		},
	}
}

func (s *StateStore) generateUniqueDeviceIDLocked() string {
	for i := 0; i < 64; i++ {
		n, _ := rand.Int(rand.Reader, big.NewInt(900000000))
		id := fmt.Sprintf("%d", 100000000+n.Int64())
		if _, exists := s.state.Devices[id]; !exists {
			return id
		}
	}
	return fmt.Sprintf("%d", time.Now().Unix()%900000000+100000000)
}

func generateDevicePassword(length int) string {
	const chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	out := make([]byte, length)
	raw := make([]byte, length)
	_, _ = rand.Read(raw)
	for i := range out {
		out[i] = chars[int(raw[i])%len(chars)]
	}
	return string(out)
}

func hashPassword(salt, password string) string {
	// Iterative salted SHA-256 stretching (stdlib zero-CGO); deterministic constant-time verify
	h := sha256.Sum256([]byte("crossdesk-fnos-v1:" + salt + ":" + password))
	for i := 0; i < 4096; i++ {
		h = sha256.Sum256(append(h[:], []byte(salt)...))
	}
	return hex.EncodeToString(h[:])
}

func verifyPassword(salt, password, expectedHex string) bool {
	got := hashPassword(salt, password)
	return subtle.ConstantTimeCompare([]byte(got), []byte(expectedHex)) == 1
}

func generateFingerprint() string {
	return "fnos-cd-" + randomHexBytes(16)
}

func randomHexBytes(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
