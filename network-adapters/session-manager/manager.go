package sessionmanager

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
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// DiagnosticCode maps authentication and connectivity failures to the 10 user-visible error states
// mandated by the CrossDesk x FN Connect specification (Section 9.3).
type DiagnosticCode string

const (
	DiagOK                        DiagnosticCode = "OK"
	DiagNASOffline                DiagnosticCode = "NAS_OFFLINE"
	DiagFNConnectUnavailable      DiagnosticCode = "FN_CONNECT_UNAVAILABLE"
	DiagFNLoginExpired            DiagnosticCode = "FN_LOGIN_EXPIRED"
	DiagReauthRequired            DiagnosticCode = "REAUTH_REQUIRED"
	DiagPeerOffline               DiagnosticCode = "PEER_OFFLINE"
	DiagP2PFailed                 DiagnosticCode = "P2P_FAILED"
	DiagTURNUnavailable           DiagnosticCode = "TURN_UNAVAILABLE"
	DiagRelayBandwidthLimited     DiagnosticCode = "RELAY_BANDWIDTH_LIMITED"
	DiagServerVersionIncompatible DiagnosticCode = "SERVER_VERSION_INCOMPATIBLE"
	DiagRemoteAuthFailed          DiagnosticCode = "REMOTE_AUTH_FAILED"
)

// SessionState describes the lifecycle state of an FN Connect session.
type SessionState string

const (
	StateUnbound       SessionState = "UNBOUND"
	StateAuthenticated SessionState = "AUTHENTICATED"
	StateRefreshing    SessionState = "REFRESHING"
	StateReauthNeeded  SessionState = "REAUTH_REQUIRED"
	StateOffline       SessionState = "OFFLINE"
)

// Binding holds non-password persistent metadata and refresh credentials for a bound fnOS NAS.
// Plaintext user passwords are NEVER stored in Binding.
type Binding struct {
	FNID              string    `json:"fn_id"`
	GatewayBaseURL    string    `json:"gateway_base_url"`            // https://<fn-id>.fnos.net
	LANAddress        string    `json:"lan_address,omitempty"`       // e.g. http://192.168.31.50:9099 or https://192.168.31.50:9099
	PublicAddress     string    `json:"public_address,omitempty"`    // optional direct public URL/domain
	VirtualLANAddress string    `json:"virtual_lan_address,omitempty"` // optional Tailscale/ZeroTier IP
	ServerFingerprint string    `json:"server_fingerprint,omitempty"` // pinned SHA-256 server identity fingerprint
	Username          string    `json:"username"`
	UID               string    `json:"uid,omitempty"`
	IsAdmin           bool      `json:"is_admin"`
	DeviceID          string    `json:"device_id"`
	DeviceName        string    `json:"device_name"`
	Token             string    `json:"token"`                       // fnos-token
	LongToken         string    `json:"long_token"`                  // passwordless renewal token
	Secret            string    `json:"secret"`                      // base64 HMAC-SHA256 signing key
	AccessCodeSess    string    `json:"access_code_sess,omitempty"`  // os-access-code session
	AutoLogin         bool      `json:"auto_login"`
	AutoReconnect     bool      `json:"auto_reconnect"`
	PreferLAN         bool      `json:"prefer_lan"`
	BoundAt           time.Time `json:"bound_at"`
	LastAuthAt        time.Time `json:"last_auth_at"`
	LastVerifiedAt    time.Time `json:"last_verified_at"`
}

// GatewayCookieHeader constructs the FN Connect & fnOS Unified Gateway Cookie header.
func (b *Binding) GatewayCookieHeader(useRelay bool) string {
	var parts []string
	if useRelay {
		parts = append(parts, "mode=relay")
	}
	if b.AccessCodeSess != "" {
		parts = append(parts, "os-access-code="+b.AccessCodeSess)
	}
	if b.Token != "" {
		parts = append(parts, "fnos-token="+b.Token)
	}
	return strings.Join(parts, "; ")
}

// CredentialStore persists encrypted bindings without plaintext passwords.
type CredentialStore interface {
	Save(b *Binding) error
	Load() (*Binding, error)
	Clear() error
}

// FileCredentialStore encrypts bindings at rest with AES-256-GCM (0600 key & ciphertext).
type FileCredentialStore struct {
	Dir string
}

func (s *FileCredentialStore) keyPath() string  { return filepath.Join(s.Dir, ".fn_cred.key") }
func (s *FileCredentialStore) dataPath() string { return filepath.Join(s.Dir, "fn_binding.enc") }

func (s *FileCredentialStore) Save(b *Binding) error {
	if b == nil {
		return errors.New("nil binding")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	key, err := os.ReadFile(s.keyPath())
	if err != nil || len(key) != 32 {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return err
		}
		if err := os.WriteFile(s.keyPath(), key, 0o600); err != nil {
			return err
		}
	}
	plain, err := json.Marshal(b)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := gcm.Seal(nonce, nonce, plain, nil)
	tmp := s.dataPath() + ".tmp"
	if err := os.WriteFile(tmp, sealed, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.dataPath())
}

func (s *FileCredentialStore) Load() (*Binding, error) {
	key, err := os.ReadFile(s.keyPath())
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		sum := sha256.Sum256(key)
		key = sum[:]
	}
	sealed, err := os.ReadFile(s.dataPath())
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(sealed) < ns {
		return nil, errors.New("corrupted credential record")
	}
	plain, err := gcm.Open(nil, sealed[:ns], sealed[ns:], nil)
	if err != nil {
		return nil, err
	}
	var b Binding
	if err := json.Unmarshal(plain, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

func (s *FileCredentialStore) Clear() error {
	_ = os.Remove(s.dataPath())
	_ = os.Remove(s.keyPath())
	return nil
}

// AuthEvent records sanitized authentication lifecycle events for diagnostics.
type AuthEvent struct {
	Time    time.Time      `json:"time"`
	State   SessionState   `json:"state"`
	Code    DiagnosticCode `json:"code"`
	Message string         `json:"message"`
}

// FnSessionManager manages binding, encrypted login, 2FA, smart 5-minute health checks,
// passwordless longToken renewal, and revocation for both Desktop Services and Android.
type FnSessionManager struct {
	mu            sync.Mutex
	store         CredentialStore
	httpClient    *http.Client
	binding       *Binding
	state         SessionState
	lastCode      DiagnosticCode
	checkInterval time.Duration
	probePath     string
	events        []AuthEvent
	recovering    bool
}

// ManagerConfig configures FnSessionManager.
type ManagerConfig struct {
	Store         CredentialStore
	HTTPClient    *http.Client
	CheckInterval time.Duration // defaults to 5 minutes per Section 6.3
	ProbePath     string        // defaults to /app/crossdesk/api/identity
}

func NewFnSessionManager(cfg ManagerConfig) *FnSessionManager {
	interval := cfg.CheckInterval
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	probePath := cfg.ProbePath
	if probePath == "" {
		probePath = "/app/crossdesk/api/identity"
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	m := &FnSessionManager{
		store:         cfg.Store,
		httpClient:    hc,
		state:         StateUnbound,
		lastCode:      DiagOK,
		checkInterval: interval,
		probePath:     probePath,
		events:        make([]AuthEvent, 0, 100),
	}
	if cfg.Store != nil {
		if b, err := cfg.Store.Load(); err == nil && b != nil && b.FNID != "" {
			m.binding = b
			m.state = StateAuthenticated
			m.recordLocked(StateAuthenticated, DiagOK, "restored encrypted NAS binding from secure storage")
		}
	}
	return m
}

// Binding returns a copy of the current binding if present.
func (m *FnSessionManager) Binding() *Binding {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.binding == nil {
		return nil
	}
	cp := *m.binding
	return &cp
}

// Status returns the current session state and last diagnostic code.
func (m *FnSessionManager) Status() (SessionState, DiagnosticCode) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state, m.lastCode
}

// Events returns sanitized authentication audit logs.
func (m *FnSessionManager) Events() []AuthEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]AuthEvent, len(m.events))
	copy(out, m.events)
	return out
}

// BindRequest supplies initial NAS binding details. Password is used in-memory only and never persisted.
type BindRequest struct {
	FNID              string
	GatewayBaseURL    string // optional override for testing
	LANAddress        string
	PublicAddress     string
	VirtualLANAddress string
	Username          string
	Password          string
	AccessCode        string
	DeviceName        string
	TrustDevice2FA    bool
	AutoLogin         bool
	AutoReconnect     bool
	PreferLAN         bool
	Prompt2FA         func(secureEmail string) (string, error)
}

// BindAndLogin performs initial binding with encrypted RSA+AES-256-CBC login and optional Access Code / 2FA.
func (m *FnSessionManager) BindAndLogin(ctx context.Context, req BindRequest) (*Binding, DiagnosticCode, error) {
	fnID := strings.TrimSpace(strings.ToLower(req.FNID))
	fnID = strings.TrimPrefix(fnID, "https://")
	fnID = strings.TrimPrefix(fnID, "http://")
	fnID = strings.TrimSuffix(strings.Split(fnID, "/")[0], ".fnos.net")
	if fnID == "" {
		return nil, DiagFNConnectUnavailable, errors.New("FN ID is required")
	}
	baseURL := strings.TrimRight(req.GatewayBaseURL, "/")
	if baseURL == "" {
		baseURL = "https://" + fnID + ".fnos.net"
	}

	var accessCodeSess string
	if req.AccessCode != "" {
		ac, code, err := m.verifyAccessCode(ctx, baseURL, req.AccessCode)
		if err != nil {
			m.record(StateReauthNeeded, code, err.Error())
			return nil, code, err
		}
		accessCodeSess = ac
	}

	did := "crossdesk-fn-" + randomHex(8)
	devName := req.DeviceName
	if devName == "" {
		devName = "CrossDesk"
	}
	sess, code, err := m.webLoginWS(ctx, baseURL, accessCodeSess, req.Username, req.Password, did, devName, req.TrustDevice2FA, req.Prompt2FA)
	if err != nil {
		m.record(StateReauthNeeded, code, err.Error())
		return nil, code, err
	}

	now := time.Now().UTC()
	b := &Binding{
		FNID:              fnID,
		GatewayBaseURL:    baseURL,
		LANAddress:        strings.TrimRight(req.LANAddress, "/"),
		PublicAddress:     strings.TrimRight(req.PublicAddress, "/"),
		VirtualLANAddress: strings.TrimRight(req.VirtualLANAddress, "/"),
		Username:          req.Username,
		UID:               sess.uid,
		IsAdmin:           sess.isAdmin,
		DeviceID:          did,
		DeviceName:        devName,
		Token:             sess.token,
		LongToken:         sess.longToken,
		Secret:            sess.secret,
		AccessCodeSess:    accessCodeSess,
		AutoLogin:         req.AutoLogin,
		AutoReconnect:     req.AutoReconnect,
		PreferLAN:         req.PreferLAN,
		BoundAt:           now,
		LastAuthAt:        now,
		LastVerifiedAt:    now,
	}

	m.mu.Lock()
	m.binding = b
	m.state = StateAuthenticated
	m.lastCode = DiagOK
	m.recordLocked(StateAuthenticated, DiagOK, fmt.Sprintf("bound NAS fnid=%s user=%s", fnID, req.Username))
	m.mu.Unlock()

	if m.store != nil {
		if err := m.store.Save(b); err != nil {
			return nil, DiagFNConnectUnavailable, err
		}
	}
	cp := *b
	return &cp, DiagOK, nil
}

// EnsureSession follows the exact Section 6.3 non-spammy recovery sequence:
// 1. Probe existing session via lightweight gateway endpoint.
// 2. Reuse if valid (never blindly re-login!).
// 3. If rejected (including fnOS HTTP 200 "invalid token"), attempt passwordless longToken renewal.
// 4. If renewal fails, transition to REAUTH_REQUIRED so caller alerts user and falls back to non-FN transport.
func (m *FnSessionManager) EnsureSession(ctx context.Context) (*Binding, DiagnosticCode, error) {
	m.mu.Lock()
	if m.binding == nil {
		m.mu.Unlock()
		return nil, DiagReauthRequired, errors.New("no FN Connect NAS binding configured")
	}
	b := *m.binding
	m.mu.Unlock()

	// Step 1 & 2: Check existing session liveness
	code, fp, err := m.probeGateway(ctx, &b)
	if err == nil {
		m.mu.Lock()
		if m.binding != nil {
			m.binding.LastVerifiedAt = time.Now().UTC()
			if fp != "" && m.binding.ServerFingerprint == "" {
				m.binding.ServerFingerprint = fp
				if m.store != nil {
					_ = m.store.Save(m.binding)
				}
			}
			m.state = StateAuthenticated
			m.lastCode = DiagOK
			b = *m.binding
		}
		m.mu.Unlock()
		return &b, DiagOK, nil
	}

	if code == DiagNASOffline || code == DiagFNConnectUnavailable {
		m.record(StateOffline, code, err.Error())
		return nil, code, err
	}

	// Step 3: Passwordless refresh via longToken
	if (code == DiagFNLoginExpired || code == DiagReauthRequired) && b.LongToken != "" && b.Secret != "" {
		return m.RefreshSession(ctx)
	}

	m.record(StateReauthNeeded, code, err.Error())
	return nil, code, err
}

// RefreshSession executes passwordless longToken recovery via /websocket?type=main (user.tokenLogin).
func (m *FnSessionManager) RefreshSession(ctx context.Context) (*Binding, DiagnosticCode, error) {
	m.mu.Lock()
	if m.binding == nil {
		m.mu.Unlock()
		return nil, DiagReauthRequired, errors.New("no binding")
	}
	if m.recovering {
		m.mu.Unlock()
		return nil, DiagFNLoginExpired, errors.New("session refresh already in progress")
	}
	m.recovering = true
	m.state = StateRefreshing
	b := *m.binding
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.recovering = false
		m.mu.Unlock()
	}()

	newTok, newLong, code, err := m.tokenLoginWS(ctx, &b)
	if err != nil {
		m.record(StateReauthNeeded, code, "passwordless longToken refresh failed: "+err.Error())
		return nil, code, err
	}

	now := time.Now().UTC()
	m.mu.Lock()
	if m.binding != nil {
		m.binding.Token = newTok
		if newLong != "" {
			m.binding.LongToken = newLong
		}
		m.binding.LastAuthAt = now
		m.binding.LastVerifiedAt = now
		m.state = StateAuthenticated
		m.lastCode = DiagOK
		b = *m.binding
		m.recordLocked(StateAuthenticated, DiagOK, "refreshed fnos-token via passwordless longToken")
	}
	m.mu.Unlock()

	if m.store != nil {
		_ = m.store.Save(&b)
	}
	return &b, DiagOK, nil
}

// StartBackgroundMonitor runs periodic session health checks (default every 5 minutes) until ctx cancels.
// It checks existing session first and only refreshes when needed.
func (m *FnSessionManager) StartBackgroundMonitor(ctx context.Context) {
	ticker := time.NewTicker(m.checkInterval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				b := m.Binding()
				if b == nil || !b.AutoLogin {
					continue
				}
				c, cancel := context.WithTimeout(ctx, 25*time.Second)
				_, _, _ = m.EnsureSession(c)
				cancel()
			}
		}
	}()
}

// RevokeAndUnbind clears in-memory and persisted credentials cleanly.
func (m *FnSessionManager) RevokeAndUnbind() error {
	m.mu.Lock()
	m.binding = nil
	m.state = StateUnbound
	m.lastCode = DiagOK
	m.recordLocked(StateUnbound, DiagOK, "revoked local FN Connect binding and cleared stored credentials")
	m.mu.Unlock()
	if m.store != nil {
		return m.store.Clear()
	}
	return nil
}

// UpdateServerFingerprint pins the verified CrossDesk-for-fnOS server identity fingerprint.
func (m *FnSessionManager) UpdateServerFingerprint(fp string) error {
	m.mu.Lock()
	if m.binding == nil {
		m.mu.Unlock()
		return errors.New("no binding")
	}
	m.binding.ServerFingerprint = fp
	cp := *m.binding
	m.mu.Unlock()
	if m.store != nil {
		return m.store.Save(&cp)
	}
	return nil
}

func (m *FnSessionManager) probeGateway(ctx context.Context, b *Binding) (DiagnosticCode, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.GatewayBaseURL+m.probePath, nil)
	if err != nil {
		return DiagFNConnectUnavailable, "", err
	}
	req.Header.Set("Cookie", b.GatewayCookieHeader(true))
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return DiagFNConnectUnavailable, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))

	if strings.TrimSpace(resp.Header.Get("x-trim-safe-code-challenge")) == "1" ||
		strings.Contains(resp.Header.Get("Location"), "/access_code_verify") {
		return DiagReauthRequired, "", errors.New("access code re-verification required")
	}
	trimmed := strings.TrimSpace(strings.ToLower(string(body)))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
		trimmed == "invalid token" || strings.Contains(trimmed, `"invalid token"`) ||
		(resp.StatusCode >= 300 && resp.StatusCode < 400 && strings.Contains(resp.Header.Get("Location"), "/login")) {
		return DiagFNLoginExpired, "", errors.New("fnos-token expired or rejected by gateway")
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable {
		return DiagNASOffline, "", fmt.Errorf("NAS service unavailable (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return DiagFNConnectUnavailable, "", fmt.Errorf("unexpected gateway HTTP %d", resp.StatusCode)
	}
	var idResp struct {
		ServerFingerprint string `json:"server_fingerprint"`
	}
	_ = json.Unmarshal(body, &idResp)
	return DiagOK, idResp.ServerFingerprint, nil
}

func (m *FnSessionManager) verifyAccessCode(ctx context.Context, baseURL, code string) (string, DiagnosticCode, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/access_code_verify", nil)
	if err != nil {
		return "", DiagFNConnectUnavailable, err
	}
	req.Header.Set("x-access-code", base64.StdEncoding.EncodeToString([]byte(code)))
	req.Header.Set("x-access-source", "web")
	req.Header.Set("Cookie", "mode=relay")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", DiagFNConnectUnavailable, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK {
		for _, c := range resp.Cookies() {
			if c.Name == "os-access-code" && c.Value != "" {
				return c.Value, DiagOK, nil
			}
		}
	}
	return "", DiagReauthRequired, fmt.Errorf("access code verification failed (HTTP %d)", resp.StatusCode)
}

type wsLoginOut struct {
	token     string
	longToken string
	secret    string
	uid       string
	isAdmin   bool
}

func (m *FnSessionManager) dialMainWS(ctx context.Context, baseURL, accessCodeSess, token string) (*websocket.Conn, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "https" {
		u.Scheme = "wss"
	} else if u.Scheme == "http" {
		u.Scheme = "ws"
	}
	u.Path = "/websocket"
	u.RawQuery = "type=main"

	h := http.Header{}
	originScheme := "https"
	if u.Scheme == "ws" {
		originScheme = "http"
	}
	h.Set("Origin", originScheme+"://"+u.Host)
	cookies := []string{"mode=relay"}
	if accessCodeSess != "" {
		cookies = append(cookies, "os-access-code="+accessCodeSess)
	}
	if token != "" {
		cookies = append(cookies, "fnos-token="+token)
	}
	h.Set("Cookie", strings.Join(cookies, "; "))

	conn, _, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{
		HTTPClient:      m.httpClient,
		HTTPHeader:      h,
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(256 * 1024)
	return conn, nil
}

func (m *FnSessionManager) webLoginWS(ctx context.Context, baseURL, acSess, user, pass, did, devName string, trust2FA bool, prompt2FA func(string) (string, error)) (*wsLoginOut, DiagnosticCode, error) {
	conn, err := m.dialMainWS(ctx, baseURL, acSess, "")
	if err != nil {
		return nil, DiagFNConnectUnavailable, err
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	rsaResp, err := wsRPC(ctx, conn, "", map[string]any{"req": "util.crypto.getRSAPub", "reqid": randomHex(8)}, true)
	if err != nil {
		return nil, DiagFNConnectUnavailable, err
	}
	pubPEM, _ := rsaResp["pub"].(string)
	si, _ := rsaResp["si"].(string)
	if pubPEM == "" {
		return nil, DiagFNConnectUnavailable, errors.New("missing RSA public key")
	}
	if si == "" {
		siResp, err := wsRPC(ctx, conn, "", map[string]any{"req": "util.getSI", "reqid": randomHex(8)}, true)
		if err != nil {
			return nil, DiagFNConnectUnavailable, err
		}
		si, _ = siResp["si"].(string)
	}

	aesKey := randomBase62(32)
	iv := make([]byte, 16)
	_, _ = rand.Read(iv)
	innerJSON, _ := json.Marshal(map[string]any{
		"req":        "user.login",
		"reqid":      randomHex(8),
		"user":       user,
		"password":   pass,
		"stay":       1,
		"deviceName": devName,
		"deviceType": "Browser",
		"did":        did,
		"si":         si,
	})
	aesCt, err := aesCBCEncrypt(aesKey, iv, innerJSON)
	if err != nil {
		return nil, DiagFNConnectUnavailable, err
	}
	rsaCt, err := rsaEncrypt(pubPEM, aesKey)
	if err != nil {
		return nil, DiagFNConnectUnavailable, err
	}

	resp, err := wsRPC(ctx, conn, "", map[string]any{
		"req": "encrypted",
		"iv":  base64.StdEncoding.EncodeToString(iv),
		"rsa": base64.StdEncoding.EncodeToString(rsaCt),
		"aes": base64.StdEncoding.EncodeToString(aesCt),
	}, false)
	if err != nil {
		return nil, DiagFNConnectUnavailable, err
	}

	tok, _ := resp["token"].(string)
	accessToken, _ := resp["accessToken"].(string)
	if tok == "" && accessToken != "" {
		if prompt2FA == nil {
			return nil, DiagReauthRequired, errors.New("2FA TOTP verification required")
		}
		email, _ := resp["secureEmail"].(string)
		code2fa, err := prompt2FA(email)
		if err != nil {
			return nil, DiagReauthRequired, err
		}
		resp, err = wsRPC(ctx, conn, "", map[string]any{
			"req":             "user.2fa.loginVerify",
			"reqid":           randomHex(8),
			"accessToken":     accessToken,
			"code":            strings.TrimSpace(code2fa),
			"isTrustedDevice": trust2FA,
			"stay":            1,
			"deviceName":      devName,
			"deviceType":      "Browser",
			"did":             did,
			"si":              si,
		}, true)
		if err != nil {
			return nil, DiagReauthRequired, err
		}
		tok, _ = resp["token"].(string)
	}

	if res, _ := resp["result"].(string); !strings.EqualFold(res, "succ") || tok == "" {
		return nil, DiagReauthRequired, errors.New("NAS login rejected")
	}

	rawSec, _ := resp["secret"].(string)
	secB64 := rawSec
	if rawSec != "" {
		if ct, err := base64.StdEncoding.DecodeString(rawSec); err == nil {
			if dec, err := aesCBCDecrypt(aesKey, iv, ct); err == nil {
				secB64 = base64.StdEncoding.EncodeToString(dec)
			}
		}
	}
	lt, _ := resp["longToken"].(string)
	uid := fmt.Sprintf("%v", resp["uid"])
	if uid == "<nil>" {
		uid = ""
	}
	admin, _ := resp["admin"].(bool)
	return &wsLoginOut{token: tok, longToken: lt, secret: secB64, uid: uid, isAdmin: admin}, DiagOK, nil
}

func (m *FnSessionManager) tokenLoginWS(ctx context.Context, b *Binding) (string, string, DiagnosticCode, error) {
	conn, err := m.dialMainWS(ctx, b.GatewayBaseURL, b.AccessCodeSess, b.Token)
	if err != nil {
		return "", "", DiagFNConnectUnavailable, err
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	siResp, err := wsRPC(ctx, conn, "", map[string]any{"req": "util.getSI", "reqid": randomHex(8)}, true)
	if err != nil {
		return "", "", DiagFNConnectUnavailable, err
	}
	si, _ := siResp["si"].(string)
	resp, err := wsRPC(ctx, conn, b.Secret, map[string]any{
		"req":        "user.tokenLogin",
		"reqid":      randomHex(8),
		"token":      b.LongToken,
		"si":         si,
		"deviceType": "Browser",
		"deviceName": b.DeviceName,
		"did":        b.DeviceID,
	}, true)
	if err != nil {
		return "", "", DiagFNConnectUnavailable, err
	}
	tok, _ := resp["token"].(string)
	if res, _ := resp["result"].(string); !strings.EqualFold(res, "succ") || tok == "" {
		return "", "", DiagReauthRequired, errors.New("longToken rejected by NAS; interactive login required")
	}
	lt, _ := resp["longToken"].(string)
	return tok, lt, DiagOK, nil
}

func wsRPC(ctx context.Context, conn *websocket.Conn, secretB64 string, payload map[string]any, matchReqID bool) (map[string]any, error) {
	reqid, _ := payload["reqid"].(string)
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	frame := raw
	if secretB64 != "" {
		key, err := base64.StdEncoding.DecodeString(secretB64)
		if err != nil {
			return nil, err
		}
		mac := hmac.New(sha256.New, key)
		mac.Write(raw)
		sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
		frame = append([]byte(sig), raw...)
	}
	if err := conn.Write(ctx, websocket.MessageText, frame); err != nil {
		return nil, err
	}
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return nil, err
		}
		var out map[string]any
		if err := json.Unmarshal(data, &out); err != nil {
			continue
		}
		if matchReqID && reqid != "" {
			if got, _ := out["reqid"].(string); got != "" && got != reqid {
				continue
			}
		}
		return out, nil
	}
}

func (m *FnSessionManager) record(st SessionState, code DiagnosticCode, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state = st
	m.lastCode = code
	m.recordLocked(st, code, msg)
}

func (m *FnSessionManager) recordLocked(st SessionState, code DiagnosticCode, msg string) {
	ev := AuthEvent{Time: time.Now().UTC(), State: st, Code: code, Message: Redact(msg)}
	if len(m.events) >= 100 {
		copy(m.events, m.events[1:])
		m.events[len(m.events)-1] = ev
	} else {
		m.events = append(m.events, ev)
	}
}

// Redact removes sensitive cookies/tokens/secrets from diagnostic strings.
func Redact(s string) string {
	for _, k := range []string{"fnos-token=", "os-access-code=", "longToken", "Bearer ", "password"} {
		if idx := strings.Index(s, k); idx >= 0 {
			return s[:idx+len(k)] + "[REDACTED]"
		}
	}
	return s
}

func aesCBCEncrypt(key, iv, plain []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	buf := make([]byte, len(plain)+pad)
	copy(buf, plain)
	for i := len(plain); i < len(buf); i++ {
		buf[i] = byte(pad)
	}
	out := make([]byte, len(buf))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, buf)
	return out, nil
}

func aesCBCDecrypt(key, iv, ct []byte) ([]byte, error) {
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("invalid ciphertext")
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(out, ct)
	pad := int(out[len(out)-1])
	if pad == 0 || pad > aes.BlockSize || pad > len(out) {
		return nil, errors.New("bad padding")
	}
	return out[:len(out)-pad], nil
}

func rsaEncrypt(pubPEM string, data []byte) ([]byte, error) {
	block, _ := pem.Decode([]byte(pubPEM))
	if block == nil {
		return nil, errors.New("invalid PEM")
	}
	if k, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		if pub, ok := k.(*rsa.PublicKey); ok {
			return rsa.EncryptPKCS1v15(rand.Reader, pub, data)
		}
	}
	pub, err := x509.ParsePKCS1PublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return rsa.EncryptPKCS1v15(rand.Reader, pub, data)
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randomBase62(n int) []byte {
	const alpha = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	out := make([]byte, n)
	raw := make([]byte, n)
	_, _ = rand.Read(raw)
	for i := range out {
		out[i] = alpha[int(raw[i])%len(alpha)]
	}
	return out
}
