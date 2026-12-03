package fnauth

import (
	"bytes"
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
	"strings"
	"time"

	"github.com/coder/websocket"
)

// AuthErrorCode classifies FN Connect / fnOS authentication and gateway errors accurately
// so callers can distinguish password errors, expired sessions, 2FA, Access Code, captcha, and network failures.
type AuthErrorCode string

const (
	ErrCodeNetwork            AuthErrorCode = "NETWORK_ERROR"
	ErrCodeRateLimited        AuthErrorCode = "RATE_LIMITED"
	ErrCodeDiscoveryFailed    AuthErrorCode = "DISCOVERY_FAILED"
	ErrCodeAccessCodeRequired AuthErrorCode = "ACCESS_CODE_REQUIRED"
	ErrCodeAccessCodeInvalid  AuthErrorCode = "ACCESS_CODE_INVALID"
	ErrCodeInvalidCredentials AuthErrorCode = "INVALID_CREDENTIALS"
	ErrCodeTwoFactorRequired  AuthErrorCode = "TWO_FACTOR_REQUIRED"
	ErrCodeTwoFactorSetupReq  AuthErrorCode = "TWO_FACTOR_SETUP_REQUIRED"
	ErrCodeTwoFactorInvalid   AuthErrorCode = "TWO_FACTOR_CODE_INVALID"
	ErrCodeCaptchaOrChallenge AuthErrorCode = "CAPTCHA_OR_INTERACTIVE_REQUIRED"
	ErrCodeSessionExpired     AuthErrorCode = "SESSION_EXPIRED"
	ErrCodeAppUnavailable     AuthErrorCode = "APP_UNAVAILABLE"
	ErrCodeServerError        AuthErrorCode = "SERVER_ERROR"
)

// AuthError is a typed authentication/gateway error.
type AuthError struct {
	Code        AuthErrorCode
	Message     string
	AccessToken string // populated when TWO_FACTOR_REQUIRED
	SecureEmail string // populated if server returns recovery email hint
	Errno       int
	Err         error
}

func (e *AuthError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("[%s] %s: %v", e.Code, e.Message, e.Err)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

func (e *AuthError) Unwrap() error { return e.Err }

// Session holds non-password authentication artifacts for a single NAS binding.
// Passwords are NEVER persisted in Session.
type Session struct {
	FNID           string    `json:"fn_id"`
	BaseURL        string    `json:"base_url"`                  // e.g. https://<fn-id>.fnos.net
	LANURL         string    `json:"lan_url,omitempty"`         // e.g. http://192.168.31.50:5666
	LANTCPURL      string    `json:"lan_tcp_url,omitempty"`     // optional direct lab TCP url e.g. http://192.168.31.50:19876
	LANTCPToken    string    `json:"lan_tcp_token,omitempty"`   // optional lab bearer token for direct LAN TCP tests
	Username       string    `json:"username"`
	UID            string    `json:"uid,omitempty"`
	IsAdmin        bool      `json:"is_admin"`
	DeviceID       string    `json:"device_id"`                 // stable client did
	DeviceName     string    `json:"device_name"`
	DeviceType     string    `json:"device_type"`               // "Browser" (encrypted) or "CLI"
	Token          string    `json:"token"`                     // fnos-token
	LongToken      string    `json:"long_token"`                // longToken for passwordless recovery
	Secret         string    `json:"secret"`                    // Base64 HMAC-SHA256 signing key
	BackID         string    `json:"back_id,omitempty"`
	AccessCodeSess string    `json:"access_code_sess,omitempty"` // os-access-code cookie value
	UpdatedAt      time.Time `json:"updated_at"`
	LastVerifiedAt time.Time `json:"last_verified_at,omitempty"`
}

// GatewayCookies builds the HTTP/WSS Cookie header required to traverse FN Connect & fnOS Unified Gateway.
func (s *Session) GatewayCookies(useRelayMode bool) string {
	var parts []string
	if useRelayMode {
		parts = append(parts, "mode=relay")
	}
	if s.AccessCodeSess != "" {
		parts = append(parts, "os-access-code="+s.AccessCodeSess)
	}
	if s.Token != "" {
		parts = append(parts, "fnos-token="+s.Token)
	}
	return strings.Join(parts, "; ")
}

// GatewayTokenRejected inspects an HTTP response from fnOS Unified Gateway for expired/invalid fnos-token.
// Critical real-world quirk: fnOS gateway often rejects expired fnos-token with HTTP 200 and body "invalid token".
func GatewayTokenRejected(resp *http.Response, body []byte) bool {
	if resp == nil {
		return false
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return true
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := resp.Header.Get("Location")
		if loc == "/" || strings.Contains(loc, "/login") {
			return true
		}
	}
	trimmed := strings.TrimSpace(strings.ToLower(string(body)))
	if trimmed == "invalid token" || strings.Contains(trimmed, `"invalid token"`) {
		return true
	}
	return false
}

// LoginOptions configures interactive NAS local account login via /websocket?type=main.
type LoginOptions struct {
	BaseURL         string
	FNID            string
	Username        string
	Password        string
	AccessCodeSess  string
	DeviceID        string
	DeviceName      string
	UseRelayCookie  bool
	TrustDevice2FA  bool
	TwoFactorPrompt func(secureEmail string) (string, error) // called on the SAME WS connection if 2FA required
	HTTPClient      *http.Client
}

// SessionClient performs fnOS WebSocket RPC login, 2FA verification, and passwordless session recovery.
type SessionClient struct {
	HTTPClient *http.Client
	RPCTimeout time.Duration
}

func (c *SessionClient) timeout() time.Duration {
	if c != nil && c.RPCTimeout > 0 {
		return c.RPCTimeout
	}
	return 20 * time.Second
}

// WebLogin performs encrypted Web login (RSA PKCS#1 v1.5 + AES-256-CBC) over /websocket?type=main.
func (c *SessionClient) WebLogin(ctx context.Context, opts LoginOptions) (*Session, error) {
	if opts.DeviceID == "" {
		opts.DeviceID = "fncl-" + randomHex(8)
	}
	if opts.DeviceName == "" {
		opts.DeviceName = "FN-Connect-Lab"
	}
	conn, err := c.dialMainWS(ctx, opts.BaseURL, opts.UseRelayCookie, opts.AccessCodeSess, "")
	if err != nil {
		return nil, err
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	// Step 1: Fetch RSA public key + session integrity (si)
	rsaResp, err := c.sendUnsignedRPC(ctx, conn, map[string]any{
		"req":   "util.crypto.getRSAPub",
		"reqid": randomHex(12),
	})
	if err != nil {
		return nil, err
	}
	pubPEM, _ := rsaResp["pub"].(string)
	si, _ := rsaResp["si"].(string)
	if pubPEM == "" {
		return nil, &AuthError{Code: ErrCodeServerError, Message: "fnOS did not return RSA public key"}
	}
	if si == "" {
		si, err = c.fetchSI(ctx, conn)
		if err != nil {
			return nil, err
		}
	}

	// Step 2: Encrypt inner user.login payload with AES-256-CBC + RSA-PKCS1v15
	aesKey := randomBase62(32)
	iv := make([]byte, 16)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	inner := map[string]any{
		"req":        "user.login",
		"reqid":      randomHex(12),
		"user":       opts.Username,
		"password":   opts.Password,
		"stay":       1,
		"deviceName": opts.DeviceName,
		"deviceType": "Browser",
		"did":        opts.DeviceID,
		"si":         si,
	}
	innerJSON, err := json.Marshal(inner)
	if err != nil {
		return nil, err
	}
	aesCipher, err := aesCBCEncrypt(aesKey, iv, innerJSON)
	if err != nil {
		return nil, err
	}
	rsaCipher, err := rsaEncryptPKCS1v15(pubPEM, aesKey)
	if err != nil {
		return nil, err
	}

	// Step 3: Send encrypted wrapper (note: fnOS may NOT echo inner reqid on encrypted handshake)
	loginResp, err := c.sendUnsignedHandshake(ctx, conn, map[string]any{
		"req": "encrypted",
		"iv":  base64.StdEncoding.EncodeToString(iv),
		"rsa": base64.StdEncoding.EncodeToString(rsaCipher),
		"aes": base64.StdEncoding.EncodeToString(aesCipher),
	})
	if err != nil {
		return nil, err
	}

	// Step 4: Check for 2FA challenge or errors
	sess, err := c.handleLoginResponse(ctx, conn, opts, si, aesKey, iv, true, loginResp)
	if err != nil {
		return nil, err
	}
	return sess, nil
}

// Recover attempts passwordless session restoration:
//   - If skipAuthToken is false, first checks current fnos-token via signed user.authToken.
//   - Otherwise (or if authToken fails), calls signed user.tokenLogin with longToken to obtain a fresh fnos-token.
func (c *SessionClient) Recover(ctx context.Context, sess *Session, useRelayCookie, skipAuthToken bool) (*Session, error) {
	if sess == nil || sess.BaseURL == "" {
		return nil, &AuthError{Code: ErrCodeSessionExpired, Message: "missing session"}
	}
	if sess.Secret == "" || (sess.Token == "" && sess.LongToken == "") {
		return nil, &AuthError{Code: ErrCodeSessionExpired, Message: "session lacks recovery credentials (secret/longToken)"}
	}

	conn, err := c.dialMainWS(ctx, sess.BaseURL, useRelayCookie, sess.AccessCodeSess, sess.Token)
	if err != nil {
		return nil, err
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	si, err := c.fetchSI(ctx, conn)
	if err != nil {
		return nil, err
	}

	if !skipAuthToken && sess.Token != "" {
		resp, err := c.sendSignedRPC(ctx, conn, sess.Secret, map[string]any{
			"req":    "user.authToken",
			"reqid":  randomHex(12),
			"token":  sess.Token,
			"si":     si,
			"main":   true,
			"active": true,
		})
		if err == nil && isSucc(resp) {
			updated := *sess
			updated.LastVerifiedAt = time.Now().UTC()
			return &updated, nil
		}
	}

	if sess.LongToken == "" {
		return nil, &AuthError{Code: ErrCodeSessionExpired, Message: "fnos-token rejected and no longToken available"}
	}

	deviceType := sess.DeviceType
	if deviceType == "" {
		deviceType = "Browser"
	}
	resp, err := c.sendSignedRPC(ctx, conn, sess.Secret, map[string]any{
		"req":        "user.tokenLogin",
		"reqid":      randomHex(12),
		"token":      sess.LongToken,
		"si":         si,
		"deviceType": deviceType,
		"deviceName": sess.DeviceName,
		"did":        sess.DeviceID,
	})
	if err != nil {
		return nil, err
	}
	if !isSucc(resp) {
		return nil, classifyLoginError(resp, ErrCodeSessionExpired)
	}

	newToken, _ := resp["token"].(string)
	if newToken == "" {
		return nil, &AuthError{Code: ErrCodeSessionExpired, Message: "user.tokenLogin did not return a new token"}
	}

	updated := *sess
	updated.Token = newToken
	if lt, _ := resp["longToken"].(string); lt != "" {
		updated.LongToken = lt
	}
	// Note: in Browser mode, tokenLogin keeps the existing HMAC secret unless a plaintext base64 secret is explicitly returned.
	if sec, _ := resp["secret"].(string); sec != "" && deviceType == "CLI" {
		updated.Secret = sec
	}
	updated.UpdatedAt = time.Now().UTC()
	updated.LastVerifiedAt = updated.UpdatedAt
	return &updated, nil
}

// KeepaliveLoop maintains /websocket?type=main with JSON ping/pong (15s) and user.active (60s)
// until ctx is cancelled or the server drops/rejects the session.
// Note: fnOS /websocket?type=main does NOT respond to RFC 6455 Ping frames.
func (c *SessionClient) KeepaliveLoop(ctx context.Context, sess *Session, useRelayCookie bool, pingInterval, activeInterval time.Duration) error {
	if pingInterval <= 0 {
		pingInterval = 15 * time.Second
	}
	if activeInterval <= 0 {
		activeInterval = 60 * time.Second
	}
	conn, err := c.dialMainWS(ctx, sess.BaseURL, useRelayCookie, sess.AccessCodeSess, sess.Token)
	if err != nil {
		return err
	}
	defer conn.Close(websocket.StatusNormalClosure, "stop")

	si, err := c.fetchSI(ctx, conn)
	if err != nil {
		return err
	}
	authResp, err := c.sendSignedRPC(ctx, conn, sess.Secret, map[string]any{
		"req":    "user.authToken",
		"reqid":  randomHex(12),
		"token":  sess.Token,
		"si":     si,
		"main":   true,
		"active": true,
	})
	if err != nil {
		return err
	}
	if !isSucc(authResp) {
		return classifyLoginError(authResp, ErrCodeSessionExpired)
	}

	pingTicker := time.NewTicker(pingInterval)
	defer pingTicker.Stop()
	activeTicker := time.NewTicker(activeInterval)
	defer activeTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-pingTicker.C:
			pCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			err := conn.Write(pCtx, websocket.MessageText, []byte(`{"req":"ping"}`))
			if err != nil {
				cancel()
				return &AuthError{Code: ErrCodeNetwork, Message: "keepalive ping write failed", Err: err}
			}
			_, raw, err := conn.Read(pCtx)
			cancel()
			if err != nil {
				return &AuthError{Code: ErrCodeNetwork, Message: "keepalive pong read failed", Err: err}
			}
			if !strings.Contains(string(raw), `"pong"`) {
				// Ignore push notifications; keepalive still received live traffic.
			}
		case <-activeTicker.C:
			_, err := c.sendSignedRPC(ctx, conn, sess.Secret, map[string]any{
				"req":   "user.active",
				"reqid": randomHex(12),
			})
			if err != nil {
				return err
			}
		}
	}
}

func (c *SessionClient) handleLoginResponse(
	ctx context.Context,
	conn *websocket.Conn,
	opts LoginOptions,
	si string,
	aesKey, iv []byte,
	encryptedSecret bool,
	resp map[string]any,
) (*Session, error) {
	token, _ := resp["token"].(string)
	accessToken, _ := resp["accessToken"].(string)
	isTwofaEnforced, _ := resp["isTwofaEnforced"].(bool)
	isBindTwofa, _ := resp["isBindTwofaSecret"].(bool)
	secureEmail, _ := resp["secureEmail"].(string)

	if token == "" && (accessToken != "" || isTwofaEnforced) {
		if isTwofaEnforced && !isBindTwofa {
			return nil, &AuthError{
				Code:    ErrCodeTwoFactorSetupReq,
				Message: "NAS requires binding TOTP 2FA in fnOS Web UI before login",
			}
		}
		if opts.TwoFactorPrompt == nil {
			return nil, &AuthError{
				Code:        ErrCodeTwoFactorRequired,
				Message:     "2FA TOTP verification code required",
				AccessToken: accessToken,
				SecureEmail: secureEmail,
			}
		}
		code, err := opts.TwoFactorPrompt(secureEmail)
		if err != nil {
			return nil, err
		}
		code = strings.TrimSpace(code)
		if si == "" {
			si, err = c.fetchSI(ctx, conn)
			if err != nil {
				return nil, err
			}
		}
		verifyResp, err := c.sendUnsignedRPC(ctx, conn, map[string]any{
			"req":             "user.2fa.loginVerify",
			"reqid":           randomHex(12),
			"accessToken":     accessToken,
			"code":            code,
			"isTrustedDevice": opts.TrustDevice2FA,
			"stay":            1,
			"deviceName":      opts.DeviceName,
			"deviceType":      "Browser",
			"did":             opts.DeviceID,
			"si":              si,
		})
		if err != nil {
			return nil, err
		}
		if errno := intField(verifyResp, "errno"); errno == 135168 {
			return nil, &AuthError{Code: ErrCodeTwoFactorInvalid, Message: "invalid 2FA TOTP code", Errno: errno}
		}
		if !isSucc(verifyResp) {
			return nil, classifyLoginError(verifyResp, ErrCodeTwoFactorInvalid)
		}
		resp = verifyResp
		token, _ = resp["token"].(string)
		// 2FA verify response secret is plaintext Base64 unless encrypted with the initial AES key; handle both cleanly.
	}

	if !isSucc(resp) || token == "" {
		return nil, classifyLoginError(resp, ErrCodeInvalidCredentials)
	}

	rawSecret, _ := resp["secret"].(string)
	secretB64 := rawSecret
	if encryptedSecret && rawSecret != "" && len(aesKey) == 32 && len(iv) == 16 {
		if decrypted, err := decryptWebSecret(aesKey, iv, rawSecret); err == nil {
			secretB64 = decrypted
		}
	}

	longToken, _ := resp["longToken"].(string)
	backID, _ := resp["backId"].(string)
	uid := fmt.Sprintf("%v", resp["uid"])
	if uid == "<nil>" {
		uid = ""
	}
	isAdmin, _ := resp["admin"].(bool)
	now := time.Now().UTC()

	return &Session{
		FNID:           opts.FNID,
		BaseURL:        strings.TrimRight(opts.BaseURL, "/"),
		Username:       opts.Username,
		UID:            uid,
		IsAdmin:        isAdmin,
		DeviceID:       opts.DeviceID,
		DeviceName:     opts.DeviceName,
		DeviceType:     "Browser",
		Token:          token,
		LongToken:      longToken,
		Secret:         secretB64,
		BackID:         backID,
		AccessCodeSess: opts.AccessCodeSess,
		UpdatedAt:      now,
		LastVerifiedAt: now,
	}, nil
}

func (c *SessionClient) dialMainWS(ctx context.Context, baseURL string, useRelayCookie bool, accessCodeSess, fnosToken string) (*websocket.Conn, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	case "wss", "ws":
	default:
		return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	u.Path = "/websocket"
	u.RawQuery = "type=main"

	headers := http.Header{}
	originScheme := "https"
	if u.Scheme == "ws" {
		originScheme = "http"
	}
	headers.Set("Origin", originScheme+"://"+u.Host)

	var cookies []string
	if useRelayCookie {
		cookies = append(cookies, "mode=relay")
	}
	if accessCodeSess != "" {
		cookies = append(cookies, "os-access-code="+accessCodeSess)
	}
	if fnosToken != "" {
		cookies = append(cookies, "fnos-token="+fnosToken)
	}
	if len(cookies) > 0 {
		headers.Set("Cookie", strings.Join(cookies, "; "))
	}

	dialCtx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()

	dialOpts := &websocket.DialOptions{
		HTTPClient:      c.HTTPClient,
		HTTPHeader:      headers,
		CompressionMode: websocket.CompressionDisabled,
	}
	conn, resp, err := websocket.Dial(dialCtx, u.String(), dialOpts)
	if err != nil {
		if resp != nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
			_ = resp.Body.Close()
			if AccessCodeChallengeDetected(resp, body) {
				return nil, &AuthError{Code: ErrCodeAccessCodeRequired, Message: "fnOS gateway requires Access Code verification before WebSocket login"}
			}
			if resp.StatusCode == http.StatusTooManyRequests {
				return nil, &AuthError{Code: ErrCodeRateLimited, Message: "FN Connect gateway rate limited (HTTP 429)"}
			}
		}
		return nil, &AuthError{Code: ErrCodeNetwork, Message: "failed to dial /websocket?type=main", Err: err}
	}
	conn.SetReadLimit(256 * 1024)
	return conn, nil
}

func (c *SessionClient) fetchSI(ctx context.Context, conn *websocket.Conn) (string, error) {
	resp, err := c.sendUnsignedRPC(ctx, conn, map[string]any{
		"req":   "util.getSI",
		"reqid": randomHex(12),
	})
	if err != nil {
		return "", err
	}
	si, _ := resp["si"].(string)
	if si == "" {
		return "", &AuthError{Code: ErrCodeServerError, Message: "util.getSI returned empty si"}
	}
	return si, nil
}

func (c *SessionClient) sendUnsignedRPC(ctx context.Context, conn *websocket.Conn, payload map[string]any) (map[string]any, error) {
	reqid, _ := payload["reqid"].(string)
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return c.writeAndReadJSON(ctx, conn, raw, reqid)
}

func (c *SessionClient) sendUnsignedHandshake(ctx context.Context, conn *websocket.Conn, payload map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return c.writeAndReadJSON(ctx, conn, raw, "")
}

func (c *SessionClient) sendSignedRPC(ctx context.Context, conn *websocket.Conn, secretB64 string, payload map[string]any) (map[string]any, error) {
	reqid, _ := payload["reqid"].(string)
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	signed, err := SignRPCMessage(secretB64, raw)
	if err != nil {
		return nil, err
	}
	return c.writeAndReadJSON(ctx, conn, signed, reqid)
}

func (c *SessionClient) writeAndReadJSON(ctx context.Context, conn *websocket.Conn, frame []byte, expectedReqID string) (map[string]any, error) {
	rCtx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()

	if err := conn.Write(rCtx, websocket.MessageText, frame); err != nil {
		return nil, &AuthError{Code: ErrCodeNetwork, Message: "ws RPC write failed", Err: err}
	}

	for {
		_, data, err := conn.Read(rCtx)
		if err != nil {
			return nil, &AuthError{Code: ErrCodeNetwork, Message: "ws RPC read failed", Err: err}
		}
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil {
			continue
		}
		if expectedReqID != "" {
			if rid, _ := m["reqid"].(string); rid != "" && rid != expectedReqID {
				continue
			}
		}
		return m, nil
	}
}

// SignRPCMessage prepends Base64(HMAC-SHA256(Base64Decode(secretB64), jsonBytes)) to jsonBytes.
func SignRPCMessage(secretB64 string, jsonBytes []byte) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(secretB64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 secret: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(jsonBytes)
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	out := make([]byte, len(sig)+len(jsonBytes))
	copy(out, sig)
	copy(out[len(sig):], jsonBytes)
	return out, nil
}

func decryptWebSecret(aesKey, iv []byte, cipherB64 string) (string, error) {
	ct, err := base64.StdEncoding.DecodeString(cipherB64)
	if err != nil {
		return "", err
	}
	plain, err := aesCBCDecrypt(aesKey, iv, ct)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(plain), nil
}

func aesCBCEncrypt(key, iv, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padLen := aes.BlockSize - (len(plaintext) % aes.BlockSize)
	padded := make([]byte, len(plaintext)+padLen)
	copy(padded, plaintext)
	for i := len(plaintext); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out, nil
}

func aesCBCDecrypt(key, iv, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, errors.New("invalid AES-CBC ciphertext length")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ciphertext)
	padLen := int(out[len(out)-1])
	if padLen == 0 || padLen > aes.BlockSize || padLen > len(out) {
		return nil, errors.New("invalid PKCS#7 padding")
	}
	for i := len(out) - padLen; i < len(out); i++ {
		if int(out[i]) != padLen {
			return nil, errors.New("corrupt PKCS#7 padding")
		}
	}
	return out[:len(out)-padLen], nil
}

func rsaEncryptPKCS1v15(pubPEM string, data []byte) ([]byte, error) {
	block, _ := pem.Decode([]byte(pubPEM))
	if block == nil {
		return nil, errors.New("failed to decode RSA PEM")
	}
	var pub *rsa.PublicKey
	if k, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		var ok bool
		pub, ok = k.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("PEM key is not RSA")
		}
	} else if k2, err2 := x509.ParsePKCS1PublicKey(block.Bytes); err2 == nil {
		pub = k2
	} else {
		return nil, fmt.Errorf("parse RSA public key failed: %w", err)
	}
	return rsa.EncryptPKCS1v15(rand.Reader, pub, data)
}

func isSucc(m map[string]any) bool {
	res, _ := m["result"].(string)
	return strings.EqualFold(res, "succ") || strings.EqualFold(res, "success")
}

func intField(m map[string]any, k string) int {
	if v, ok := m[k].(float64); ok {
		return int(v)
	}
	return 0
}

func classifyLoginError(resp map[string]any, fallback AuthErrorCode) *AuthError {
	errno := intField(resp, "errno")
	msg, _ := resp["msg"].(string)
	if msg == "" {
		msg, _ = resp["errmsg"].(string)
	}
	lower := strings.ToLower(msg)
	code := fallback
	switch {
	case strings.Contains(lower, "captcha") || strings.Contains(lower, "verify") && strings.Contains(lower, "code"):
		code = ErrCodeCaptchaOrChallenge
	case strings.Contains(lower, "too many") || strings.Contains(lower, "limit") || errno == 429:
		code = ErrCodeRateLimited
	case strings.Contains(lower, "expire") || strings.Contains(lower, "invalid token"):
		code = ErrCodeSessionExpired
	case strings.Contains(lower, "password") || strings.Contains(lower, "user") || errno == 131072 || errno == 131073:
		code = ErrCodeInvalidCredentials
	}
	if msg == "" {
		msg = fmt.Sprintf("fnOS rejected request (errno=%d)", errno)
	}
	return &AuthError{Code: code, Message: msg, Errno: errno}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randomBase62(n int) []byte {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	out := make([]byte, n)
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	for i := range out {
		out[i] = alphabet[int(buf[i])%len(alphabet)]
	}
	return out
}

// RedactSensitive strips tokens/cookies/secrets from log strings before output.
func RedactSensitive(s string) string {
	for _, marker := range []string{"fnos-token=", "os-access-code=", "Bearer ", "longToken", "secret"} {
		if idx := strings.Index(s, marker); idx >= 0 {
			var b bytes.Buffer
			b.WriteString(s[:idx+len(marker)])
			b.WriteString("[REDACTED]")
			s = b.String()
		}
	}
	return s
}
