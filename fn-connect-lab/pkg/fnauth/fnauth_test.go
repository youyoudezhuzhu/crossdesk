package fnauth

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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestNormalizeFNID(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"My-NAS", "my-nas", true},
		{"https://home-nas.fnos.net/", "home-nas", true},
		{"http://nas123.fnos.net:443/app/foo", "nas123", true},
		{"-bad", "", false},
		{"bad-", "", false},
		{"bad_char", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, err := NormalizeFNID(tc.in)
		if tc.ok && (err != nil || got != tc.want) {
			t.Fatalf("NormalizeFNID(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Fatalf("NormalizeFNID(%q) succeeded (%q), want error", tc.in, got)
		}
	}
}

func TestDiscoverAndRateLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("fn-sign") == "" || !strings.Contains(r.Header.Get("authx"), "sign=") {
			t.Errorf("missing fn-sign or authx headers")
		}
		if r.URL.Query().Get("rl") == "1" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "ok",
			"data": map[string]any{
				"ipv4":              []string{"192.168.31.50"},
				"publicIpv6":        []string{"240e::1"},
				"fn":                []string{"my-nas.fnos.net:443"},
				"forbbidPublicIpv6": false,
				"ver":               "1.2.0",
				"port":              map[string]any{"httpPort": 8000, "httpsPort": 8001},
			},
		})
	}))
	defer srv.Close()

	res, err := Discover(context.Background(), srv.Client(), srv.URL, "My-NAS")
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if res.RelayBaseURL() != "https://my-nas.fnos.net" || len(res.IPv4) != 1 || res.IPv4[0] != "192.168.31.50" {
		t.Fatalf("unexpected discovery result: %+v", res)
	}

	_, err = Discover(context.Background(), srv.Client(), srv.URL+"?rl=1", "My-NAS")
	var ae *AuthError
	if err == nil || !errorsAsAuth(err, &ae) || ae.Code != ErrCodeRateLimited {
		t.Fatalf("expected RATE_LIMITED error, got: %v", err)
	}
}

func TestAccessCodeFlow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/access_code_verify" {
			got, _ := base64.StdEncoding.DecodeString(r.Header.Get("x-access-code"))
			if string(got) == "secret123" {
				http.SetCookie(w, &http.Cookie{Name: "os-access-code", Value: "ac-sess-xyz"})
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// Simulate fnOS HTTP 200 HTML Access Code challenge
		if !strings.Contains(r.Header.Get("Cookie"), "os-access-code=ac-sess-xyz") {
			w.Header().Set("x-trim-safe-code-challenge", "1")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><script>location="/access_code_verify"</script></html>`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	need, err := DetectAccessCode(context.Background(), srv.Client(), srv.URL, "/app/fnconnectlab/api/health", "")
	if err != nil || !need {
		t.Fatalf("expected access code challenge detection, got need=%v err=%v", need, err)
	}

	if _, err := VerifyAccessCode(context.Background(), srv.Client(), srv.URL, "wrong"); err == nil {
		t.Fatal("expected invalid access code error")
	}

	cookieVal, err := VerifyAccessCode(context.Background(), srv.Client(), srv.URL, "secret123")
	if err != nil || cookieVal != "ac-sess-xyz" {
		t.Fatalf("VerifyAccessCode = (%q, %v), want ac-sess-xyz", cookieVal, err)
	}

	needAfter, err := DetectAccessCode(context.Background(), srv.Client(), srv.URL, "/app/fnconnectlab/api/health", cookieVal)
	if err != nil || needAfter {
		t.Fatalf("expected no challenge after cookie, got need=%v err=%v", needAfter, err)
	}
}

func TestWebLogin2FAAndPasswordlessRecover(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	rawHMACSecret := []byte("0123456789abcdef0123456789abcdef")
	secretB64 := base64.StdEncoding.EncodeToString(rawHMACSecret)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/websocket" {
			http.NotFound(w, r)
			return
		}
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "done")

		var lastAESKey, lastIV []byte
		for {
			_, raw, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			// Check if signed RPC (base64 HMAC prefix + '{')
			var msg map[string]any
			if idx := strings.IndexByte(string(raw), '{'); idx > 0 {
				sig := string(raw[:idx])
				jsonPart := raw[idx:]
				mac := hmac.New(sha256.New, rawHMACSecret)
				mac.Write(jsonPart)
				wantSig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
				if sig != wantSig {
					_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"result":"fail","msg":"bad hmac signature"}`))
					continue
				}
				_ = json.Unmarshal(jsonPart, &msg)
			} else {
				_ = json.Unmarshal(raw, &msg)
			}

			switch msg["req"] {
			case "util.crypto.getRSAPub":
				reply(conn, r.Context(), map[string]any{"reqid": msg["reqid"], "pub": pubPEM, "si": "si-12345"})
			case "util.getSI":
				reply(conn, r.Context(), map[string]any{"reqid": msg["reqid"], "si": "si-67890"})
			case "encrypted":
				iv, _ := base64.StdEncoding.DecodeString(msg["iv"].(string))
				rsaCt, _ := base64.StdEncoding.DecodeString(msg["rsa"].(string))
				aesCt, _ := base64.StdEncoding.DecodeString(msg["aes"].(string))
				aesKey, err := rsa.DecryptPKCS1v15(rand.Reader, priv, rsaCt)
				if err != nil {
					t.Errorf("RSA decrypt failed: %v", err)
					return
				}
				plain, err := aesCBCDecrypt(aesKey, iv, aesCt)
				if err != nil {
					t.Errorf("AES decrypt failed: %v", err)
					return
				}
				lastAESKey, lastIV = aesKey, iv
				var inner map[string]any
				_ = json.Unmarshal(plain, &inner)
				if inner["user"] == "admin2fa" && inner["password"] == "pass123" {
					reply(conn, r.Context(), map[string]any{
						"result":            "succ",
						"accessToken":       "totp-challenge-tok",
						"isTwofaEnforced":   true,
						"isBindTwofaSecret": true,
						"secureEmail":       "a***@example.com",
					})
				} else if inner["user"] == "admin" && inner["password"] == "pass123" {
					encSec, _ := encryptSecret(lastAESKey, lastIV, rawHMACSecret)
					reply(conn, r.Context(), map[string]any{
						"result":    "succ",
						"token":     "tok-initial",
						"longToken": "long-tok-1",
						"secret":    encSec,
						"uid":       1000,
						"admin":     true,
					})
				} else {
					reply(conn, r.Context(), map[string]any{"result": "fail", "errno": 131073, "msg": "wrong password"})
				}
			case "user.2fa.loginVerify":
				if msg["code"] == "654321" {
					encSec, _ := encryptSecret(lastAESKey, lastIV, rawHMACSecret)
					reply(conn, r.Context(), map[string]any{
						"reqid":     msg["reqid"],
						"result":    "succ",
						"token":     "tok-2fa-ok",
						"longToken": "long-tok-2fa",
						"secret":    encSec,
						"uid":       1000,
						"admin":     true,
					})
				} else {
					reply(conn, r.Context(), map[string]any{"reqid": msg["reqid"], "result": "fail", "errno": 135168, "msg": "invalid code"})
				}
			case "user.authToken":
				if msg["token"] == "tok-initial" {
					reply(conn, r.Context(), map[string]any{"reqid": msg["reqid"], "result": "fail", "msg": "invalid token"})
				} else {
					reply(conn, r.Context(), map[string]any{"reqid": msg["reqid"], "result": "succ"})
				}
			case "user.tokenLogin":
				if msg["token"] == "long-tok-1" {
					reply(conn, r.Context(), map[string]any{
						"reqid":     msg["reqid"],
						"result":    "succ",
						"token":     "tok-refreshed",
						"longToken": "long-tok-2",
					})
				} else {
					reply(conn, r.Context(), map[string]any{"reqid": msg["reqid"], "result": "fail", "msg": "expired"})
				}
			}
		}
	}))
	defer srv.Close()

	sc := &SessionClient{HTTPClient: srv.Client(), RPCTimeout: 5 * time.Second}

	// 1. Standard encrypted WebLogin
	sess, err := sc.WebLogin(context.Background(), LoginOptions{
		BaseURL:  srv.URL,
		FNID:     "mynas",
		Username: "admin",
		Password: "pass123",
	})
	if err != nil {
		t.Fatalf("WebLogin failed: %v", err)
	}
	if sess.Token != "tok-initial" || sess.Secret != secretB64 {
		t.Fatalf("unexpected session after WebLogin: token=%q secretMatch=%v", sess.Token, sess.Secret == secretB64)
	}

	// 2. Passwordless Recover (authToken rejected -> falls through to HMAC-signed tokenLogin)
	rec, err := sc.Recover(context.Background(), sess, true, false)
	if err != nil {
		t.Fatalf("Recover failed: %v", err)
	}
	if rec.Token != "tok-refreshed" || rec.LongToken != "long-tok-2" {
		t.Fatalf("unexpected recovered tokens: %+v", rec)
	}

	// 3. 2FA WebLogin
	sess2FA, err := sc.WebLogin(context.Background(), LoginOptions{
		BaseURL:        srv.URL,
		FNID:           "mynas",
		Username:       "admin2fa",
		Password:       "pass123",
		TrustDevice2FA: true,
		TwoFactorPrompt: func(email string) (string, error) {
			return "654321", nil
		},
	})
	if err != nil || sess2FA.Token != "tok-2fa-ok" {
		t.Fatalf("2FA login failed: sess=%+v err=%v", sess2FA, err)
	}

	// 4. Encrypted store round-trip + permissions + redaction
	tmpDir := t.TempDir()
	store := &EncryptedSessionStore{Dir: tmpDir}
	if err := store.Save(rec); err != nil {
		t.Fatalf("store.Save failed: %v", err)
	}
	fi, err := os.Stat(filepath.Join(tmpDir, "session.enc"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 session file, got mode=%v err=%v", fi.Mode().Perm(), err)
	}
	loaded, err := store.Load()
	if err != nil || loaded.Token != "tok-refreshed" {
		t.Fatalf("store.Load mismatch: %+v err=%v", loaded, err)
	}
	redacted := RedactSensitive("Cookie: fnos-token=supersecret123")
	if strings.Contains(redacted, "supersecret123") {
		t.Fatalf("RedactSensitive leaked secret: %q", redacted)
	}

	// 5. Gateway HTTP 200 "invalid token" quirk detection
	fakeResp := &http.Response{StatusCode: http.StatusOK}
	if !GatewayTokenRejected(fakeResp, []byte("invalid token")) {
		t.Fatal("expected HTTP 200 'invalid token' to be detected as rejected")
	}
}

func encryptSecret(key, iv, raw []byte) (string, error) {
	ct, err := aesCBCEncrypt(key, iv, raw)
	if err != nil {
		return "", err
	}
	_ = aes.BlockSize
	_ = cipher.BlockMode(nil)
	return base64.StdEncoding.EncodeToString(ct), nil
}

func reply(conn *websocket.Conn, ctx context.Context, m map[string]any) {
	b, _ := json.Marshal(m)
	_ = conn.Write(ctx, websocket.MessageText, b)
}

func errorsAsAuth(err error, target **AuthError) bool {
	if ae, ok := err.(*AuthError); ok {
		*target = ae
		return true
	}
	return false
}
