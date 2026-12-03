package fnauth

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultDiscoveryURL is the public FN Connect address discovery endpoint observed in fnOS web frontend.
	// Note: This is an undocumented frontend endpoint; callers MUST gracefully fall back to <fn-id>.fnos.net on failure.
	DefaultDiscoveryURL = "https://fnos.net/api/v1/fn/con"

	discoveryAuthPrefix = "NDzZTVxnRKP8Z0jXg1VAMonaG8akvh"
	discoveryAuthSuffix = "zIGtkc3dqZnJpd29qZXJqa2w7c"
)

// DiscoveryResult contains endpoints advertised by FN Connect discovery for an FN ID.
type DiscoveryResult struct {
	FNID             string   `json:"fn_id"`
	IPv4             []string `json:"ipv4"`
	IPv6             []string `json:"ipv6"`
	PublicIPv4       []string `json:"public_ipv4"`
	PublicIPv6       []string `json:"public_ipv6"`
	FN               []string `json:"fn"`
	HTTPPort         uint16   `json:"http_port"`
	HTTPSPort        uint16   `json:"https_port"`
	ForbidPublicIPv6 bool     `json:"forbid_public_ipv6"`
	Version          string   `json:"version"`
}

// RelayBaseURL returns the canonical HTTPS base URL for FN Connect relay access.
func (d *DiscoveryResult) RelayBaseURL() string {
	if d != nil && len(d.FN) > 0 {
		host := strings.TrimSpace(d.FN[0])
		host = strings.TrimSuffix(host, ":443")
		if host != "" {
			return "https://" + host
		}
	}
	if d != nil && d.FNID != "" {
		return "https://" + d.FNID + ".fnos.net"
	}
	return ""
}

// NormalizeFNID validates and normalizes user input such as "my-nas", "https://my-nas.fnos.net/".
func NormalizeFNID(raw string) (string, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimSuffix(s, ".fnos.net")
	if len(s) == 0 || len(s) > 63 {
		return "", errors.New("FN ID must be 1..63 ASCII characters")
	}
	if s[0] == '-' || s[len(s)-1] == '-' {
		return "", errors.New("FN ID cannot start or end with '-'")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return "", fmt.Errorf("FN ID contains invalid character %q", c)
		}
	}
	return s, nil
}

// Discover queries FN Connect discovery to retrieve LAN/public/relay endpoints for an FN ID.
func Discover(ctx context.Context, httpClient *http.Client, discoveryURL, rawFNID string) (*DiscoveryResult, error) {
	fnID, err := NormalizeFNID(rawFNID)
	if err != nil {
		return nil, err
	}
	if discoveryURL == "" {
		discoveryURL = DefaultDiscoveryURL
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 8 * time.Second}
	}

	bodyBytes, err := json.Marshal(struct {
		FNID string `json:"fnId"`
	}{FNID: fnID})
	if err != nil {
		return nil, err
	}

	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	nonce := randomSixDigitNonce()
	fnSign := computeDiscoveryFNSign(fnID, ts)
	authx := computeDiscoveryAuthx("/api/v1/fn/con", nonce, ts, bodyBytes)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, discoveryURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("fn-sign", fnSign)
	req.Header.Set("authx", authx)

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, &AuthError{Code: ErrCodeNetwork, Message: "discovery request failed", Err: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, &AuthError{Code: ErrCodeRateLimited, Message: "FN Connect discovery rate limited (HTTP 429)"}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &AuthError{Code: ErrCodeNetwork, Message: fmt.Sprintf("discovery HTTP %d", resp.StatusCode)}
	}

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, err
	}

	var envelope struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data struct {
			IPv4             []string `json:"ipv4"`
			IPv6             []string `json:"ipv6"`
			PublicIPv4       []string `json:"publicIpv4"`
			PublicIPv6       []string `json:"publicIpv6"`
			FN               []string `json:"fn"`
			ForbidPublicIPv6 bool     `json:"forbbidPublicIpv6"`
			Version          string   `json:"ver"`
			Port             struct {
				HTTPPort  uint16 `json:"httpPort"`
				HTTPSPort uint16 `json:"httpsPort"`
			} `json:"port"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rawResp, &envelope); err != nil {
		return nil, fmt.Errorf("invalid discovery JSON: %w", err)
	}
	if envelope.Code != 0 {
		return nil, &AuthError{
			Code:    ErrCodeDiscoveryFailed,
			Message: fmt.Sprintf("discovery error code %d: %s", envelope.Code, envelope.Msg),
		}
	}
	return &DiscoveryResult{
		FNID:             fnID,
		IPv4:             envelope.Data.IPv4,
		IPv6:             envelope.Data.IPv6,
		PublicIPv4:       envelope.Data.PublicIPv4,
		PublicIPv6:       envelope.Data.PublicIPv6,
		FN:               envelope.Data.FN,
		HTTPPort:         envelope.Data.Port.HTTPPort,
		HTTPSPort:        envelope.Data.Port.HTTPSPort,
		ForbidPublicIPv6: envelope.Data.ForbidPublicIPv6,
		Version:          envelope.Data.Version,
	}, nil
}

func computeDiscoveryFNSign(fnID, tsMs string) string {
	sum := sha256.Sum256([]byte("trim_connect`" + fnID + "`" + tsMs + "`anna"))
	return hex.EncodeToString(sum[:])
}

func computeDiscoveryAuthx(path, nonce, tsMs string, body []byte) string {
	bodyMD5 := md5.Sum(body)
	raw := discoveryAuthPrefix + "_" + path + "_" + nonce + "_" + tsMs + "_" + hex.EncodeToString(bodyMD5[:]) + "_" + discoveryAuthSuffix
	sign := md5.Sum([]byte(raw))
	return fmt.Sprintf("nonce=%s&timestamp=%s&sign=%s", nonce, tsMs, hex.EncodeToString(sign[:]))
}

func randomSixDigitNonce() string {
	n, err := rand.Int(rand.Reader, big.NewInt(900000))
	if err != nil {
		return "500000"
	}
	return strconv.FormatInt(100000+n.Int64(), 10)
}
