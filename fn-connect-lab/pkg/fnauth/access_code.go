package fnauth

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// AccessCodeChallengeDetected inspects an HTTP response for fnOS >= 1.2.0203 Access Code interception.
// Note: fnOS gateway often returns HTTP 200 HTML with header x-trim-safe-code-challenge: 1 rather than 401.
func AccessCodeChallengeDetected(resp *http.Response, body []byte) bool {
	if resp == nil {
		return false
	}
	if strings.TrimSpace(resp.Header.Get("x-trim-safe-code-challenge")) == "1" {
		return true
	}
	if loc := resp.Header.Get("Location"); strings.Contains(loc, "/access_code_verify") {
		return true
	}
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "<") && strings.Contains(trimmed, "/access_code_verify") {
		return true
	}
	return false
}

// DetectAccessCode probes a safe app path (without hitting /access_code_verify) to see if Access Code is active.
func DetectAccessCode(ctx context.Context, httpClient *http.Client, baseURL, probePath, existingAccessCode string) (bool, error) {
	client := noRedirectClient(httpClient)
	if probePath == "" {
		probePath = "/app/fnconnectlab/api/health"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+probePath, nil)
	if err != nil {
		return false, err
	}
	cookies := []string{"mode=relay"}
	if existingAccessCode != "" {
		cookies = append(cookies, "os-access-code="+existingAccessCode)
	}
	req.Header.Set("Cookie", strings.Join(cookies, "; "))

	resp, err := client.Do(req)
	if err != nil {
		return false, &AuthError{Code: ErrCodeNetwork, Message: "access-code probe failed", Err: err}
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	return AccessCodeChallengeDetected(resp, body), nil
}

// VerifyAccessCode submits the user-provided Access Code to /access_code_verify and extracts os-access-code cookie.
func VerifyAccessCode(ctx context.Context, httpClient *http.Client, baseURL, accessCode string) (string, error) {
	if strings.TrimSpace(accessCode) == "" {
		return "", &AuthError{Code: ErrCodeAccessCodeInvalid, Message: "access code cannot be empty"}
	}
	client := noRedirectClient(httpClient)
	url := strings.TrimRight(baseURL, "/") + "/access_code_verify"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("x-access-code", base64.StdEncoding.EncodeToString([]byte(accessCode)))
	req.Header.Set("x-access-source", "web")
	req.Header.Set("Cookie", "mode=relay")

	resp, err := client.Do(req)
	if err != nil {
		return "", &AuthError{Code: ErrCodeNetwork, Message: "access-code verify request failed", Err: err}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8*1024))

	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusOK:
		for _, c := range resp.Cookies() {
			if c.Name == "os-access-code" && c.Value != "" {
				return c.Value, nil
			}
		}
		return "", &AuthError{Code: ErrCodeAccessCodeInvalid, Message: "gateway did not return os-access-code cookie"}
	case http.StatusUnauthorized, http.StatusForbidden:
		return "", &AuthError{Code: ErrCodeAccessCodeInvalid, Message: fmt.Sprintf("access code rejected (HTTP %d)", resp.StatusCode)}
	case http.StatusTooManyRequests:
		return "", &AuthError{Code: ErrCodeRateLimited, Message: "access code rate limited / temporarily blocked (HTTP 429)"}
	default:
		return "", &AuthError{Code: ErrCodeNetwork, Message: fmt.Sprintf("unexpected access code response HTTP %d", resp.StatusCode)}
	}
}

func noRedirectClient(base *http.Client) *http.Client {
	if base == nil {
		return &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	clone := *base
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &clone
}
