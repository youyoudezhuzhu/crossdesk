package fnconnect

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	sm "github.com/crossdesk-fnconnect/network-adapters/session-manager"
)

// ConnectionStrategy mirrors the 5 user-selectable policies in Section 5.1.
type ConnectionStrategy string

const (
	StrategyAuto             ConnectionStrategy = "AUTO"
	StrategyDirectOnly       ConnectionStrategy = "DIRECT_ONLY"
	StrategyFNConnectRelay   ConnectionStrategy = "FN_CONNECT_RELAY"
	StrategyNativeTURN       ConnectionStrategy = "NATIVE_TURN"
	StrategyUpstreamOriginal ConnectionStrategy = "UPSTREAM_ORIGINAL"
)

// SignalingPath identifies how the client reached the CrossDesk signaling server.
type SignalingPath string

const (
	SignalLAN        SignalingPath = "LAN_IP"
	SignalPublic     SignalingPath = "PUBLIC_DIRECT"
	SignalVirtualLAN SignalingPath = "VIRTUAL_LAN"
	SignalFNConnect  SignalingPath = "FN_CONNECT"
	SignalUpstream   SignalingPath = "UPSTREAM_CLOUD"
)

// MediaPath identifies the actual active media transport path (decoupled from signaling).
type MediaPath string

const (
	MediaLANDirect      MediaPath = "LAN_DIRECT"
	MediaPublicDirect   MediaPath = "PUBLIC_DIRECT"
	MediaP2P            MediaPath = "P2P_NAT_TRAVERSAL"
	MediaFNConnectRelay MediaPath = "FN_CONNECT_RELAY"
	MediaNativeTURN     MediaPath = "NATIVE_TURN"
)

// EndpointCandidate represents one probeable signaling address for a bound NAS.
type EndpointCandidate struct {
	Path     SignalingPath `json:"path"`
	BaseURL  string        `json:"base_url"`
	UseRelay bool          `json:"use_relay"`
	Priority int           `json:"priority"` // lower is preferred
}

// ProbeOutcome records the latency and verified server identity of a candidate.
type ProbeOutcome struct {
	Candidate         EndpointCandidate `json:"candidate"`
	Reachable         bool              `json:"reachable"`
	RTTMs             float64           `json:"rtt_ms"`
	ServerFingerprint string            `json:"server_fingerprint,omitempty"`
	ServerVersion     string            `json:"server_version,omitempty"`
	IdentityMismatch  bool              `json:"identity_mismatch"`
	Error             string            `json:"error,omitempty"`
}

// ConnectionTelemetry exposes real-time status for client toolbars (Section 5.2).
// Estimated traffic is explicitly flagged so it is never misrepresented as official billing.
type ConnectionTelemetry struct {
	Strategy             ConnectionStrategy `json:"strategy"`
	ActualSignalingPath  SignalingPath      `json:"actual_signaling_path"`
	ActualMediaPath      MediaPath          `json:"actual_media_path"`
	IsRelayed            bool               `json:"is_relayed"`
	RTTMs                float64            `json:"rtt_ms"`
	BitrateKbps          float64            `json:"bitrate_kbps"`
	FPS                  float64            `json:"fps"`
	Resolution           string             `json:"resolution"`
	PacketLossPercent    float64            `json:"packet_loss_percent"`
	SessionBytesEstimate int64              `json:"session_bytes_estimate"`
	TrafficIsEstimate    bool               `json:"traffic_is_estimate"`
	ConnectedDurationSec float64            `json:"connected_duration_sec"`
	DiagnosticCode       sm.DiagnosticCode  `json:"diagnostic_code"`
	DiagnosticDetail     string             `json:"diagnostic_detail,omitempty"`
}

// TransportManager performs multi-address probing, server identity consistency verification,
// single-winner selection (no duplicate sessions), and active-session stability protection.
type TransportManager struct {
	mu            sync.Mutex
	strategy      ConnectionStrategy
	sessions      *sm.FnSessionManager
	httpClient    *http.Client
	activeSession bool
	selected      *ProbeOutcome
	telemetry     ConnectionTelemetry
}

func NewTransportManager(sessions *sm.FnSessionManager, httpClient *http.Client) *TransportManager {
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 4 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &TransportManager{
		strategy:   StrategyAuto,
		sessions:   sessions,
		httpClient: httpClient,
		telemetry: ConnectionTelemetry{
			Strategy:          StrategyAuto,
			TrafficIsEstimate: true,
			DiagnosticCode:    sm.DiagOK,
		},
	}
}

func (tm *TransportManager) SetStrategy(s ConnectionStrategy) {
	tm.mu.Lock()
	tm.strategy = s
	tm.telemetry.Strategy = s
	tm.mu.Unlock()
}

func (tm *TransportManager) Strategy() ConnectionStrategy {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return tm.strategy
}

// SetActiveSession locks the active route so background network probes do not disrupt a live desktop session.
func (tm *TransportManager) SetActiveSession(active bool) {
	tm.mu.Lock()
	tm.activeSession = active
	tm.mu.Unlock()
}

// SelectSignalingEndpoint probes all configured NAS endpoints in parallel, verifies server identity
// fingerprint consistency across LAN/Public/FN Connect addresses, and picks the single highest-priority
// reachable endpoint without spawning duplicate sessions.
func (tm *TransportManager) SelectSignalingEndpoint(ctx context.Context) (*ProbeOutcome, []ProbeOutcome, sm.DiagnosticCode, error) {
	tm.mu.Lock()
	strat := tm.strategy
	if tm.activeSession && tm.selected != nil {
		cp := *tm.selected
		tm.mu.Unlock()
		return &cp, []ProbeOutcome{cp}, sm.DiagOK, nil
	}
	tm.mu.Unlock()

	if strat == StrategyUpstreamOriginal {
		return nil, nil, sm.DiagOK, errors.New("UPSTREAM_ORIGINAL mode active: FN Connect adapter disabled")
	}

	b := tm.sessions.Binding()
	if b == nil {
		return nil, nil, sm.DiagReauthRequired, errors.New("no FN Connect NAS binding")
	}

	candidates := buildCandidates(b, strat)
	if len(candidates) == 0 {
		return nil, nil, sm.DiagNASOffline, errors.New("no eligible NAS endpoints for selected strategy")
	}

	results := make([]ProbeOutcome, len(candidates))
	var wg sync.WaitGroup
	for i, cand := range candidates {
		wg.Add(1)
		go func(idx int, c EndpointCandidate) {
			defer wg.Done()
			results[idx] = tm.probeOne(ctx, b, c)
		}(i, cand)
	}
	wg.Wait()

	var winner *ProbeOutcome
	for i := range results {
		r := &results[i]
		if !r.Reachable || r.IdentityMismatch {
			continue
		}
		if winner == nil || r.Candidate.Priority < winner.Candidate.Priority {
			cp := *r
			winner = &cp
		}
	}

	if winner == nil {
		// Distinguish auth failure vs FN Connect unavailable vs NAS offline
		for _, r := range results {
			if r.IdentityMismatch {
				return nil, results, sm.DiagRemoteAuthFailed, errors.New("server identity fingerprint mismatch across addresses (possible wrong NAS or MITM)")
			}
			if strings.Contains(r.Error, "expired") {
				return nil, results, sm.DiagFNLoginExpired, errors.New(r.Error)
			}
		}
		return nil, results, sm.DiagNASOffline, errors.New("all NAS signaling endpoints unreachable")
	}

	if b.ServerFingerprint == "" && winner.ServerFingerprint != "" {
		_ = tm.sessions.UpdateServerFingerprint(winner.ServerFingerprint)
	}

	tm.mu.Lock()
	tm.selected = winner
	tm.telemetry.ActualSignalingPath = winner.Candidate.Path
	tm.telemetry.DiagnosticCode = sm.DiagOK
	tm.mu.Unlock()
	return winner, results, sm.DiagOK, nil
}

// AllowedMediaPaths returns the ordered media fallback chain for the current strategy,
// keeping signaling and media paths strictly independent (Section 4.2 & 5.1).
func (tm *TransportManager) AllowedMediaPaths() []MediaPath {
	switch tm.Strategy() {
	case StrategyDirectOnly:
		return []MediaPath{MediaLANDirect, MediaPublicDirect, MediaP2P}
	case StrategyFNConnectRelay:
		return []MediaPath{MediaFNConnectRelay}
	case StrategyNativeTURN:
		return []MediaPath{MediaNativeTURN}
	case StrategyUpstreamOriginal:
		return []MediaPath{MediaLANDirect, MediaPublicDirect, MediaP2P, MediaNativeTURN}
	default: // StrategyAuto
		return []MediaPath{MediaLANDirect, MediaPublicDirect, MediaP2P, MediaFNConnectRelay, MediaNativeTURN}
	}
}

func (tm *TransportManager) UpdateTelemetry(t ConnectionTelemetry) {
	t.TrafficIsEstimate = true
	tm.mu.Lock()
	tm.telemetry = t
	tm.mu.Unlock()
}

func (tm *TransportManager) Telemetry() ConnectionTelemetry {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return tm.telemetry
}

func buildCandidates(b *sm.Binding, strat ConnectionStrategy) []EndpointCandidate {
	var list []EndpointCandidate
	lanPrio := 10
	if !b.PreferLAN {
		lanPrio = 35
	}
	if b.LANAddress != "" && strat != StrategyFNConnectRelay {
		list = append(list, EndpointCandidate{Path: SignalLAN, BaseURL: b.LANAddress, UseRelay: false, Priority: lanPrio})
	}
	if b.PublicAddress != "" && strat != StrategyFNConnectRelay {
		list = append(list, EndpointCandidate{Path: SignalPublic, BaseURL: b.PublicAddress, UseRelay: false, Priority: 20})
	}
	if b.VirtualLANAddress != "" && strat != StrategyFNConnectRelay {
		list = append(list, EndpointCandidate{Path: SignalVirtualLAN, BaseURL: b.VirtualLANAddress, UseRelay: false, Priority: 25})
	}
	if b.GatewayBaseURL != "" && strat != StrategyDirectOnly {
		list = append(list, EndpointCandidate{Path: SignalFNConnect, BaseURL: b.GatewayBaseURL, UseRelay: true, Priority: 30})
	}
	return list
}

func (tm *TransportManager) probeOne(ctx context.Context, b *sm.Binding, cand EndpointCandidate) ProbeOutcome {
	out := ProbeOutcome{Candidate: cand}
	pCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()

	endpoint := strings.TrimRight(cand.BaseURL, "/") + "/app/crossdesk/api/identity"
	if !cand.UseRelay && !strings.Contains(cand.BaseURL, "/app/") {
		endpoint = strings.TrimRight(cand.BaseURL, "/") + "/api/identity"
	}

	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	if cand.UseRelay {
		req.Header.Set("Cookie", b.GatewayCookieHeader(true))
	}

	t0 := time.Now()
	resp, err := tm.httpClient.Do(req)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	out.RTTMs = float64(time.Since(t0).Microseconds()) / 1000.0

	trimmed := strings.TrimSpace(strings.ToLower(string(raw)))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || trimmed == "invalid token" {
		out.Error = "fnos-token expired"
		return out
	}
	if resp.StatusCode != http.StatusOK {
		out.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return out
	}

	var id struct {
		OK                bool   `json:"ok"`
		ServerFingerprint string `json:"server_fingerprint"`
		Version           string `json:"version"`
	}
	if err := json.Unmarshal(raw, &id); err != nil || !id.OK {
		out.Error = "invalid identity payload"
		return out
	}
	out.ServerFingerprint = id.ServerFingerprint
	out.ServerVersion = id.Version
	if b.ServerFingerprint != "" && id.ServerFingerprint != "" && b.ServerFingerprint != id.ServerFingerprint {
		out.IdentityMismatch = true
		out.Error = "server identity fingerprint mismatch"
		return out
	}
	out.Reachable = true
	return out
}

// ReconnectManager implements anti-storm exponential backoff (1s -> 30s + 25% jitter)
// that only resets backoff after a connection stays healthy >= 15s (prevents FN Connect HTTP 429 storms).
type ReconnectManager struct {
	mu              sync.Mutex
	minBackoff      time.Duration
	maxBackoff      time.Duration
	healthyDuration time.Duration
	currentBackoff  time.Duration
	attempts        int
}

func NewReconnectManager() *ReconnectManager {
	return &ReconnectManager{
		minBackoff:      time.Second,
		maxBackoff:      30 * time.Second,
		healthyDuration: 15 * time.Second,
		currentBackoff:  time.Second,
	}
}

// NextDelay computes the next reconnect sleep duration given how long the last connection stayed alive.
func (rm *ReconnectManager) NextDelay(lastAlive time.Duration) time.Duration {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if lastAlive >= rm.healthyDuration {
		rm.currentBackoff = rm.minBackoff
		rm.attempts = 0
	} else {
		rm.attempts++
		if rm.attempts > 1 {
			rm.currentBackoff *= 2
			if rm.currentBackoff > rm.maxBackoff {
				rm.currentBackoff = rm.maxBackoff
			}
		}
	}
	base := rm.currentBackoff
	jitterMax := int64(base / 4)
	if jitterMax > 0 {
		if n, err := rand.Int(rand.Reader, big.NewInt(jitterMax)); err == nil {
			base += time.Duration(n.Int64())
		}
	}
	return base
}
