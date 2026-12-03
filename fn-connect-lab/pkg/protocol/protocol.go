package protocol

import (
	"encoding/binary"
	"errors"
	"math"
	"sort"
	"time"
)

const (
	// FrameMagic identifies FN Connect Lab binary benchmark frames ("FNCL").
	FrameMagic uint32 = 0x464E434C

	// FrameHeaderSize is the fixed binary header size in bytes.
	// Layout (big-endian):
	//   [0:4]   Magic (uint32)
	//   [4]     Kind (uint8)
	//   [5]     Flags (uint8)
	//   [6:8]   Reserved (uint16)
	//   [8:16]  Seq (uint64)
	//   [16:24] SendTimeNs (int64) - sender monotonic/wall unix nano
	//   [24:32] EchoTimeNs (int64) - echoed timestamp for RTT probe
	FrameHeaderSize = 32

	// MaxFrameSize caps any binary frame accepted by the lab server/client (64 KiB).
	MaxFrameSize = 64 * 1024
)

const (
	FrameKindData      uint8 = 1 // Unidirectional / bidirectional sustained data payload
	FrameKindProbeReq  uint8 = 2 // Latency probe request (can be interleaved under full load)
	FrameKindProbeResp uint8 = 3 // Latency probe response
	FrameKindVideoKey  uint8 = 4 // Simulated video keyframe burst (I-frame)
	FrameKindVideoP    uint8 = 5 // Simulated video inter-frame (P-frame)
)

const (
	FlagDropEligible uint8 = 1 << 0 // Frame may be dropped under queue congestion (real-time media)
)

// FrameHeader represents the 32-byte binary header of a lab WebSocket frame.
type FrameHeader struct {
	Kind       uint8
	Flags      uint8
	Seq        uint64
	SendTimeNs int64
	EchoTimeNs int64
}

var (
	ErrFrameTooShort = errors.New("binary frame shorter than header size")
	ErrInvalidMagic  = errors.New("invalid binary frame magic")
)

// EncodeFrame writes a FrameHeader and payload into dst (or allocates if dst is nil/small).
func EncodeFrame(dst []byte, h FrameHeader, payload []byte) []byte {
	total := FrameHeaderSize + len(payload)
	if cap(dst) < total {
		dst = make([]byte, total)
	} else {
		dst = dst[:total]
	}
	binary.BigEndian.PutUint32(dst[0:4], FrameMagic)
	dst[4] = h.Kind
	dst[5] = h.Flags
	binary.BigEndian.PutUint16(dst[6:8], 0)
	binary.BigEndian.PutUint64(dst[8:16], h.Seq)
	binary.BigEndian.PutUint64(dst[16:24], uint64(h.SendTimeNs))
	binary.BigEndian.PutUint64(dst[24:32], uint64(h.EchoTimeNs))
	if len(payload) > 0 {
		copy(dst[FrameHeaderSize:], payload)
	}
	return dst
}

// DecodeFrame parses a FrameHeader and returns the trailing payload slice.
func DecodeFrame(raw []byte) (FrameHeader, []byte, error) {
	if len(raw) < FrameHeaderSize {
		return FrameHeader{}, nil, ErrFrameTooShort
	}
	if binary.BigEndian.Uint32(raw[0:4]) != FrameMagic {
		return FrameHeader{}, nil, ErrInvalidMagic
	}
	h := FrameHeader{
		Kind:       raw[4],
		Flags:      raw[5],
		Seq:        binary.BigEndian.Uint64(raw[8:16]),
		SendTimeNs: int64(binary.BigEndian.Uint64(raw[16:24])),
		EchoTimeNs: int64(binary.BigEndian.Uint64(raw[24:32])),
	}
	return h, raw[FrameHeaderSize:], nil
}

// LatencySummary summarizes RTT and jitter measurements in milliseconds.
type LatencySummary struct {
	Samples  int     `json:"samples"`
	MinMs    float64 `json:"min_ms"`
	AvgMs    float64 `json:"avg_ms"`
	P50Ms    float64 `json:"p50_ms"`
	P95Ms    float64 `json:"p95_ms"`
	P99Ms    float64 `json:"p99_ms"`
	MaxMs    float64 `json:"max_ms"`
	JitterMs float64 `json:"jitter_ms"`
}

// SummarizeLatencies computes min/avg/p50/p95/p99/max and RFC3550-style mean jitter from RTT samples (ms).
func SummarizeLatencies(samplesMs []float64) LatencySummary {
	n := len(samplesMs)
	if n == 0 {
		return LatencySummary{}
	}
	var sum float64
	var jitter float64
	for i, v := range samplesMs {
		sum += v
		if i > 0 {
			diff := math.Abs(v - samplesMs[i-1])
			jitter += (diff - jitter) / 16.0
		}
	}
	sorted := make([]float64, n)
	copy(sorted, samplesMs)
	sort.Float64s(sorted)

	pct := func(p float64) float64 {
		if n == 1 {
			return sorted[0]
		}
		idx := int(math.Ceil(p*float64(n))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		return sorted[idx]
	}

	return LatencySummary{
		Samples:  n,
		MinMs:    round3(sorted[0]),
		AvgMs:    round3(sum / float64(n)),
		P50Ms:    round3(pct(0.50)),
		P95Ms:    round3(pct(0.95)),
		P99Ms:    round3(pct(0.99)),
		MaxMs:    round3(sorted[n-1]),
		JitterMs: round3(jitter),
	}
}

func round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}

// HealthResponse is returned by GET /api/health.
type HealthResponse struct {
	OK               bool      `json:"ok"`
	App              string    `json:"app"`
	Version          string    `json:"version"`
	ServerTime       time.Time `json:"server_time"`
	UptimeSeconds    float64   `json:"uptime_seconds"`
	AuthMode         string    `json:"auth_mode"` // "fnos-gateway" | "lan-token"
	UserID           string    `json:"user_id,omitempty"`
	Username         string    `json:"username,omitempty"`
	IsAdmin          bool      `json:"is_admin"`
	FNID             string    `json:"fn_id,omitempty"`
	ActiveWS         int64     `json:"active_ws"`
	ActiveRooms      int       `json:"active_rooms"`
	TotalDisconnects int64     `json:"total_disconnects"`
	BytesIn          int64     `json:"bytes_in"`
	BytesOut         int64     `json:"bytes_out"`
	CPUPercent       float64   `json:"cpu_percent"`
	MemoryMB         float64   `json:"memory_mb"`
	Goroutines       int       `json:"goroutines"`
	GatewayPrefix    string    `json:"gateway_prefix"`
}

// EchoRequest is sent to POST /api/echo.
type EchoRequest struct {
	ClientTimeNs int64  `json:"client_time_ns"`
	Payload      string `json:"payload"`
}

// EchoResponse is returned by POST /api/echo.
type EchoResponse struct {
	OK           bool   `json:"ok"`
	ClientTimeNs int64  `json:"client_time_ns"`
	ServerTimeNs int64  `json:"server_time_ns"`
	PayloadBytes int    `json:"payload_bytes"`
	PayloadSHA256 string `json:"payload_sha256"`
	UserID       string `json:"user_id,omitempty"`
	AuthMode     string `json:"auth_mode"`
}

// CreateRoomRequest creates a two-client paired relay room.
type CreateRoomRequest struct {
	Name       string `json:"name,omitempty"`
	DropOldest bool   `json:"drop_oldest"`
	QueueDepth int    `json:"queue_depth,omitempty"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

// RoomInfo describes a paired relay room. Token is only included on creation.
type RoomInfo struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Token       string    `json:"token,omitempty"`
	OwnerUID    string    `json:"owner_uid"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	DropOldest  bool      `json:"drop_oldest"`
	QueueDepth  int       `json:"queue_depth"`
	PeerAConn   bool      `json:"peer_a_connected"`
	PeerBConn   bool      `json:"peer_b_connected"`
	BytesAToB   int64     `json:"bytes_a_to_b"`
	BytesBToA   int64     `json:"bytes_b_to_a"`
	FramesAToB  int64     `json:"frames_a_to_b"`
	FramesBToA  int64     `json:"frames_b_to_a"`
	DroppedAToB int64     `json:"dropped_a_to_b"`
	DroppedBToA int64     `json:"dropped_b_to_a"`
}

// StreamConfig configures a WebSocket sustained throughput test.
type StreamConfig struct {
	Direction    string  `json:"direction"`     // "up" | "down" | "bi"
	TargetMbps   float64 `json:"target_mbps"`   // 0.1 .. 40.0
	DurationSec  int     `json:"duration_sec"`  // 1 .. 86400
	FrameBytes   int     `json:"frame_bytes"`   // 256 .. 60000
	SimulateVideo bool   `json:"simulate_video"`
	FPS          int     `json:"fps"`
}

// StreamResult captures measured results for a stream or relay run.
type StreamResult struct {
	Scenario             string         `json:"scenario"`
	Endpoint             string         `json:"endpoint"`
	TransportMode        string         `json:"transport_mode"` // "lan" | "fn-connect"
	Direction            string         `json:"direction"`
	TargetMbps           float64        `json:"target_mbps"`
	DurationSec          float64        `json:"duration_sec"`
	BytesSent            int64          `json:"bytes_sent"`
	BytesReceived        int64          `json:"bytes_received"`
	FramesSent           int64          `json:"frames_sent"`
	FramesReceived       int64          `json:"frames_received"`
	FramesDropped        int64          `json:"frames_dropped"`
	TxMbps               float64        `json:"tx_mbps"`
	RxMbps               float64        `json:"rx_mbps"`
	EstimatedTotalMB     float64        `json:"estimated_total_mb"`
	Latency              LatencySummary `json:"latency"`
	Disconnects          int            `json:"disconnects"`
	ReconnectDurationsMs []float64      `json:"reconnect_durations_ms,omitempty"`
	StartedAt            time.Time      `json:"started_at"`
	FinishedAt           time.Time      `json:"finished_at"`
	Notes                string         `json:"notes,omitempty"`
}
