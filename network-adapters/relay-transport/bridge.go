package relaytransport

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	fc "github.com/crossdesk-fnconnect/network-adapters/fn-connect"
	sm "github.com/crossdesk-fnconnect/network-adapters/session-manager"
)

const (
	// MaxDatagramSize caps single encapsulated UDP/DTLS-SRTP datagram length.
	MaxDatagramSize = 64 * 1024

	// PriorityThresholdBytes treats small packets (STUN/DTLS/RTCP/KCP mouse & keyboard control)
	// as high-priority so video bursts never cause head-of-line delay on user input.
	PriorityThresholdBytes = 256

	// VideoQueueDepth bounds queued media packets so stale video frames are dropped instead of building latency.
	VideoQueueDepth   = 64
	ControlQueueDepth = 128
)

// MediaPacketHeader tags framed datagrams carried over FN Connect Binary WebSocket relay:
//   [0]     Version (1)
//   [1]     Lane (1=Control/Priority, 2=Video/DropEligible)
//   [2:4]   Reserved
//   [4:8]   Seq (uint32)
//   [8:16]  SendTimeNs (int64)
const MediaPacketHeaderSize = 16

const (
	LaneControl uint8 = 1
	LaneMedia   uint8 = 2
)

// BridgeStats summarizes live relay bridge counters (explicitly marked as local estimates).
type BridgeStats struct {
	SignalingConnected bool  `json:"signaling_connected"`
	MediaConnected     bool  `json:"media_connected"`
	BytesSent          int64 `json:"bytes_sent"`
	BytesReceived      int64 `json:"bytes_received"`
	ControlFramesSent  int64 `json:"control_frames_sent"`
	MediaFramesSent    int64 `json:"media_frames_sent"`
	MediaFramesDropped int64 `json:"media_frames_dropped"`
	Reconnects         int64 `json:"reconnects"`
}

// FnConnectBridge exposes:
//  1. A local loopback WebSocket signaling proxy (127.0.0.1:<port>) that CrossDesk Desktop/Android
//     connects to without modifying MiniRTC's signaling state machine, forwarding messages cleanly
//     over FN Connect Unified Gateway WSS (with Cookie: mode=relay; fnos-token=...; os-access-code=...).
//  2. A priority-queued UDP-over-WSS media relay bridge preserving end-to-end DTLS+SRTP encryption
//     while preventing stale video frames from blocking keyboard/mouse control packets.
type FnConnectBridge struct {
	sessions   *sm.FnSessionManager
	httpClient *http.Client
	reconnect  *fc.ReconnectManager

	sigConnected   atomic.Bool
	mediaConnected atomic.Bool
	bytesSent      atomic.Int64
	bytesRecv      atomic.Int64
	ctrlSent       atomic.Int64
	mediaSent      atomic.Int64
	mediaDropped   atomic.Int64
	reconnects     atomic.Int64

	mu      sync.Mutex
	sigSrv  *http.Server
	sigAddr string
}

func NewFnConnectBridge(sessions *sm.FnSessionManager, httpClient *http.Client) *FnConnectBridge {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &FnConnectBridge{
		sessions:   sessions,
		httpClient: httpClient,
		reconnect:  fc.NewReconnectManager(),
	}
}

func (b *FnConnectBridge) Stats() BridgeStats {
	return BridgeStats{
		SignalingConnected: b.sigConnected.Load(),
		MediaConnected:     b.mediaConnected.Load(),
		BytesSent:          b.bytesSent.Load(),
		BytesReceived:      b.bytesRecv.Load(),
		ControlFramesSent:  b.ctrlSent.Load(),
		MediaFramesSent:    b.mediaSent.Load(),
		MediaFramesDropped: b.mediaDropped.Load(),
		Reconnects:         b.reconnects.Load(),
	}
}

// StartSignalingProxy listens on loopback (e.g. "127.0.0.1:0") and transparently relays CrossDesk
// signaling WebSocket frames to the selected NAS endpoint (either FN Connect Unified Gateway or LAN).
func (b *FnConnectBridge) StartSignalingProxy(ctx context.Context, listenAddr, upstreamWSURL string, useRelayCookie bool) (string, error) {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		localConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			InsecureSkipVerify: true,
			CompressionMode:    websocket.CompressionDisabled,
		})
		if err != nil {
			return
		}
		defer localConn.Close(websocket.StatusNormalClosure, "proxy closed")
		localConn.SetReadLimit(256 * 1024)

		b.proxySignalingSession(r.Context(), localConn, upstreamWSURL, useRelayCookie)
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 15 * time.Second}
	b.mu.Lock()
	b.sigSrv = srv
	b.sigAddr = ln.Addr().String()
	b.mu.Unlock()

	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
	}()
	go func() {
		_ = srv.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

func (b *FnConnectBridge) proxySignalingSession(ctx context.Context, localConn *websocket.Conn, upstreamURL string, useRelay bool) {
	binding, _, err := b.sessions.EnsureSession(ctx)
	if err != nil && useRelay {
		_ = localConn.Close(websocket.StatusPolicyViolation, "fnos auth required")
		return
	}
	headers := http.Header{}
	if useRelay && binding != nil {
		headers.Set("Cookie", binding.GatewayCookieHeader(true))
	}

	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	upstreamConn, _, err := websocket.Dial(dialCtx, toWSURL(upstreamURL), &websocket.DialOptions{
		HTTPClient:      b.httpClient,
		HTTPHeader:      headers,
		CompressionMode: websocket.CompressionDisabled,
	})
	cancel()
	if err != nil {
		_ = localConn.Close(websocket.StatusTryAgainLater, "upstream signaling unreachable")
		return
	}
	defer upstreamConn.Close(websocket.StatusNormalClosure, "done")
	upstreamConn.SetReadLimit(256 * 1024)

	b.sigConnected.Store(true)
	defer b.sigConnected.Store(false)

	pCtx, pCancel := context.WithCancel(ctx)
	defer pCancel()

	var wg sync.WaitGroup
	// Local -> Upstream
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			typ, data, err := localConn.Read(pCtx)
			if err != nil {
				pCancel()
				return
			}
			wCtx, c := context.WithTimeout(pCtx, 10*time.Second)
			err = upstreamConn.Write(wCtx, typ, data)
			c()
			if err != nil {
				pCancel()
				return
			}
			b.bytesSent.Add(int64(len(data)))
		}
	}()
	// Upstream -> Local
	for {
		typ, data, err := upstreamConn.Read(pCtx)
		if err != nil {
			pCancel()
			break
		}
		wCtx, c := context.WithTimeout(pCtx, 10*time.Second)
		err = localConn.Write(wCtx, typ, data)
		c()
		if err != nil {
			pCancel()
			break
		}
		b.bytesRecv.Add(int64(len(data)))
	}
	wg.Wait()
}

// RunUDPRelayBridge binds a local loopback UDP socket (127.0.0.1:0) and tunnels datagrams bidirectionally
// over an authenticated FN Connect Binary WebSocket relay endpoint with dual-lane prioritization:
//   - Small packets (<=256B: STUN/DTLS/RTCP/KCP mouse+keyboard) go into ctrlCh (priority drain).
//   - Large media packets go into mediaCh (bounded; drops oldest frame under backpressure to prevent latency buildup).
func (b *FnConnectBridge) RunUDPRelayBridge(ctx context.Context, upstreamRelayWSURL string, useRelayCookie bool) (localUDPAddr string, stop func(), err error) {
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return "", nil, err
	}

	bCtx, cancel := context.WithCancel(ctx)
	ctrlCh := make(chan []byte, ControlQueueDepth)
	mediaCh := make(chan []byte, VideoQueueDepth)

	var peerMu sync.Mutex
	var lastLocalPeer *net.UDPAddr

	// Loopback UDP reader -> priority lanes
	go func() {
		buf := make([]byte, MaxDatagramSize)
		var seq uint32
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(time.Second))
			n, addr, err := udpConn.ReadFromUDP(buf)
			if bCtx.Err() != nil {
				return
			}
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
			peerMu.Lock()
			lastLocalPeer = addr
			peerMu.Unlock()

			seq++
			lane := LaneMedia
			if n <= PriorityThresholdBytes {
				lane = LaneControl
			}
			framed := make([]byte, MediaPacketHeaderSize+n)
			framed[0] = 1
			framed[1] = lane
			binary.BigEndian.PutUint32(framed[4:8], seq)
			binary.BigEndian.PutUint64(framed[8:16], uint64(time.Now().UnixNano()))
			copy(framed[MediaPacketHeaderSize:], buf[:n])

			if lane == LaneControl {
				select {
				case ctrlCh <- framed:
				default:
					// Control queue full: drop oldest control packet to avoid blocking UDP reader.
					select {
					case <-ctrlCh:
					default:
					}
					select {
					case ctrlCh <- framed:
					default:
					}
				}
			} else {
				select {
				case mediaCh <- framed:
				default:
					// Drop oldest stale video frame instead of accumulating TCP/WSS bufferbloat!
					select {
					case <-mediaCh:
						b.mediaDropped.Add(1)
					default:
					}
					select {
					case mediaCh <- framed:
					default:
						b.mediaDropped.Add(1)
					}
				}
			}
		}
	}()

	// Persistent WSS relay loop with anti-storm exponential backoff
	go func() {
		defer udpConn.Close()
		for bCtx.Err() == nil {
			openedAt := time.Now()
			err := b.runRelayOnce(bCtx, upstreamRelayWSURL, useRelayCookie, ctrlCh, mediaCh, func(payload []byte) {
				peerMu.Lock()
				target := lastLocalPeer
				peerMu.Unlock()
				if target != nil {
					_, _ = udpConn.WriteToUDP(payload, target)
				}
			})
			if bCtx.Err() != nil {
				return
			}
			b.reconnects.Add(1)
			delay := b.reconnect.NextDelay(time.Since(openedAt))
			_ = err
			timer := time.NewTimer(delay)
			select {
			case <-bCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()

	return udpConn.LocalAddr().String(), cancel, nil
}

func (b *FnConnectBridge) runRelayOnce(
	ctx context.Context,
	upstreamURL string,
	useRelay bool,
	ctrlCh, mediaCh <-chan []byte,
	onDownlink func(payload []byte),
) error {
	headers := http.Header{}
	if useRelay && b.sessions != nil {
		binding, _, err := b.sessions.EnsureSession(ctx)
		if err != nil {
			return err
		}
		headers.Set("Cookie", binding.GatewayCookieHeader(true))
	}

	dCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	conn, _, err := websocket.Dial(dCtx, toWSURL(upstreamURL), &websocket.DialOptions{
		HTTPClient:      b.httpClient,
		HTTPHeader:      headers,
		CompressionMode: websocket.CompressionDisabled,
	})
	cancel()
	if err != nil {
		return err
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")
	conn.SetReadLimit(MaxDatagramSize + MediaPacketHeaderSize)

	b.mediaConnected.Store(true)
	defer b.mediaConnected.Store(false)

	sCtx, sCancel := context.WithCancel(ctx)
	defer sCancel()

	// Priority writer: always drain ctrlCh before mediaCh
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			var frame []byte
			select {
			case <-sCtx.Done():
				return
			case frame = <-ctrlCh:
			default:
				select {
				case <-sCtx.Done():
					return
				case frame = <-ctrlCh:
				case frame = <-mediaCh:
				}
			}
			wCtx, c := context.WithTimeout(sCtx, 10*time.Second)
			err := conn.Write(wCtx, websocket.MessageBinary, frame)
			c()
			if err != nil {
				sCancel()
				return
			}
			b.bytesSent.Add(int64(len(frame)))
			if len(frame) >= 2 && frame[1] == LaneControl {
				b.ctrlSent.Add(1)
			} else {
				b.mediaSent.Add(1)
			}
		}
	}()

	// Reader: unwrap header and deliver raw DTLS/SRTP datagram to local UDP peer
	var readErr error
	for {
		typ, data, err := conn.Read(sCtx)
		if err != nil {
			readErr = err
			sCancel()
			break
		}
		if typ != websocket.MessageBinary || len(data) <= MediaPacketHeaderSize {
			continue
		}
		b.bytesRecv.Add(int64(len(data)))
		onDownlink(data[MediaPacketHeaderSize:])
	}
	wg.Wait()
	if readErr != nil {
		return readErr
	}
	return errors.New("relay session ended")
}

func toWSURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return raw
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
	return u.String()
}

// FormatEndpointSummary formats a clean user-facing summary of active signaling/media path.
func FormatEndpointSummary(t fc.ConnectionTelemetry) string {
	relayTag := "直连"
	if t.IsRelayed {
		relayTag = "中继"
	}
	return fmt.Sprintf("信令:%s | 媒体:%s(%s) | 延迟:%.1fms | 码率:%.0fkbps | 流量(估算):%.2fMB",
		t.ActualSignalingPath, t.ActualMediaPath, relayTag, t.RTTMs, t.BitrateKbps, float64(t.SessionBytesEstimate)/(1024*1024))
}
