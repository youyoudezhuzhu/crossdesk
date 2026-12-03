package labserver

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const fnConnectLocalSocket = "/run/trim-connect.sock"

// ReadLocalFNID queries fnOS's local /run/trim-connect.sock (GET http://localhost/trimfn)
// to discover the NAS's bound FN ID without external calls. Returns "" if unavailable.
func ReadLocalFNID(ctx context.Context) string {
	if _, err := os.Stat(fnConnectLocalSocket); err != nil {
		return ""
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", fnConnectLocalSocket)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   1500 * time.Millisecond,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/trimfn", nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// SystemSampler samples host CPU utilization from /proc/stat and Go heap/sys memory.
type SystemSampler struct {
	mu        sync.Mutex
	prevTotal uint64
	prevIdle  uint64
	lastCPU   float64
}

func (s *SystemSampler) Sample() (cpuPct float64, memMB float64, goroutines int) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	memMB = float64(ms.Alloc) / (1024 * 1024)
	goroutines = runtime.NumGoroutine()

	total, idle, ok := readProcStatCPU()
	if ok {
		s.mu.Lock()
		if s.prevTotal > 0 && total > s.prevTotal {
			dTotal := float64(total - s.prevTotal)
			dIdle := float64(idle - s.prevIdle)
			if dTotal > 0 {
				pct := (1.0 - dIdle/dTotal) * 100.0
				if pct < 0 {
					pct = 0
				}
				if pct > 100 {
					pct = 100
				}
				s.lastCPU = float64(int(pct*10)) / 10.0
			}
		}
		s.prevTotal = total
		s.prevIdle = idle
		cpuPct = s.lastCPU
		s.mu.Unlock()
	}
	return cpuPct, float64(int(memMB*100)) / 100.0, goroutines
}

func readProcStatCPU() (total, idle uint64, ok bool) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	line, _, found := strings.Cut(string(data), "\n")
	if !found || !strings.HasPrefix(line, "cpu ") {
		return 0, 0, false
	}
	fields := strings.Fields(line)[1:]
	if len(fields) < 4 {
		return 0, 0, false
	}
	var vals []uint64
	for _, f := range fields {
		v, err := strconv.ParseUint(f, 10, 64)
		if err != nil {
			return 0, 0, false
		}
		vals = append(vals, v)
		total += v
	}
	idle = vals[3]
	if len(vals) > 4 {
		idle += vals[4] // iowait
	}
	return total, idle, true
}
