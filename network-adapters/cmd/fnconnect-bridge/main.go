package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	fc "github.com/crossdesk-fnconnect/network-adapters/fn-connect"
	rt "github.com/crossdesk-fnconnect/network-adapters/relay-transport"
	sm "github.com/crossdesk-fnconnect/network-adapters/session-manager"
)

// fnconnect-bridge is the cross-platform headless FN Connect sidecar daemon used by
// CrossDesk Desktop (including Windows --unattended-host service) and CLI tooling.
// It exposes a local loopback control API + loopback CrossDesk WSS signaling proxy
// without modifying MiniRTC core or leaking plaintext credentials.
func main() {
	var (
		stateDir   = flag.String("state-dir", defaultStateDir(), "Encrypted credential storage directory")
		ctrlAddr   = flag.String("ctrl-addr", "127.0.0.1:19880", "Local loopback control HTTP API address")
		signalAddr = flag.String("signal-addr", "127.0.0.1:19881", "Local loopback CrossDesk WSS signaling proxy address")
		strategy   = flag.String("strategy", "AUTO", "Initial strategy: AUTO|DIRECT_ONLY|FN_CONNECT_RELAY|NATIVE_TURN|UPSTREAM_ORIGINAL")
	)
	flag.Parse()

	store := &sm.FileCredentialStore{Dir: *stateDir}
	sessions := sm.NewFnSessionManager(sm.ManagerConfig{
		Store:         store,
		CheckInterval: 5 * time.Minute,
	})
	tm := fc.NewTransportManager(sessions, nil)
	tm.SetStrategy(fc.ConnectionStrategy(*strategy))
	bridge := rt.NewFnConnectBridge(sessions, nil)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	sessions.StartBackgroundMonitor(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		st, code := sessions.Status()
		b := sessions.Binding()
		hasBinding := b != nil
		fnid := ""
		if b != nil {
			fnid = b.FNID
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          true,
			"state":       st,
			"code":        code,
			"bound":       hasBinding,
			"fn_id":       fnid,
			"strategy":    tm.Strategy(),
			"telemetry":   tm.Telemetry(),
			"bridge":      bridge.Stats(),
			"signal_addr": *signalAddr,
		})
	})
	mux.HandleFunc("/probe", func(w http.ResponseWriter, r *http.Request) {
		winner, all, code, err := tm.SelectSignalingEndpoint(r.Context())
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"ok":      false,
				"code":    code,
				"error":   sm.Redact(err.Error()),
				"results": all,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"code":    code,
			"winner":  winner,
			"results": all,
		})
	})
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "events": sessions.Events()})
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_ = sessions.RevokeAndUnbind()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// If already bound and not UPSTREAM_ORIGINAL, start loopback signaling proxy toward best endpoint
	if b := sessions.Binding(); b != nil && tm.Strategy() != fc.StrategyUpstreamOriginal {
		upstream := b.GatewayBaseURL + "/app/crossdesk/signal/ws"
		useRelay := true
		if winner, _, _, err := tm.SelectSignalingEndpoint(ctx); err == nil && winner != nil {
			useRelay = winner.Candidate.UseRelay
			if useRelay {
				upstream = winner.Candidate.BaseURL + "/app/crossdesk/signal/ws"
			} else {
				upstream = winner.Candidate.BaseURL + "/signal/ws"
			}
		}
		if addr, err := bridge.StartSignalingProxy(ctx, *signalAddr, upstream, useRelay); err != nil {
			log.Printf("warning: start signaling proxy failed: %v", err)
		} else {
			log.Printf("CrossDesk FN Connect loopback signaling proxy ready on %s -> %s (relay=%v)", addr, upstream, useRelay)
		}
	}

	ctrlSrv := &http.Server{Addr: *ctrlAddr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Printf("fnconnect-bridge control API listening on http://%s", *ctrlAddr)
		if err := ctrlSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("control API error: %v", err)
		}
	}()

	<-ctx.Done()
	c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = ctrlSrv.Shutdown(c)
	fmt.Println("fnconnect-bridge stopped.")
}

func defaultStateDir() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ".crossdesk-fnconnect"
	}
	return filepath.Join(dir, "CrossDesk", "fnconnect")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
