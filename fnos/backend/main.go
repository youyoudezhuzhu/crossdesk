package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	var (
		socketPath = flag.String("socket", envOr("CD_SOCKET_PATH", ""), "fnOS Unified Gateway Unix socket path")
		directAddr = flag.String("direct-addr", envOr("CD_DIRECT_ADDR", ""), "Direct LAN/Public CrossDesk signaling listen address (e.g. 0.0.0.0:9099)")
		stateFile  = flag.String("state", envOr("CD_STATE_FILE", "./state.json"), "Persistent state JSON path")
		prefix     = flag.String("prefix", envOr("CD_GATEWAY_PREFIX", defaultGatewayPrefix), "Unified Gateway prefix")
	)
	flag.Parse()

	store, err := NewStateStore(*stateFile)
	if err != nil {
		log.Fatalf("init state store failed: %v", err)
	}
	srv := NewCrossDeskFnServer(store, *prefix)

	if *directAddr == "" {
		cfg := store.NetworkConfig()
		if cfg.EnableLAN && cfg.SignalPort > 0 {
			host := cfg.ListenAddr
			if host == "" {
				host = "0.0.0.0"
			}
			*directAddr = fmt.Sprintf("%s:%d", host, cfg.SignalPort)
		}
	}

	var servers []*http.Server

	if *socketPath != "" {
		if err := os.MkdirAll(filepath.Dir(*socketPath), 0o755); err != nil {
			log.Fatalf("mkdir socket dir: %v", err)
		}
		_ = os.Remove(*socketPath)
		ln, err := net.Listen("unix", *socketPath)
		if err != nil {
			log.Fatalf("listen unix %s: %v", *socketPath, err)
		}
		_ = os.Chmod(*socketPath, 0o666)
		hs := &http.Server{Handler: srv.GatewayHandler(), ReadHeaderTimeout: 15 * time.Second}
		servers = append(servers, hs)
		go func() {
			log.Printf("CrossDesk for fnOS gateway listening on %s (prefix=%s)", *socketPath, *prefix)
			if err := hs.Serve(ln); err != nil && err != http.ErrServerClosed {
				log.Printf("gateway server error: %v", err)
			}
		}()
	}

	if *directAddr != "" {
		ln, err := net.Listen("tcp", *directAddr)
		if err != nil {
			if *socketPath != "" {
				log.Printf("warning: direct signaling bind %s failed (%v); continuing on Unified Gateway socket", *directAddr, err)
			} else {
				log.Fatalf("listen direct %s: %v", *directAddr, err)
			}
		} else {
			hs := &http.Server{Handler: srv.DirectSignalHandler(), ReadHeaderTimeout: 15 * time.Second}
			servers = append(servers, hs)
			go func() {
				log.Printf("CrossDesk for fnOS direct signaling listening on %s", *directAddr)
				if err := hs.Serve(ln); err != nil && err != http.ErrServerClosed {
					log.Printf("direct signaling error: %v", err)
				}
			}()
		}
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, hs := range servers {
		_ = hs.Shutdown(ctx)
	}
	if *socketPath != "" {
		_ = os.Remove(*socketPath)
	}
	log.Println("CrossDesk for fnOS stopped cleanly.")
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
