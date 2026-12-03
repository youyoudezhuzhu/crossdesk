package main

import (
	"context"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/crossdesk-fnconnect/fn-connect-lab/internal/labserver"
)

func main() {
	var (
		socketPath = flag.String("socket", envOr("LAB_SOCKET_PATH", ""), "Unified Gateway Unix domain socket path (e.g. ${TRIM_APPDEST}/app.sock)")
		tcpAddr    = flag.String("tcp", envOr("LAB_TCP_ADDR", ""), "Optional LAN TCP listen address (e.g. 0.0.0.0:19876); requires Bearer token, never trusts X-Trim-*")
		prefix     = flag.String("prefix", envOr("LAB_GATEWAY_PREFIX", "/app/fnconnectlab"), "Unified Gateway URL prefix")
		tokenFile  = flag.String("token-file", envOr("LAB_TOKEN_FILE", ""), "Path to persist generated LAN Bearer token (0600)")
		lanToken   = flag.String("lan-token", envOr("LAB_LAN_TOKEN", ""), "Optional explicit LAN Bearer token")
	)
	flag.Parse()

	if *socketPath == "" && *tcpAddr == "" {
		*tcpAddr = "127.0.0.1:19876"
	}

	srv, err := labserver.New(labserver.Config{
		GatewayPrefix: *prefix,
		LANToken:      *lanToken,
		TokenFile:     *tokenFile,
	})
	if err != nil {
		log.Fatalf("init lab server failed: %v", err)
	}

	var httpServers []*http.Server

	if *socketPath != "" {
		if err := os.MkdirAll(filepath.Dir(*socketPath), 0o755); err != nil {
			log.Fatalf("mkdir socket dir failed: %v", err)
		}
		_ = os.Remove(*socketPath)
		ln, err := net.Listen("unix", *socketPath)
		if err != nil {
			log.Fatalf("listen unix %s failed: %v", *socketPath, err)
		}
		// Allow fnOS Unified Gateway process to connect to the app-owned Unix socket.
		if err := os.Chmod(*socketPath, 0o666); err != nil {
			log.Printf("warning: chmod 0666 %s failed: %v", *socketPath, err)
		}
		hs := &http.Server{
			Handler:           srv.GatewayHandler(),
			ReadHeaderTimeout: 15 * time.Second,
		}
		httpServers = append(httpServers, hs)
		go func() {
			log.Printf("FN Connect Lab listening on Unified Gateway Unix socket: %s (prefix=%s)", *socketPath, *prefix)
			if err := hs.Serve(ln); err != nil && err != http.ErrServerClosed {
				log.Printf("unix server error: %v", err)
			}
		}()
	}

	if *tcpAddr != "" {
		ln, err := net.Listen("tcp", *tcpAddr)
		if err != nil {
			if *socketPath != "" {
				log.Printf("warning: optional LAN TCP listen %s failed (%v); continuing with Unified Gateway Unix socket only", *tcpAddr, err)
			} else {
				log.Fatalf("listen tcp %s failed: %v", *tcpAddr, err)
			}
		} else {
			hs := &http.Server{
				Handler:           srv.LANTCPHandler(),
				ReadHeaderTimeout: 15 * time.Second,
			}
			httpServers = append(httpServers, hs)
			go func() {
				log.Printf("FN Connect Lab listening on LAN TCP: %s (Bearer token auth strictly enforced; X-Trim-* ignored)", *tcpAddr)
				if err := hs.Serve(ln); err != nil && err != http.ErrServerClosed {
					log.Printf("tcp server error: %v", err)
				}
			}()
		}
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	log.Printf("received signal %v, shutting down gracefully...", sig)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, hs := range httpServers {
		_ = hs.Shutdown(ctx)
	}
	if *socketPath != "" {
		_ = os.Remove(*socketPath)
	}
	log.Printf("FN Connect Lab stopped cleanly.")
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
