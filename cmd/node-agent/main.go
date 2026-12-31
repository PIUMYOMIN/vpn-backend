// node-agent runs on every regional VPN server, next to its WireGuard interface. The main
// backend (the control plane) calls it to add and remove client peers.
//
//	AGENT_TOKEN     shared secret, at least 32 characters (backend: NODE_TOKEN_<SERVER_CODE>)
//	AGENT_LISTEN    listen address, default 127.0.0.1:8081 (put TLS in front, or set the two vars below)
//	AGENT_TLS_CERT  / AGENT_TLS_KEY  serve HTTPS directly
//	AGENT_SUBNET    client addresses this agent may add, default 10.0.0.0/24
//	WG_INTERFACE    WireGuard interface, default wg0
//	WG_NOOP=true    do not touch WireGuard (development)
package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/piumyomin/vpn-backend/internal/nodes"
	"github.com/piumyomin/vpn-backend/internal/services"
)

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	token := os.Getenv("AGENT_TOKEN")
	if len(token) < 32 {
		log.Fatal("AGENT_TOKEN is required and must be at least 32 characters (try: openssl rand -hex 32)")
	}
	_, subnet, err := net.ParseCIDR(env("AGENT_SUBNET", "10.0.0.0/24"))
	if err != nil {
		log.Fatalf("AGENT_SUBNET: %v", err)
	}
	iface := env("WG_INTERFACE", "wg0")

	var wg services.WireGuardService
	if noop, _ := strconv.ParseBool(env("WG_NOOP", "false")); noop {
		wg = &services.NoopWireGuardService{}
		log.Printf("WARNING: WG_NOOP=true - no WireGuard changes will be made")
	} else {
		real, err := services.NewWireGuardService(iface)
		if err != nil {
			log.Fatalf("wireguard %s: %v", iface, err)
		}
		wg = real
	}
	defer wg.Close()

	srv := &http.Server{
		Addr:              env("AGENT_LISTEN", "127.0.0.1:8081"),
		Handler:           nodes.NewAgentHandler(wg, nodes.AgentConfig{Token: token, Interface: iface, AllowedSubnet: subnet}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	cert, key := os.Getenv("AGENT_TLS_CERT"), os.Getenv("AGENT_TLS_KEY")
	log.Printf("node-agent: interface=%s listening on %s (tls=%t)", iface, srv.Addr, cert != "" && key != "")
	if cert != "" && key != "" {
		err = srv.ListenAndServeTLS(cert, key)
	} else {
		err = srv.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("node-agent: %v", err)
	}
}
