// Command gh-egress runs a SOCKS5 egress relay inside a GitHub Actions runner
// over a Tailscale userspace node (tsnet), and generates a local proxy list
// from the tailnet peers on the operator's PC.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"tailscale.com/tsnet"
)

const (
	defaultPort        = 1080
	defaultAllow       = "mc.craftmc.pl:25565"
	defaultMaxRuntime  = 0
	defaultDialTimeout = 10 * time.Second
)

func main() {
	log.SetFlags(log.Ltime | log.LUTC)
	if len(os.Args) > 1 && os.Args[1] == "discover" {
		if err := runDiscover(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "relay" {
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}
	if err := runRelay(); err != nil {
		log.Fatal(err)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func runRelay() error {
	authKey := strings.TrimSpace(os.Getenv("TS_AUTHKEY"))
	if authKey == "" {
		return fmt.Errorf("TS_AUTHKEY is not set")
	}
	hostname := envOr("TS_HOSTNAME", "gh-egress-1")
	port := defaultPort
	if v := strings.TrimSpace(os.Getenv("GH_EGRESS_PORT")); v != "" {
		var p int
		if _, err := fmt.Sscanf(v, "%d", &p); err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("invalid GH_EGRESS_PORT %q", v)
		}
		port = p
	}
	allow := newAllowList(envOr("GH_EGRESS_ALLOW", defaultAllow))
	maxRuntime := time.Duration(defaultMaxRuntime)
	if v := strings.TrimSpace(os.Getenv("GH_EGRESS_MAX_RUNTIME")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return fmt.Errorf("invalid GH_EGRESS_MAX_RUNTIME %q: %w", v, err)
		}
		maxRuntime = d
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if maxRuntime > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, maxRuntime)
		defer cancel()
	}

	reportEgress()
	reportTarget()

	stateDir, err := os.MkdirTemp("", "gh-egress-tsnet-*")
	if err != nil {
		return fmt.Errorf("create tsnet state dir: %w", err)
	}
	defer os.RemoveAll(stateDir)

	srv := &tsnet.Server{
		Hostname:  hostname,
		AuthKey:   authKey,
		Ephemeral: true,
		Dir:       stateDir,
		Logf: func(format string, args ...any) {
			msg := strings.TrimSpace(fmt.Sprintf(format, args...))
			if msg != "" && (strings.Contains(strings.ToLower(msg), "error") || strings.Contains(strings.ToLower(msg), "fail")) {
				log.Printf("tsnet: %s", msg)
			}
		},
	}
	defer srv.Close()

	upCtx, upCancel := context.WithTimeout(ctx, 90*time.Second)
	defer upCancel()
	if _, err := srv.Up(upCtx); err != nil {
		return fmt.Errorf("tailscale up: %w", err)
	}
	ln, err := srv.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return fmt.Errorf("tailnet listen :%d: %w", port, err)
	}
	defer ln.Close()

	socks := newSOCKSServer(allow, defaultDialTimeout, 64)
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- socks.Serve(ctx, ln)
	}()

	log.Printf("relay up hostname=%s tailnet-port=%d allow=%s max-runtime=%s", hostname, port, allow.String(), maxRuntime)
	select {
	case <-ctx.Done():
		log.Printf("relay shutting down: %v", ctx.Err())
	case err := <-serveErr:
		if err != nil {
			return err
		}
	}
	_ = ln.Close()
	socks.CloseActive()
	if err := srv.Close(); err != nil {
		log.Printf("tsnet close: %v", err)
	}
	return nil
}

func reportEgress() {
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get("https://api.ipify.org")
	if err != nil {
		log.Printf("egress pubip check failed: %v", err)
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil || resp.StatusCode != http.StatusOK {
		log.Printf("egress pubip check failed: status=%d err=%v", resp.StatusCode, err)
		return
	}
	log.Printf("runner egress pubip=%s", strings.TrimSpace(string(body)))
}

func reportTarget() {
	dialCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := dialAnyIPv4(dialCtx, "mc.craftmc.pl", 25565, 8*time.Second)
	if err != nil {
		log.Printf("target mc.craftmc.pl:25565 tcp failed: %v", err)
		return
	}
	_ = conn.Close()
	log.Printf("target mc.craftmc.pl:25565 tcp ok local=%s", conn.LocalAddr())
}
