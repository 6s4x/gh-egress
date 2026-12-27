package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type tailscaleStatus struct {
	Self struct {
		HostName     string   `json:"HostName"`
		DNSName      string   `json:"DNSName"`
		TailscaleIPs []string `json:"TailscaleIPs"`
		Online       bool     `json:"Online"`
	} `json:"Self"`
	Peer map[string]struct {
		HostName     string   `json:"HostName"`
		DNSName      string   `json:"DNSName"`
		TailscaleIPs []string `json:"TailscaleIPs"`
		Online       bool     `json:"Online"`
	} `json:"Peer"`
}

func runDiscover(args []string) error {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	out := fs.String("out", "", "output proxy list path (default: ~/Pictures/gh-proxies.txt; '-' for stdout)")
	prefix := fs.String("prefix", "gh-", "tailnet peer hostname prefix")
	port := fs.Int("port", defaultPort, "SOCKS5 port on each relay")
	dns := fs.Bool("dns", false, "emit MagicDNS names instead of Tailscale IPv4 addresses")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *port < 1 || *port > 65535 {
		return fmt.Errorf("invalid port %d", *port)
	}

	status, err := readTailscaleStatus()
	if err != nil {
		return err
	}

	type peer struct {
		host string
		addr string
	}
	var peers []peer
	wantPrefix := strings.ToLower(strings.TrimSpace(*prefix))
	for _, p := range status.Peer {
		if !p.Online || !strings.HasPrefix(strings.ToLower(p.HostName), wantPrefix) {
			continue
		}
		addr := ""
		if *dns && p.DNSName != "" {
			addr = strings.TrimSuffix(p.DNSName, ".")
		} else {
			for _, raw := range p.TailscaleIPs {
				ip := net.ParseIP(raw)
				if ip != nil && ip.To4() != nil {
					addr = ip.String()
					break
				}
			}
		}
		if addr == "" {
			continue
		}
		peers = append(peers, peer{host: p.HostName, addr: addr})
	}
	sort.Slice(peers, func(i, j int) bool {
		ni, nj := hostSuffixNumber(peers[i].host), hostSuffixNumber(peers[j].host)
		if ni != nj {
			return ni < nj
		}
		return peers[i].host < peers[j].host
	})

	var b strings.Builder
	fmt.Fprintf(&b, "# gh-egress tailnet proxies, generated %s\n", time.Now().UTC().Format(time.RFC3339))
	for _, p := range peers {
		fmt.Fprintf(&b, "socks5://%s\n", net.JoinHostPort(p.addr, strconv.Itoa(*port)))
	}

	dest := strings.TrimSpace(*out)
	if dest == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return fmt.Errorf("resolve home directory: %w", err)
		}
		dest = filepath.Join(home, "Pictures", "gh-proxies.txt")
	}
	if dest == "-" {
		fmt.Print(b.String())
		fmt.Fprintf(os.Stderr, "found %d online relay peer(s)\n", len(peers))
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}
	if err := os.WriteFile(dest, []byte(b.String()), 0o644); err != nil {
		return fmt.Errorf("write proxy list: %w", err)
	}
	fmt.Fprintf(os.Stderr, "wrote %d online relay peer(s) to %s\n", len(peers), dest)
	if len(peers) == 0 {
		fmt.Fprintln(os.Stderr, "no matching online peers; check Tailscale is connected and the workflow is running")
	}
	return nil
}

func readTailscaleStatus() (*tailscaleStatus, error) {
	bin, err := findTailscale()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(bin, "status", "--json")
	raw, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return nil, fmt.Errorf("tailscale status --json failed: %s", strings.TrimSpace(string(ee.Stderr)))
		}
		return nil, fmt.Errorf("run tailscale status --json: %w", err)
	}
	var st tailscaleStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse tailscale status JSON: %w", err)
	}
	return &st, nil
}

func findTailscale() (string, error) {
	if bin, err := exec.LookPath("tailscale"); err == nil {
		return bin, nil
	}
	candidates := []string{
		`C:\Program Files\Tailscale\tailscale.exe`,
		`C:\Program Files (x86)\Tailscale\tailscale.exe`,
		`/Applications/Tailscale.app/Contents/MacOS/Tailscale`,
	}
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("tailscale CLI not found; install Tailscale and sign in to the same tailnet first")
}

func hostSuffixNumber(host string) int {
	i := len(host)
	for i > 0 && host[i-1] >= '0' && host[i-1] <= '9' {
		i--
	}
	if i == len(host) {
		return 1 << 30
	}
	n, err := strconv.Atoi(host[i:])
	if err != nil {
		return 1 << 30
	}
	return n
}
