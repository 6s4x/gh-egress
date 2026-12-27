package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// allowList is a host:port filter so a relay cannot be repurposed as a general
// open proxy if a tailnet device is ever lost. "*" disables the filter.
type allowList struct {
	any     bool
	spec    string
	targets map[string]struct{}
}

func newAllowList(spec string) *allowList {
	spec = strings.TrimSpace(spec)
	a := &allowList{targets: make(map[string]struct{})}
	if spec == "*" {
		a.any = true
		a.spec = "*"
		return a
	}
	if spec == "" {
		a.spec = "(none)"
		return a
	}
	parts := strings.Split(spec, ",")
	targets := make([]string, 0, len(parts))
	for _, raw := range parts {
		t := strings.ToLower(strings.TrimSpace(raw))
		if t == "" {
			continue
		}
		if t == "*" {
			a.any = true
			a.spec = "*"
			return a
		}
		a.targets[t] = struct{}{}
		targets = append(targets, t)
	}
	a.spec = strings.Join(targets, ",")
	return a
}

func (a *allowList) String() string { return a.spec }

func (a *allowList) allowed(host string, port uint16) bool {
	if a == nil {
		return false
	}
	if a.any {
		return true
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	_, ok := a.targets[net.JoinHostPort(h, strconv.Itoa(int(port)))]
	if ok {
		return true
	}
	_, ok = a.targets[fmt.Sprintf("%s:%d", h, port)]
	return ok
}

type socksServer struct {
	allow       *allowList
	dialTimeout time.Duration
	sem         chan struct{}
	mu          sync.Mutex
	active      map[net.Conn]struct{}
	closed      bool
}

func newSOCKSServer(allow *allowList, dialTimeout time.Duration, maxConns int) *socksServer {
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	if maxConns <= 0 {
		maxConns = 64
	}
	return &socksServer{
		allow:       allow,
		dialTimeout: dialTimeout,
		sem:         make(chan struct{}, maxConns),
		active:      make(map[net.Conn]struct{}),
	}
}

func (s *socksServer) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.active[c] = struct{}{}
	return true
}

func (s *socksServer) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.active, c)
	s.mu.Unlock()
}

func (s *socksServer) CloseActive() {
	s.mu.Lock()
	s.closed = true
	conns := make([]net.Conn, 0, len(s.active))
	for c := range s.active {
		conns = append(conns, c)
	}
	s.active = make(map[net.Conn]struct{})
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *socksServer) Serve(ctx context.Context, ln net.Listener) error {
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stop:
		}
	}()

	var wg sync.WaitGroup
	defer wg.Wait()
	defer s.CloseActive()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return fmt.Errorf("socks accept: %w", err)
		}
		select {
		case s.sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		if !s.track(conn) {
			<-s.sem
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				s.untrack(conn)
				_ = conn.Close()
				<-s.sem
			}()
			if err := s.handle(ctx, conn); err != nil && ctx.Err() == nil {
				log.Printf("socks conn closed: %v", err)
			}
		}()
	}
}

func (s *socksServer) handle(ctx context.Context, conn net.Conn) error {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// RFC 1928 greeting. No-auth only; the listener is reachable on the private tailnet only.
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil {
		return fmt.Errorf("read greeting: %w", err)
	}
	if greeting[0] != 0x05 {
		return fmt.Errorf("unsupported socks version %d", greeting[0])
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return fmt.Errorf("read methods: %w", err)
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		return errors.New("no acceptable auth method")
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return fmt.Errorf("write auth reply: %w", err)
	}

	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return fmt.Errorf("read request: %w", err)
	}
	if req[0] != 0x05 {
		return fmt.Errorf("bad request version %d", req[0])
	}
	if req[1] != 0x01 {
		_ = writeSocksReply(conn, 0x07) // command not supported
		return fmt.Errorf("unsupported command %d", req[1])
	}

	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return fmt.Errorf("read ipv4: %w", err)
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(conn, ln[:]); err != nil {
			return fmt.Errorf("read domain length: %w", err)
		}
		if ln[0] == 0 {
			_ = writeSocksReply(conn, 0x01)
			return errors.New("empty target domain")
		}
		name := make([]byte, int(ln[0]))
		if _, err := io.ReadFull(conn, name); err != nil {
			return fmt.Errorf("read domain: %w", err)
		}
		host = string(name)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return fmt.Errorf("read ipv6: %w", err)
		}
		host = net.IP(ip[:]).String()
	default:
		_ = writeSocksReply(conn, 0x08) // address type not supported
		return fmt.Errorf("unsupported atyp %d", req[3])
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return fmt.Errorf("read port: %w", err)
	}
	port := binary.BigEndian.Uint16(portBuf[:])

	if !s.allow.allowed(host, port) {
		_ = writeSocksReply(conn, 0x02) // connection not allowed by ruleset
		return fmt.Errorf("target %s:%d not in allowlist", host, port)
	}

	dialCtx, cancel := context.WithTimeout(ctx, s.dialTimeout)
	defer cancel()
	upstream, err := dialAnyIPv4(dialCtx, host, int(port), s.dialTimeout)
	if err != nil {
		_ = writeSocksReply(conn, 0x05) // connection refused
		return fmt.Errorf("dial %s:%d: %w", host, port, err)
	}
	defer upstream.Close()

	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return fmt.Errorf("write success reply: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})
	relay(conn, upstream)
	return nil
}

// dialAnyIPv4 resolves host and races every IPv4 A record, returning the first
// TCP connection that opens. Infinity-filter publishes 19 A records and drops
// some of them inconsistently per region, so a single-address dial stalls.
func dialAnyIPv4(ctx context.Context, host string, port int, timeout time.Duration) (net.Conn, error) {
	portStr := strconv.Itoa(port)
	target := func(ip string) string { return net.JoinHostPort(ip, portStr) }
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			return nil, errors.New("ipv6 target not supported")
		}
		d := net.Dialer{Timeout: timeout}
		return d.DialContext(ctx, "tcp4", target(ip.String()))
	}

	lookupCtx, cancelLookup := context.WithTimeout(ctx, timeout)
	defer cancelLookup()
	addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	seen := make(map[string]struct{}, len(addrs))
	ips := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a.IP.To4() == nil {
			continue
		}
		s := a.IP.String()
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		ips = append(ips, s)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("resolve %s: no IPv4 addresses", host)
	}
	if len(ips) == 1 {
		d := net.Dialer{Timeout: timeout}
		return d.DialContext(ctx, "tcp4", target(ips[0]))
	}

	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, len(ips))
	for _, ip := range ips {
		go func(ip string) {
			d := net.Dialer{Timeout: timeout}
			c, err := d.DialContext(dialCtx, "tcp4", target(ip))
			if err == nil && dialCtx.Err() != nil {
				_ = c.Close()
				err = dialCtx.Err()
				c = nil
			}
			results <- result{conn: c, err: err}
		}(ip)
	}
	var firstErr error
	for i := 0; i < len(ips); i++ {
		r := <-results
		if r.err == nil {
			cancel()
			return r.conn, nil
		}
		if firstErr == nil {
			firstErr = r.err
		}
	}
	if firstErr == nil {
		firstErr = errors.New("all addresses failed")
	}
	return nil, firstErr
}

func writeSocksReply(conn net.Conn, code byte) error {
	_, err := conn.Write([]byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	return err
}

func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	// Minecraft hosts close both directions together; tearing both down on the
	// first EOF avoids leaking the opposite io.Copy on a stalled peer.
	_ = a.Close()
	_ = b.Close()
	<-done
}
