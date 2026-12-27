package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func startEcho(t *testing.T) (string, uint16, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	tcp := ln.Addr().(*net.TCPAddr)
	return tcp.IP.String(), uint16(tcp.Port), func() {
		_ = ln.Close()
		<-done
	}
}

func dialSOCKS5Test(t *testing.T, proxyAddr, targetHost string, targetPort uint16) (net.Conn, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp4", proxyAddr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		c.Close()
		return nil, err
	}
	var greeting [2]byte
	if _, err := io.ReadFull(c, greeting[:]); err != nil {
		c.Close()
		return nil, err
	}
	if greeting != [2]byte{0x05, 0x00} {
		c.Close()
		return nil, fmt.Errorf("unexpected greeting %v", greeting)
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(targetHost))}
	req = append(req, targetHost...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], targetPort)
	req = append(req, pb[:]...)
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		c.Close()
		return nil, err
	}
	if hdr[0] != 0x05 {
		c.Close()
		return nil, fmt.Errorf("bad reply version %d", hdr[0])
	}
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 6
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(c, ln[:]); err != nil {
			c.Close()
			return nil, err
		}
		skip = int(ln[0]) + 2
	case 0x04:
		skip = 18
	default:
		c.Close()
		return nil, fmt.Errorf("bad atyp %d", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, c, int64(skip)); err != nil {
		c.Close()
		return nil, err
	}
	if hdr[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("socks reply code 0x%02x", hdr[1])
	}
	return c, nil
}

func TestSOCKSRelayEchoAndAllowlist(t *testing.T) {
	echoHost, echoPort, stopEcho := startEcho(t)
	defer stopEcho()

	allow := newAllowList(fmt.Sprintf("%s:%d", echoHost, echoPort))
	srv := newSOCKSServer(allow, 2*time.Second, 8)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()
	proxyAddr := ln.Addr().String()

	c, err := dialSOCKS5Test(t, proxyAddr, echoHost, echoPort)
	if err != nil {
		t.Fatalf("socks dial: %v", err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("ping-through-relay")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len("ping-through-relay"))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "ping-through-relay" {
		t.Fatalf("echo mismatch: %q", buf)
	}

	if _, err := dialSOCKS5Test(t, proxyAddr, "127.0.0.1", echoPort+1); err == nil {
		t.Fatalf("expected disallowed target to be rejected")
	}

	cancel()
	srv.CloseActive()
	_ = ln.Close()
}

func TestAllowList(t *testing.T) {
	a := newAllowList("MC.CraftMC.pl:25565, example.com:80")
	if !a.allowed("mc.craftmc.pl", 25565) {
		t.Fatal("expected craftmc allowed")
	}
	if !a.allowed("mc.craftmc.pl.", 25565) {
		t.Fatal("expected trailing-dot host allowed")
	}
	if a.allowed("mc.craftmc.pl", 25566) {
		t.Fatal("wrong port allowed")
	}
	if a.allowed("evil.example", 25565) {
		t.Fatal("unlisted host allowed")
	}
	if !newAllowList("*").allowed("anything", 1) {
		t.Fatal("wildcard should allow")
	}
	if newAllowList("").allowed("anything", 1) {
		t.Fatal("empty spec should not allow all")
	}
}
