package server

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"xpenetration/internal/client"
	"xpenetration/internal/config"
	"xpenetration/internal/protocol"
)

const loopback = "127.0.0.1"

func waitUntil(t *testing.T, what string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func tcpListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", loopback+":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func udpSocket(t *testing.T, ip string, port int) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func udpPort(conn *net.UDPConn) int { return conn.LocalAddr().(*net.UDPAddr).Port }

// A free port for one protocol can already be taken by the other.
func reserveTCPAndUDP(t *testing.T) (net.Listener, *net.UDPConn) {
	t.Helper()
	var lastErr error
	for range 32 {
		udp := udpSocket(t, loopback, 0)
		tcp, err := net.Listen("tcp4", udp.LocalAddr().String())
		if err == nil {
			t.Cleanup(func() { tcp.Close() })
			return tcp, udp
		}
		udp.Close()
		lastErr = err
	}
	t.Fatalf("cannot reserve a shared TCP/UDP port: %v", lastErr)
	return nil, nil
}

// Keep all reservations until the complete set of distinct port numbers is known.
func managedServer(t *testing.T, allowed string, reserved ...int) *Server {
	t.Helper()
	used := make(map[int]bool)
	for _, p := range reserved {
		used[p] = true
	}
	var reservations []io.Closer
	freePort := func(udp bool) int {
		for {
			var p int
			if udp {
				conn := udpSocket(t, loopback, 0)
				reservations = append(reservations, conn)
				p = udpPort(conn)
			} else {
				ln := tcpListener(t)
				reservations = append(reservations, ln)
				p = ln.Addr().(*net.TCPAddr).Port
			}
			if !used[p] {
				used[p] = true
				return p
			}
		}
	}
	cfg := &config.ServerConfig{
		Server:  config.ServerSettings{ListenAddr: loopback, ControlPort: freePort(false), UDPPort: freePort(true), WebPort: freePort(false), SecretKey: rand.Text(), Encryption: config.EncryptionSettings{Enabled: true}},
		Clients: []config.ClientSettings{{Name: "office", TunnelMode: config.ClientMode, AllowedPorts: allowed}},
	}
	for _, r := range reservations {
		r.Close()
	}
	s := NewServer(cfg)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	return s
}

func runClient(t *testing.T, s *Server, tunnels []protocol.Tunnel, reconnect bool) *client.Client {
	t.Helper()
	cfg := s.GetConfig().Server
	c := client.NewClient(&config.ClientConnConfig{Client: config.ClientConnSettings{
		ServerAddr: loopback, ServerPort: cfg.ControlPort, ServerUDPPort: cfg.UDPPort,
		ClientName: "office", SecretKey: cfg.SecretKey, AutoReconnect: reconnect, ReconnectInterval: 1,
	}, Tunnels: tunnels})
	done := make(chan error, 1)
	go func() { done <- c.Start() }()
	t.Cleanup(func() {
		c.Stop()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("client: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("client did not stop")
		}
	})
	waitUntil(t, "client registration", func() bool { return c.IsConnected() && len(s.GetClients()) == 1 })
	return c
}

func TestManagedUDPReconnect(t *testing.T) {
	// The same external peer and local port must reach two different targets.
	a := udpSocket(t, loopback, 0)
	b := udpSocket(t, "127.0.0.2", udpPort(a))
	for tag, target := range map[byte]*net.UDPConn{'A': a, 'B': b} {
		go func() {
			buf := make([]byte, 4096)
			buf[0] = tag
			for {
				n, peer, err := target.ReadFromUDP(buf[1:])
				if err != nil {
					return
				}
				target.WriteToUDP(buf[:n+1], peer)
			}
		}()
	}
	peer := udpSocket(t, loopback, 0)
	first, second := udpSocket(t, loopback, 0), udpSocket(t, loopback, 0)
	p, q := udpPort(first), udpPort(second)
	s := managedServer(t, fmt.Sprintf("%d-%d", min(p, q), max(p, q)), p, q)
	first.Close()
	second.Close()
	c := runClient(t, s, []protocol.Tunnel{
		{Name: "native", Protocol: "udp", ServerPort: p, ClientPort: udpPort(a), TargetIP: loopback, UDPMode: protocol.UDPModeNative},
		{Name: "wrapped", Protocol: "udp", ServerPort: q, ClientPort: udpPort(b), TargetIP: "127.0.0.2", UDPMode: protocol.UDPModeTCP},
	}, true)
	check := func(port int, tag byte, payload string, fallback bool) {
		t.Helper()
		before := s.GetMetrics()
		addr := &net.UDPAddr{IP: net.ParseIP(loopback), Port: port}
		peer.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := peer.WriteToUDP([]byte(payload), addr); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		n, from, err := peer.ReadFromUDP(buf)
		if err != nil || from.String() != addr.String() || n != len(payload)+1 || buf[0] != tag || string(buf[1:n]) != payload {
			t.Fatalf("UDP %d: want %c + %d bytes, got %d bytes from %v: %v", port, tag, len(payload), n, from, err)
		}
		waitUntil(t, "response metrics", func() bool {
			m := s.GetMetrics()
			return m.UDPPacketsOut > before.UDPPacketsOut && (!fallback || m.UDPFallbacks > before.UDPFallbacks)
		})
		if got := s.GetMetrics().UDPFallbacks > before.UDPFallbacks; got != fallback {
			t.Fatalf("UDP %d: TCP response = %v, want %v", port, got, fallback)
		}
	}
	verify := func() {
		waitUntil(t, "native UDP registration", func() bool {
			s.mu.RLock()
			defer s.mu.RUnlock()
			return s.clientUDPAddrs["office"] != nil
		})
		check(p, 'A', "small\x00packet", false)
		check(q, 'B', "wrapped", true)
		check(p, 'A', strings.Repeat("x", protocol.UDPSafeMTU+1), true)
		check(p, 'A', "native-again", false)
	}
	verify()
	oldID := c.GetClientID()
	s.mu.RLock()
	conn := s.clients[oldID].Conn
	s.mu.RUnlock()
	conn.Close() // break the actual TCP transport, not Client.Stop or Server.Reload
	waitUntil(t, "old session removal", func() bool {
		return !c.IsConnected() && len(s.GetClients()) == 0 && len(s.GetConnections()) == 0
	})
	for _, port := range []int{p, q} {
		udpSocket(t, loopback, port).Close()
	}
	waitUntil(t, "new authenticated session", func() bool { return c.IsConnected() && c.GetClientID() != oldID })
	verify()
}

func TestWebManagedToStatic(t *testing.T) {
	local := tcpListener(t)
	remote, other := reserveTCPAndUDP(t)
	p := udpPort(other)
	s := managedServer(t, strconv.Itoa(p), p)
	remote.Close()
	mapping := protocol.Tunnel{Name: "echo", Protocol: "tcp", ServerPort: p, ClientPort: local.Addr().(*net.TCPAddr).Port, TargetIP: loopback}
	managed := runClient(t, s, []protocol.Tunnel{mapping}, false)
	cfg := *s.GetConfig()
	if len(cfg.Clients[0].Tunnels) != 0 {
		t.Fatal("runtime mapping leaked into configuration")
	}
	path := filepath.Join(t.TempDir(), "server.yaml")
	addr := net.JoinHostPort(loopback, strconv.Itoa(cfg.Server.WebPort))
	ws := NewWebServer(s, addr, path)
	go func() { _ = ws.Start() }()
	t.Cleanup(ws.Stop)
	api := "http://" + addr + "/api/config"
	hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	readConfig := func(mode string) bool {
		res, err := hc.Get(api)
		if err != nil {
			return false
		}
		defer res.Body.Close()
		var got config.ServerConfig
		return res.StatusCode == http.StatusOK && json.NewDecoder(res.Body).Decode(&got) == nil && len(got.Clients) == 1 && got.Clients[0].TunnelMode == mode
	}
	waitUntil(t, "initial Web config", func() bool { return readConfig(config.ClientMode) })
	post := func(want int) {
		t.Helper()
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		res, err := hc.Post(api, "application/json", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("POST config: HTTP %d, want %d", res.StatusCode, want)
		}
	}
	cfg.Clients = []config.ClientSettings{{Name: "office", TunnelMode: "server", Tunnels: []protocol.Tunnel{mapping, {Name: "other", Protocol: "udp", ServerPort: p, ClientPort: 53}}}}
	post(http.StatusConflict) // same-number UDP belongs to someone else
	if _, err := os.Stat(path); !os.IsNotExist(err) || !managed.IsConnected() {
		t.Fatal("conflict changed the config or disconnected the client")
	}
	other.Close()
	post(http.StatusOK) // same-number TCP belongs to our live managed session
	waitUntil(t, "static listeners after reload", func() bool {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.config.Clients[0].TunnelMode == "server" && s.tunnelListeners[p] != nil && s.udpListeners[p] != nil && !managed.IsConnected()
	})
	waitUntil(t, "Web restart", func() bool { return readConfig("server") })
	saved, err := config.LoadServerConfig(path)
	if err != nil || len(saved.Clients) != 1 || saved.Clients[0].AllowedPorts != "" || len(saved.Clients[0].Tunnels) != 2 {
		t.Fatalf("invalid saved static policy: %v", err)
	}
	legacy := runClient(t, s, nil, false)
	if len(legacy.GetTunnels()) != 2 {
		t.Fatal("legacy client did not receive both static mappings")
	}
	go func() {
		if conn, err := local.Accept(); err == nil {
			defer conn.Close()
			io.Copy(conn, conn)
		}
	}()
	conn, err := net.DialTimeout("tcp", remote.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("static echo: %q, %v", buf, err)
	}
}
