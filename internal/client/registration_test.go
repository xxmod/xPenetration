package client

import (
	"crypto/rand"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"xpenetration/internal/config"
	"xpenetration/internal/protocol"
	"xpenetration/internal/server"
)

func TestClientManagedForwarding(t *testing.T) {
	listen := func() net.Listener {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	local, control, remote := listen(), listen(), listen()
	controlPort := control.Addr().(*net.TCPAddr).Port
	remotePort := remote.Addr().(*net.TCPAddr).Port
	remoteAddr := remote.Addr().String()
	control.Close()
	remote.Close()
	key := rand.Text()
	s := server.NewServer(&config.ServerConfig{
		Server: config.ServerSettings{ListenAddr: "127.0.0.1", ControlPort: controlPort, SecretKey: key},
		Clients: []config.ClientSettings{
			{Name: "office", TunnelMode: config.ClientMode, AllowedPorts: strconv.Itoa(remotePort)},
			{Name: "legacy"},
		},
	})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	newClient := func(name string, tunnels []protocol.Tunnel) *clientSession {
		return &clientSession{config: &config.ClientConnConfig{Client: config.ClientConnSettings{
			ServerAddr: "127.0.0.1", ServerPort: controlPort, ClientName: name, SecretKey: key,
		}, Tunnels: tunnels}}
	}
	legacy := newClient("legacy", nil)
	if err := legacy.connect(t.Context()); err != nil {
		t.Fatalf("legacy handshake: %v", err)
	}
	defer legacy.cleanup()
	mapping := protocol.Tunnel{Name: "web", Protocol: "tcp", TargetIP: "127.0.0.1", ClientPort: local.Addr().(*net.TCPAddr).Port, ServerPort: remotePort}
	if err := newClient("legacy", []protocol.Tunnel{mapping}).connect(t.Context()); err == nil {
		t.Fatal("unexpected server-mode fallback")
	}
	bad := mapping
	bad.ServerPort = controlPort
	if err := newClient("office", []protocol.Tunnel{bad}).connect(t.Context()); err == nil || !strings.Contains(err.Error(), "拒绝") {
		t.Fatalf("wanted explicit refusal, got %v", err)
	}
	c := newClient("office", []protocol.Tunnel{mapping})
	if err := c.connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer c.cleanup()
	go func() {
		conn, err := local.Accept()
		if err == nil {
			defer conn.Close()
			io.Copy(conn, conn)
		}
	}()
	session := c.session
	go func() {
		stream, err := session.Accept()
		if err == nil {
			c.handleDataStream(stream)
		}
	}()
	conn, err := net.DialTimeout("tcp", remoteAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("loopback forwarding: %q, %v", buf, err)
	}
}
