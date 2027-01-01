package server

import (
	"strings"
	"testing"

	"xpenetration/internal/config"
	"xpenetration/internal/protocol"
)

func TestRegistrationRollbackAndRelease(t *testing.T) {
	s := NewServer(&config.ServerConfig{Server: config.ServerSettings{ListenAddr: loopback}})
	defer s.Stop()
	occupied, probe := reserveTCPAndUDP(t)
	port := udpPort(probe)
	probe.Close() // Only the second bind (TCP) should fail.
	c := &ClientConn{ID: "one", Name: "office", Tunnels: []protocol.Tunnel{
		{Name: "dns", Protocol: "udp", ServerPort: port, ClientPort: 53},
		{Name: "web", Protocol: "tcp", ServerPort: port, ClientPort: 8080},
	}}
	if err := s.bindClientTunnelsLocked(c); err == nil || !strings.Contains(err.Error(), "tcp") {
		t.Fatalf("expected TCP bind failure after UDP succeeded, got %v", err)
	}
	if len(s.udpListeners) != 0 || len(s.tunnelListeners) != 0 {
		t.Fatal("partial registration not rolled back")
	}
	occupied.Close()
	s.config.Clients = []config.ClientSettings{{Name: "offline", Tunnels: c.Tunnels[1:]}}
	if s.bindClientTunnelsLocked(c) == nil {
		t.Fatal("offline static tunnel not reserved")
	}
	s.config.Clients = nil
	if err := s.bindClientTunnelsLocked(c); err != nil {
		t.Fatal(err)
	}
	s.clientsByName[c.Name] = c
	s.clients[c.ID] = c
	s.unregisterClient(&ClientConn{ID: "stale", Name: c.Name}, true)
	if s.udpListeners[port] == nil || s.tunnelListeners[port] == nil {
		t.Fatal("stale session removed current listeners")
	}
	s.unregisterClient(c, true)
	if len(s.udpListeners)+len(s.tunnelListeners)+len(s.clients) != 0 {
		t.Fatal("session resources not released")
	}
	if err := s.bindClientTunnelsLocked(c); err != nil {
		t.Fatalf("cannot bind released ports: %v", err)
	}
}
