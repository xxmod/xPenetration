package config

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"xpenetration/internal/protocol"

	"gopkg.in/yaml.v3"
)

func TestPortPolicy(t *testing.T) {
	server := ServerSettings{ControlPort: 7000, UDPPort: 7001, WebPort: 7500, SecretKey: rand.Text()}
	for _, tc := range []struct {
		spec string
		port int
		want bool
	}{
		{"18080", 18080, true}, {"18080", 18081, false},
		{"18000-18999", 18000, true}, {"18000-18999", 18999, true},
		{"18000-18999", 17999, false}, {"18000-18999", 19000, false},
		{"1-65535", 7000, false}, {"1-65535", 7500, false}, {"1-65535", 7001, false},
		{"1-65535", 1, true}, {"1-65535", 65535, true},
	} {
		policy := ClientSettings{TunnelMode: ClientMode, AllowedPorts: tc.spec}
		items := []protocol.Tunnel{{Name: "web", ClientPort: 8080, ServerPort: tc.port}}
		err := policy.AuthorizeTunnels(items, server)
		if (err == nil) != tc.want {
			t.Errorf("%s port %d: %v", tc.spec, tc.port, err)
		}
	}
	for _, spec := range []string{"", "0", "65536", "3-1", "1-", "-5", "1,2", "*", "1-2-3", "0-10"} {
		c := ClientSettings{TunnelMode: ClientMode, AllowedPorts: spec}
		if c.ValidatePolicy(server) == nil {
			t.Errorf("accepted invalid port range %q", spec)
		}
	}
	for _, c := range []ClientSettings{
		{TunnelMode: "invalid"}, {AllowedPorts: "443"},
		{TunnelMode: ClientMode, AllowedPorts: "443", Tunnels: []protocol.Tunnel{{Name: "static"}}},
	} {
		if c.ValidatePolicy(server) == nil {
			t.Error("accepted inconsistent mode")
		}
	}
	var c ClientSettings
	if err := yaml.Unmarshal([]byte("tunnel_mode: client\nallowed_ports: 18080\n"), &c); err != nil || c.AllowedPorts != "18080" {
		t.Fatalf("single port YAML: %v", err)
	}
	if c.ValidatePolicy(ServerSettings{}) == nil {
		t.Fatal("allowed unauthenticated self-management")
	}
	if err := (ClientSettings{}).AuthorizeTunnels(nil, server); err == nil {
		t.Fatal("server mode accepted client registration")
	}
}

func TestClientTunnelValidation(t *testing.T) {
	base := protocol.Tunnel{Name: "web", ClientPort: 8080, ServerPort: 18080}
	udp := protocol.Tunnel{Name: "dns", ClientPort: 53, ServerPort: 18080, Protocol: "udp", TargetIP: "::1"}
	if err := PrepareClientTunnels([]protocol.Tunnel{base, udp}); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*protocol.Tunnel){
		func(v *protocol.Tunnel) { v.ClientPort = 0 },
		func(v *protocol.Tunnel) { v.ServerPort = 65536 },
		func(v *protocol.Tunnel) { v.TargetIP = "host:123" },
		func(v *protocol.Tunnel) { v.Protocol = "http" },
		func(v *protocol.Tunnel) { v.UDPMode = "bad" },
		func(v *protocol.Tunnel) { v.EnableTLS = true },
		func(v *protocol.Tunnel) { v.Name = "bad\nname" },
		func(v *protocol.Tunnel) { v.Name = base.Name },
		func(v *protocol.Tunnel) { v.Protocol = "tcp" },
	} {
		bad := udp
		change(&bad)
		if PrepareClientTunnels([]protocol.Tunnel{base, bad}) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if PrepareClientTunnels(nil) == nil || PrepareClientTunnels(make([]protocol.Tunnel, 129)) == nil {
		t.Fatal("missing count bounds")
	}
}

func TestClientYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.yaml")
	load := func(text string) (*ClientConnConfig, error) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		return LoadClientConfig(path)
	}
	legacy, err := load("client: {client_name: office}\n")
	if err != nil || legacy.Tunnels != nil || legacy.Client.ServerPort != 7000 {
		t.Fatalf("old configuration: %v", err)
	}
	if _, err := load("tunnels: []\n"); err == nil {
		t.Fatal("empty declaration must not silently fall back")
	}
	c, err := load("client: {client_name: office}\ntunnels:\n  - {name: web, client_port: 8080, server_port: 18080}\n")
	if err != nil || len(c.Tunnels) != 1 || c.Tunnels[0].TargetIP != "127.0.0.1" || c.Tunnels[0].Protocol != "tcp" {
		t.Fatalf("client configuration defaults: %v", err)
	}
}
