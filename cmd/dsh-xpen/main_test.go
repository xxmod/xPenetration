package main

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"xpenetration/internal/config"
	"xpenetration/internal/server"
)

func TestReadConfig(t *testing.T) {
	base := settings{Server: "[::1]:7000", ClientName: "office", SecretKey: rand.Text(), LocalHost: "::1", LocalPort: 3080, PublicPort: 18443}
	for _, tc := range []struct {
		name string
		edit func(*settings)
	}{
		{"valid", nil},
		{"empty key", func(s *settings) { s.SecretKey = "  " }},
		{"empty name", func(s *settings) { s.ClientName = "" }},
		{"name over 255 bytes", func(s *settings) { s.ClientName = strings.Repeat("名", 86) }},
		{"LAN target", func(s *settings) { s.LocalHost = "192.0.2.10" }},
		{"no local port", func(s *settings) { s.LocalPort = 0 }},
		{"invalid local port", func(s *settings) { s.LocalPort = 65536 }},
		{"invalid public port", func(s *settings) { s.PublicPort = 65536 }},
		{"control port collision", func(s *settings) { s.PublicPort = 7000 }},
		{"bad server", func(s *settings) { s.Server = "example.com:0" }},
		{"control port overflow", func(s *settings) { s.Server = "example.com:65536" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := base
			if tc.edit != nil {
				tc.edit(&s)
			}
			data, _ := json.Marshal(s)
			cfg, err := readConfig(bufio.NewReader(strings.NewReader(string(data) + "\n")))
			if tc.edit != nil {
				if err == nil || strings.Contains(err.Error(), base.SecretKey) {
					t.Fatal("expected a sanitized validation error")
				}
				return
			}
			if err != nil || len(cfg.Tunnels) != 1 || cfg.Client.ServerAddr != "[::1]" || !cfg.Client.AutoReconnect ||
				cfg.Tunnels[0].Protocol != "tcp" || cfg.Tunnels[0].TargetIP != "::1" || cfg.Tunnels[0].ServerPort != s.PublicPort {
				t.Fatal("unexpected DSH mapping")
			}
		})
	}
}

func TestRunRejectsInvalidConfigFrame(t *testing.T) {
	s := settings{Server: "127.0.0.1:7000", ClientName: "office", SecretKey: rand.Text(), LocalHost: "127.0.0.1", LocalPort: 3080, PublicPort: 18443}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	line := string(data)
	for _, tc := range []struct{ name, input string }{
		{"missing newline", line},
		{"truncated JSON", line[:len(line)-1] + "\n"},
		{"multiple values", line + line + "\n"},
		// Whitespace keeps the JSON valid, so only the frame limit rejects it.
		{"oversized frame", line + strings.Repeat(" ", 64<<10) + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output strings.Builder
			err := run(strings.NewReader(tc.input), &output)
			if err == nil || strings.Contains(err.Error(), s.SecretKey) || output.Len() != 0 {
				t.Fatal("invalid frames must fail without disclosing the key or emitting client status")
			}
		})
	}
}

func fixture(t *testing.T) (*config.ServerConfig, settings) {
	t.Helper()
	listen := func() net.Listener {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return ln
	}
	a := listen()
	defer a.Close()
	b := listen()
	defer b.Close()
	control, public := a.Addr().(*net.TCPAddr).Port, b.Addr().(*net.TCPAddr).Port
	key := rand.Text()
	return &config.ServerConfig{
		Server:  config.ServerSettings{ListenAddr: "127.0.0.1", ControlPort: control, Encryption: config.EncryptionSettings{Enabled: true}},
		Clients: []config.ClientSettings{{Name: "office-dsh", SecretKey: key, TunnelMode: config.ClientMode, AllowedPorts: strconv.Itoa(public)}},
	}, settings{Server: "127.0.0.1:" + strconv.Itoa(control), ClientName: "office-dsh", SecretKey: key, LocalHost: "127.0.0.1", PublicPort: public}
}

func startServer(t *testing.T, cfg *config.ServerConfig) *server.Server {
	t.Helper()
	s := server.NewServer(cfg)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRejectedClientDoesNotPublish(t *testing.T) {
	for _, mode := range []string{"wrong-key", "unauthorized-port"} {
		t.Run(mode, func(t *testing.T) {
			cfg, opts := fixture(t)
			opts.LocalPort = 3080
			if mode == "wrong-key" {
				opts.SecretKey = rand.Text()
			} else {
				cfg.Clients[0].AllowedPorts = "1"
			}
			s := startServer(t, cfg)
			defer s.Stop()
			data, _ := json.Marshal(opts)
			input, parent := io.Pipe()
			defer parent.Close()
			status, output := io.Pipe()
			defer status.Close()
			done := make(chan error, 1)
			go func() {
				done <- run(io.MultiReader(strings.NewReader(string(data)+"\n"), input), output)
				output.Close()
			}()
			line, err := bufio.NewReader(status).ReadString('\n')
			if err != nil || line != "retrying\n" {
				t.Fatal("rejection did not produce a sanitized retry state")
			}
			ln, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(opts.PublicPort))
			if err != nil {
				t.Fatal("mapping published despite rejection")
			}
			ln.Close()
			parent.Close()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("EOF did not cancel reconnect backoff")
			}
		})
	}
}

func TestTunnelReconnectAndEOF(t *testing.T) {
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer web.Close()
	cfg, options := fixture(t)
	options.LocalPort = web.Listener.Addr().(*net.TCPAddr).Port
	s := startServer(t, cfg)
	defer func() { s.Stop() }()
	input, parent := io.Pipe()
	status, output := io.Pipe()
	defer status.Close()
	defer parent.Close()
	done := make(chan error, 1)
	go func() {
		done <- run(input, output)
		output.Close()
	}()
	states := make(chan string, 4)
	go func() {
		defer close(states)
		lines := bufio.NewScanner(status)
		for lines.Scan() {
			states <- lines.Text()
		}
	}()
	if err := json.NewEncoder(parent).Encode(options); err != nil {
		t.Fatal(err)
	}
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-states:
			if got != want {
				t.Fatalf("expected %s state", want)
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("timed out waiting for %s", want)
		}
	}
	addr := "127.0.0.1:" + strconv.Itoa(options.PublicPort)
	probe := func() {
		t.Helper()
		c := web.Client()
		c.Timeout = 5 * time.Second
		res, err := c.Get("https://" + addr)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		c.CloseIdleConnections()
		if res.StatusCode != http.StatusNoContent {
			t.Fatal("wrong HTTPS response")
		}
	}
	expect("ready")
	probe()
	s.Stop()
	expect("retrying")
	s = startServer(t, cfg)
	expect("ready")
	probe()
	parent.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("helper stayed alive after EOF")
	}
	for deadline := time.Now().Add(3 * time.Second); ; {
		ln, err := net.Listen("tcp4", addr)
		if err == nil {
			ln.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("mapping not released")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
