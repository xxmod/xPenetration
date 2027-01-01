// dsh-xpen 是 DSH Host 管理的单映射客户端。stdin 首行为配置，EOF 撤销映射。
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"

	"xpenetration/internal/client"
	"xpenetration/internal/config"
	"xpenetration/internal/protocol"
)

type settings struct {
	Server     string `json:"server"`
	ClientName string `json:"clientName"`
	SecretKey  string `json:"secretKey"`
	LocalHost  string `json:"localHost"`
	LocalPort  int    `json:"localPort"`
	PublicPort int    `json:"publicPort"`
}

func readConfig(r *bufio.Reader) (*config.ClientConnConfig, error) {
	line, err := r.ReadSlice('\n')
	var s settings
	invalid := errors.New("invalid DSH tunnel configuration")
	if err != nil || json.Unmarshal(line, &s) != nil {
		return nil, invalid
	}
	host, port, err := net.SplitHostPort(s.Server)
	p, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || portErr != nil || p == 0 || int(p) == s.PublicPort ||
		strings.TrimSpace(s.ClientName) == "" || len(s.ClientName) > 255 || strings.TrimSpace(s.SecretKey) == "" ||
		!net.ParseIP(s.LocalHost).IsLoopback() {
		return nil, invalid
	}
	// 现有客户端按 server_addr:server_port 拼接，IPv6 地址需要保留方括号。
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	cfg := &config.ClientConnConfig{
		Client: config.ClientConnSettings{
			ServerAddr: host, ServerPort: int(p), ClientName: s.ClientName, SecretKey: s.SecretKey,
			AutoReconnect: true, ReconnectInterval: 5,
		},
		Tunnels: []protocol.Tunnel{{
			Name: fmt.Sprintf("dsh-web-%d", s.PublicPort), Protocol: "tcp",
			TargetIP: s.LocalHost, ClientPort: s.LocalPort, ServerPort: s.PublicPort,
		}},
	}
	if config.PrepareClientTunnels(cfg.Tunnels) != nil {
		return nil, invalid
	}
	return cfg, nil
}

func run(input io.Reader, output io.Writer) error {
	r := bufio.NewReaderSize(input, 64<<10)
	cfg, err := readConfig(r)
	if err != nil {
		return err
	}
	c := client.NewClient(cfg)
	// 父进程崩溃也会关闭管道。只允许一行配置，不支持在线切换目标。
	go func() {
		_, _ = r.ReadByte()
		c.Stop()
	}()
	last := ""
	return c.StartWithStatus(func(connected bool) {
		state := "retrying"
		if connected {
			state = "ready"
		}
		if state != last {
			last = state
			if _, err := fmt.Fprintln(output, state); err != nil {
				c.Stop()
			}
		}
	})
}

func main() {
	// 库日志可能包含服务端提供的文本。只向宿主发送固定的状态字。
	log.SetOutput(io.Discard)
	if run(os.Stdin, os.Stdout) != nil {
		os.Exit(1)
	}
}
