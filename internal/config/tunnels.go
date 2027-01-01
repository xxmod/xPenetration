package config

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"xpenetration/internal/protocol"
)

const ClientMode = "client"

// 只接受一个十进制端口或一个闭区间；空值和格式错误都不能表示全部允许。
func portRange(spec string) (int, int, error) {
	start, end, span := strings.Cut(strings.TrimSpace(spec), "-")
	if !span {
		end = start
	}
	lo, err1 := strconv.ParseUint(start, 10, 16)
	hi, err2 := strconv.ParseUint(end, 10, 16)
	if err1 != nil || err2 != nil || lo == 0 || lo > hi {
		return 0, 0, fmt.Errorf("allowed_ports 必须是 1–65535 内的单个端口或范围，例如 18080 或 18000-18999")
	}
	return int(lo), int(hi), nil
}

func (c ClientSettings) ValidatePolicy(server ServerSettings) error {
	switch c.TunnelMode {
	case "", "server":
		if c.AllowedPorts != "" {
			return fmt.Errorf("allowed_ports 仅用于 tunnel_mode: client")
		}
	case ClientMode:
		if len(c.Tunnels) != 0 {
			return fmt.Errorf("客户端自管模式不能同时配置服务端 tunnels")
		}
		if c.SecretKey == "" && server.SecretKey == "" {
			return fmt.Errorf("客户端自管模式需要配置专属或全局密钥")
		}
		_, _, err := portRange(c.AllowedPorts)
		return err
	default:
		return fmt.Errorf("tunnel_mode 只能为 server 或 client")
	}
	return nil
}

var tunnelName = regexp.MustCompile(`^[\p{L}\p{N}_.-]+$`)

// PrepareClientTunnels 在本地加载和服务端接收时分别校验，不能信任对端已校验。
func PrepareClientTunnels(tunnels []protocol.Tunnel) error {
	if len(tunnels) == 0 || len(tunnels) > 128 {
		return fmt.Errorf("客户端 tunnels 数量必须在 1–128 之间")
	}
	names := make(map[string]bool)
	ports := make(map[string]bool)
	for i := range tunnels {
		t := &tunnels[i]
		if len(t.Name) > 255 || !tunnelName.MatchString(t.Name) || names[t.Name] {
			return fmt.Errorf("第 %d 条隧道名称无效或重复", i+1)
		}
		names[t.Name] = true
		if t.ClientPort < 1 || t.ClientPort > 65535 || t.ServerPort < 1 || t.ServerPort > 65535 {
			return fmt.Errorf("隧道 %s 的 client_port 和 server_port 必须在 1–65535 之间", t.Name)
		}
		if t.TargetIP == "" {
			t.TargetIP = "127.0.0.1"
		}
		if ip, err := netip.ParseAddr(t.TargetIP); err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("隧道 %s 的 target_ip 无效", t.Name)
		}
		if t.Protocol == "" {
			t.Protocol = "tcp"
		}
		if t.Protocol != "tcp" && t.Protocol != "udp" {
			return fmt.Errorf("隧道 %s 的 protocol 必须为 tcp 或 udp", t.Name)
		}
		if t.UDPMode != "" && (t.Protocol != "udp" || (t.UDPMode != protocol.UDPModeNative && t.UDPMode != protocol.UDPModeTCP)) {
			return fmt.Errorf("隧道 %s 的 udp_mode 无效", t.Name)
		}
		if t.EnableTLS {
			return fmt.Errorf("客户端自管隧道不能使用服务端管理证书")
		}
		key := fmt.Sprintf("%s:%d", t.Protocol, t.ServerPort)
		if ports[key] {
			return fmt.Errorf("重复的服务端端口 %s", key)
		}
		ports[key] = true
	}
	return nil
}

// AuthorizeTunnels 只校验客户端可申请的范围；实际占用情况由服务端绑定时检查。
func (c ClientSettings) AuthorizeTunnels(tunnels []protocol.Tunnel, server ServerSettings) error {
	if c.TunnelMode != ClientMode {
		return fmt.Errorf("未开启客户端自管模式")
	}
	lo, hi, err := portRange(c.AllowedPorts)
	if err != nil {
		return err
	}
	if err := PrepareClientTunnels(tunnels); err != nil {
		return err
	}
	for _, t := range tunnels {
		p := t.ServerPort
		if p < lo || p > hi || p == server.ControlPort || p == server.WebPort || p == server.UDPPort {
			return fmt.Errorf("服务端端口 %d 未授权或为保留端口", p)
		}
	}
	return nil
}
