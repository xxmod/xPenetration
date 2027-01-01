package server

import (
	"fmt"
	"strings"

	"xpenetration/internal/config"
	"xpenetration/internal/protocol"
)

// registerClient 先在锁外读取请求；锁内完成冲突检查、整批绑定和会话发布。
func (s *Server) registerClient(client *ClientConn, cfg *config.ServerConfig, policy *config.ClientSettings) error {
	managed := policy.TunnelMode == config.ClientMode
	if managed {
		msg, err := protocol.DecodeMessage(client.ControlStream)
		if err != nil || msg.Type != protocol.MsgTypeTunnelConfig {
			return fmt.Errorf("需要客户端提交 tunnels 配置")
		}
		request, err := protocol.ParseTunnelConfig(msg.Payload)
		if err != nil {
			return fmt.Errorf("无法解析客户端 tunnels 配置")
		}
		if err := policy.AuthorizeTunnels(request.Tunnels, cfg.Server); err != nil {
			return err
		}
		client.Tunnels = request.Tunnels
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running || s.config != cfg {
		return fmt.Errorf("服务端配置已变更，请重新连接")
	}
	if old := s.clientsByName[client.Name]; old != nil {
		if managed {
			return fmt.Errorf("同名客户端仍在线，请先断开旧会话")
		}
		old.Close()
		delete(s.clients, old.ID)
		delete(s.clientUDPAddrs, old.Name)
	}
	if managed {
		if err := s.bindClientTunnelsLocked(client); err != nil {
			return err
		}
	}
	s.clients[client.ID] = client
	s.clientsByName[client.Name] = client
	return nil
}

func (s *Server) bindClientTunnelsLocked(client *ClientConn) error {
	// 离线客户端的静态映射也保留，即便对应端口在启动时绑定失败。
	names := make(map[string]bool)
	reserved := make(map[string]bool)
	for _, c := range s.config.Clients {
		for _, t := range c.Tunnels {
			names[t.Name] = true
			proto := "tcp"
			if strings.EqualFold(t.Protocol, "udp") {
				proto = "udp"
			}
			reserved[fmt.Sprintf("%s:%d", proto, t.ServerPort)] = true
		}
	}
	for _, c := range s.clients {
		for _, t := range c.Tunnels {
			names[t.Name] = true
		}
	}
	for _, t := range client.Tunnels {
		if names[t.Name] || reserved[fmt.Sprintf("%s:%d", t.Protocol, t.ServerPort)] {
			return fmt.Errorf("隧道 %s 的名称或服务端端口与已有配置冲突", t.Name)
		}
	}
	for i, t := range client.Tunnels {
		if err := s.bindTunnelLocked(t, client.Name); err != nil {
			s.releaseTunnelsLocked(client.Tunnels[:i])
			return fmt.Errorf("无法绑定 %s 端口 %d", t.Protocol, t.ServerPort)
		}
	}
	return nil
}

func (s *Server) releaseTunnelsLocked(tunnels []protocol.Tunnel) {
	for _, t := range tunnels {
		p := t.ServerPort
		if t.Protocol == "udp" {
			ul := s.udpListeners[p]
			close(ul.stopCleanup)
			ul.Conn.Close()
			delete(s.udpListeners, p)
		} else {
			s.tunnelListeners[p].Close()
			delete(s.tunnelListeners, p)
		}
	}
}

func (s *Server) unregisterClient(client *ClientConn, managed bool) {
	client.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	// Stop/Reload 或同名重连可能已经更换了监听器的所有者。
	if s.clientsByName[client.Name] != client {
		return
	}
	delete(s.clients, client.ID)
	delete(s.clientsByName, client.Name)
	delete(s.clientUDPAddrs, client.Name)
	if managed {
		s.releaseTunnelsLocked(client.Tunnels)
		for id, conn := range s.connections {
			if conn.ClientID == client.ID && conn.Protocol == "udp" {
				delete(s.connections, id)
			}
		}
	}
}
