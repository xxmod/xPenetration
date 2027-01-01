package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/backkem/spake2-go"
	"github.com/hashicorp/yamux"

	"xpenetration/internal/config"
	"xpenetration/internal/protocol"
	"xpenetration/internal/secure"
)

// Client 客户端结构
type Client struct {
	config *config.ClientConnConfig
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.RWMutex
	active *clientSession
}

// 每次重连独立持有控制流、密钥和 UDP 会话；旧协程不能再访问新连接。
type clientSession struct {
	config            *config.ClientConnConfig
	session           *yamux.Session // yamux多路复用会话
	controlStream     net.Conn       // 控制流（心跳、UDP数据等）
	clientID          string
	tunnels           []protocol.Tunnel
	udpConns          map[int]*UDPConnInfo // serverPort -> UDP connection info
	nativeUDPConn     *net.UDPConn         // 与服务端的原生UDP传输连接
	serverUDPAddr     *net.UDPAddr         // 服务端UDP地址
	encryptionEnabled bool
	encryptionKey     []byte
	udpAuthKey        []byte       // UDP注册包HMAC认证密钥
	udpMu             sync.RWMutex // UDP专用锁，减少锁竞争
	closeOnce         sync.Once
}

const (
	spakeIdentityServer = "xpenetration-server"
	spakeAAD            = "xpenetration-spake2-v1"
)

func spakeOptionsForClient(clientName string) *spake2.Options {
	options := spake2.DefaultOptions()
	options.IdentityA = []byte(clientName)
	options.IdentityB = []byte(spakeIdentityServer)
	options.AAD = []byte(spakeAAD)
	return options
}

// UDPConnInfo UDP连接信息
type UDPConnInfo struct {
	TunnelName string
	ClientPort int
	ServerPort int    // 服务端暴露端口
	UDPMode    string // UDP传输模式
	TargetIP   string // 目标IP地址
	// 为每个远程地址维护独立的本地UDP连接，支持多用户并发
	sessions map[string]*UDPSession // remoteAddr -> session
	mu       sync.RWMutex
}

// UDPSession 单个UDP会话，对应一个外部用户
type UDPSession struct {
	Conn       *net.UDPConn // 本地UDP连接
	RemoteAddr string       // 外部用户地址
	LastActive time.Time    // 最后活跃时间
}

// NewClient 创建新的客户端
func NewClient(cfg *config.ClientConnConfig) *Client {
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{config: cfg, ctx: ctx, cancel: cancel}
}

// Start 启动客户端
func (c *Client) Start() error {
	return c.StartWithStatus(nil)
}

// StartWithStatus 在注册成功、连接失败和会话断开时同步通知宿主。
// 回调不持有客户端锁；true 表示服务端已确认映射，而非仅完成认证。
func (c *Client) StartWithStatus(notify func(connected bool)) error {
	if c.config.Tunnels != nil {
		if err := config.PrepareClientTunnels(c.config.Tunnels); err != nil {
			return err
		}
	}
	for c.ctx.Err() == nil {
		s := &clientSession{config: c.config}
		if err := s.connect(c.ctx); err != nil {
			if c.ctx.Err() != nil {
				return nil
			}
			log.Printf("[Client] Connection failed: %v", err)
			if notify != nil {
				notify(false)
			}
			if !c.config.Client.AutoReconnect {
				return err
			}
		} else {
			c.mu.Lock()
			if c.ctx.Err() != nil {
				c.mu.Unlock()
				s.cleanup()
				return nil
			}
			c.active = s
			c.mu.Unlock()
			if notify != nil {
				notify(true)
			}
			s.handleSession()
			c.mu.Lock()
			c.active = nil
			c.mu.Unlock()
			s.cleanup()
			if notify != nil && c.ctx.Err() == nil {
				notify(false)
			}
		}
		if !c.config.Client.AutoReconnect || c.ctx.Err() != nil {
			break
		}
		log.Printf("[Client] Reconnecting in %d seconds...", c.config.Client.ReconnectInterval)
		select {
		case <-time.After(time.Duration(c.config.Client.ReconnectInterval) * time.Second):
		case <-c.ctx.Done():
			return nil
		}
	}

	return nil
}

// connect 连接到服务端
func (c *clientSession) connect(ctx context.Context) error {
	addr := fmt.Sprintf("%s:%d", c.config.Client.ServerAddr, c.config.Client.ServerPort)
	log.Printf("[Client] Connecting to %s...", addr)

	dialer := net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to connect: %v", err)
	}

	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	c.udpConns = make(map[int]*UDPConnInfo)

	clientID, encryptionEnabled, sharedKey, err := c.performPAKEAuth(conn)
	if err != nil {
		conn.Close()
		return err
	}

	c.clientID = clientID
	c.encryptionEnabled = encryptionEnabled
	dataKey := secure.DeriveKeyFromBytes(sharedKey, "data")
	controlKey := secure.DeriveKeyFromBytes(sharedKey, "control")
	c.encryptionKey = dataKey
	c.udpAuthKey = secure.DeriveKeyFromBytes(sharedKey, "udp-auth")
	if c.encryptionEnabled {
		log.Printf("[Client] Payload encryption enabled")
	}
	log.Printf("[Client] Authentication successful, client ID: %s", c.clientID)

	// 接收隧道配置
	msg, err := protocol.DecodeMessage(conn)
	if err != nil {
		conn.Close()
		return fmt.Errorf("failed to receive tunnel config: %v", err)
	}

	managed := msg.Type == protocol.MsgTypeRequestTunnels
	if managed != (len(c.config.Tunnels) > 0) {
		conn.Close()
		return fmt.Errorf("隧道模式不匹配：服务端 tunnel_mode: client 必须与客户端顶层 tunnels 同时启用")
	}
	if managed {
		c.tunnels = c.config.Tunnels
	} else {
		if msg.Type != protocol.MsgTypeTunnelConfig {
			conn.Close()
			return fmt.Errorf("unexpected message type: %d", msg.Type)
		}
		tunnelConfig, err := protocol.ParseTunnelConfig(msg.Payload)
		if err != nil {
			conn.Close()
			return fmt.Errorf("failed to parse tunnel config: %v", err)
		}
		c.tunnels = tunnelConfig.Tunnels
	}
	conn.SetReadDeadline(time.Time{})

	// 创建yamux客户端会话（客户端作为yamux客户端）
	yamuxConfig := yamux.DefaultConfig()
	yamuxConfig.AcceptBacklog = 256
	yamuxConfig.EnableKeepAlive = true
	yamuxConfig.KeepAliveInterval = 30 * time.Second
	yamuxConfig.ConnectionWriteTimeout = 30 * time.Second
	yamuxConfig.StreamOpenTimeout = 30 * time.Second
	yamuxConfig.StreamCloseTimeout = 5 * time.Minute
	yamuxConfig.MaxStreamWindowSize = 16 * 1024 * 1024 // 16MB窗口大小，支持高带宽

	session, err := yamux.Client(conn, yamuxConfig)
	if err != nil {
		conn.Close()
		return fmt.Errorf("failed to create yamux session: %v", err)
	}
	c.session = session

	// 打开控制流（用于心跳、UDP数据等控制消息）
	controlStream, err := session.Open()
	if err != nil {
		session.Close()
		return fmt.Errorf("failed to open control stream: %v", err)
	}
	securedControl, err := secure.WrapConn(controlStream, controlKey)
	if err != nil {
		session.Close()
		return fmt.Errorf("failed to secure control stream: %v", err)
	}
	c.controlStream = securedControl

	if managed {
		if err := registerTunnels(securedControl, c.tunnels); err != nil {
			session.Close()
			return err
		}
	}
	for _, t := range c.tunnels {
		log.Printf("[Client] Tunnel %s: local port %d -> server port %d (%s)", t.Name, t.ClientPort, t.ServerPort, t.Protocol)
	}
	// 检查是否有原生UDP隧道，如果有则启动原生UDP传输
	hasNativeUDP := false
	for _, t := range c.tunnels {
		if t.Protocol == "udp" && protocol.GetUDPMode(t.UDPMode) == protocol.UDPModeNative {
			hasNativeUDP = true
			break
		}
	}
	if hasNativeUDP {
		if err := c.startNativeUDPTransport(); err != nil {
			log.Printf("[Client] Warning: Failed to start native UDP transport: %v", err)
		}
	}

	// 启动心跳
	go c.heartbeatLoop()

	return nil
}

func registerTunnels(control net.Conn, tunnels []protocol.Tunnel) error {
	control.SetDeadline(time.Now().Add(15 * time.Second))
	defer control.SetDeadline(time.Time{})
	request, err := protocol.NewTunnelConfig(tunnels)
	if err != nil {
		return err
	}
	if err := protocol.SendMessage(control, request); err != nil {
		return fmt.Errorf("发送隧道申请失败: %w", err)
	}
	resp, err := protocol.DecodeMessage(control)
	if err != nil {
		return fmt.Errorf("读取隧道申请结果失败: %w", err)
	}
	if resp.Type == protocol.MsgTypeError {
		if rejection, err := protocol.ParseErrorMessage(resp.Payload); err == nil {
			return fmt.Errorf("服务端拒绝隧道申请: %s", rejection.Message)
		}
	}
	if resp.Type != protocol.MsgTypeTunnelsReady {
		return fmt.Errorf("未收到服务端隧道确认")
	}
	return nil
}

func (c *clientSession) performPAKEAuth(conn net.Conn) (string, bool, []byte, error) {
	spakeClient := spake2.NewClient([]byte(c.config.Client.SecretKey), spakeOptionsForClient(c.config.Client.ClientName))
	clientMsg, err := spakeClient.Start()
	if err != nil {
		return "", false, nil, fmt.Errorf("failed to start SPAKE2: %v", err)
	}

	authInit, err := protocol.NewAuthInit(c.config.Client.ClientName, "1.0.0", clientMsg)
	if err != nil {
		return "", false, nil, fmt.Errorf("failed to create auth init: %v", err)
	}
	if err := protocol.SendMessage(conn, authInit); err != nil {
		return "", false, nil, fmt.Errorf("failed to send auth init: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	msg, err := protocol.DecodeMessage(conn)
	if err != nil {
		return "", false, nil, fmt.Errorf("failed to receive auth exchange: %v", err)
	}
	if msg.Type != protocol.MsgTypeAuthExchange {
		return "", false, nil, fmt.Errorf("unexpected auth message type: %d", msg.Type)
	}
	exchange, err := protocol.ParseAuthExchange(msg.Payload)
	if err != nil {
		return "", false, nil, fmt.Errorf("failed to parse auth exchange: %v", err)
	}
	if !exchange.Success {
		return "", false, nil, fmt.Errorf("authentication failed: %s", exchange.Message)
	}

	clientConfirm, err := spakeClient.Finish(exchange.ServerMsg)
	if err != nil {
		return "", false, nil, fmt.Errorf("failed to finish SPAKE2: %v", err)
	}
	confirmMsg, err := protocol.NewAuthConfirm(clientConfirm)
	if err != nil {
		return "", false, nil, fmt.Errorf("failed to create auth confirm: %v", err)
	}
	if err := protocol.SendMessage(conn, confirmMsg); err != nil {
		return "", false, nil, fmt.Errorf("failed to send auth confirm: %v", err)
	}

	resultMsg, err := protocol.DecodeMessage(conn)
	if err != nil {
		return "", false, nil, fmt.Errorf("failed to receive auth result: %v", err)
	}
	if resultMsg.Type != protocol.MsgTypeAuthResult {
		return "", false, nil, fmt.Errorf("unexpected auth result type: %d", resultMsg.Type)
	}
	result, err := protocol.ParseAuthResult(resultMsg.Payload)
	if err != nil {
		return "", false, nil, fmt.Errorf("failed to parse auth result: %v", err)
	}
	if !result.Success {
		return "", false, nil, fmt.Errorf("authentication failed: %s", result.Message)
	}
	if err := spakeClient.Verify(result.ServerConfirm); err != nil {
		return "", false, nil, fmt.Errorf("authentication failed: %v", err)
	}
	sharedKey, err := spakeClient.SharedKey()
	if err != nil {
		return "", false, nil, fmt.Errorf("failed to derive shared key: %v", err)
	}

	conn.SetReadDeadline(time.Time{})
	return result.ClientID, result.EncryptionEnabled, sharedKey, nil
}

// heartbeatLoop 心跳循环
func (c *clientSession) heartbeatLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			c.sendHeartbeat()
		case <-c.session.CloseChan():
			return
		}
	}
}

// sendHeartbeat 发送心跳
func (c *clientSession) sendHeartbeat() {
	msg, err := protocol.NewHeartbeat(time.Now().Unix())
	if err != nil {
		return
	}
	protocol.SendMessage(c.controlStream, msg)
}

// handleSession 处理yamux会话，接受服务端发起的stream
func (c *clientSession) handleSession() {
	// 启动控制流处理协程
	go c.handleControlStream()

	// 接受服务端发起的数据流（每个外部连接一个stream）
	for {
		stream, err := c.session.Accept()
		if err != nil {
			if !c.session.IsClosed() {
				log.Printf("[Client] Failed to accept stream: %v", err)
			}
			return
		}

		// 为每个新stream启动处理协程
		go c.handleDataStream(stream)
	}
}

// handleControlStream 处理控制流消息（心跳确认、UDP数据等）
func (c *clientSession) handleControlStream() {
	defer c.session.Close() // 控制流失效时唤醒 Accept，触发重新注册。
	for {
		msg, err := protocol.DecodeMessage(c.controlStream)
		if err != nil {
			if !c.session.IsClosed() {
				log.Printf("[Client] Failed to read control message: %v", err)
			}
			return
		}

		switch msg.Type {
		case protocol.MsgTypeHeartbeatAck:
			// 心跳确认，忽略
		case protocol.MsgTypeError:
			c.handleError(msg)
		case protocol.MsgTypeUDPData:
			go c.handleUDPData(msg)
		default:
			log.Printf("[Client] Unknown control message type: %d", msg.Type)
		}
	}
}

// handleDataStream 处理单个数据流（对应一个外部TCP连接）
func (c *clientSession) handleDataStream(stream net.Conn) {
	defer stream.Close()

	// 首先读取连接信息
	msg, err := protocol.DecodeMessage(stream)
	if err != nil {
		log.Printf("[Client] Failed to read connection info: %v", err)
		return
	}

	if msg.Type != protocol.MsgTypeNewConnection {
		log.Printf("[Client] Expected new connection message, got type %d", msg.Type)
		return
	}

	nc, err := protocol.ParseNewConnection(msg.Payload)
	if err != nil {
		log.Printf("[Client] Failed to parse new connection: %v", err)
		return
	}

	// 自管模式只允许本地声明的 TCP 目标，不接受服务端临时改写 IP 或端口。
	if len(c.config.Tunnels) > 0 {
		matched := false
		for _, t := range c.config.Tunnels {
			if t.Protocol == "tcp" && t.Name == nc.TunnelName {
				nc.TargetIP, nc.ClientPort = t.TargetIP, t.ClientPort
				matched = true
				break
			}
		}
		if !matched {
			return
		}
	}
	log.Printf("[Client] New connection request: %s -> local port %d", nc.ConnID, nc.ClientPort)

	// 连接到本地服务（或局域网内其他设备）
	targetIP := nc.TargetIP
	if targetIP == "" {
		targetIP = "127.0.0.1"
	}
	localAddr := net.JoinHostPort(targetIP, strconv.Itoa(nc.ClientPort))
	localConn, err := net.DialTimeout("tcp", localAddr, 5*time.Second)
	if err != nil {
		errMsg := fmt.Sprintf("Failed to connect to local service %s: %v", localAddr, err)
		log.Printf("[Client] %s", errMsg)
		// 发送失败响应
		readyMsg, _ := protocol.NewConnReadyMessage(nc.ConnID, false, err.Error())
		protocol.SendMessage(stream, readyMsg)
		c.reportError("connection", errMsg)
		return
	}
	defer localConn.Close()

	// 发送连接就绪消息
	readyMsg, _ := protocol.NewConnReadyMessage(nc.ConnID, true, "")
	if err := protocol.SendMessage(stream, readyMsg); err != nil {
		log.Printf("[Client] Failed to send ready message: %v", err)
		return
	}

	log.Printf("[Client] Connection established: %s -> %s", nc.ConnID, localAddr)

	securedStream := stream
	if c.encryptionEnabled {
		wrapped, err := secure.WrapConn(stream, c.encryptionKey)
		if err != nil {
			log.Printf("[Client] Failed to enable encryption for %s: %v", nc.ConnID, err)
			return
		}
		securedStream = wrapped
	}

	// 双向数据转发（使用io.Copy，高效且不会阻塞其他连接）
	done := make(chan struct{}, 2)

	// 从stream读取数据，写入本地连接
	go func() {
		io.Copy(localConn, securedStream)
		// 关闭本地连接的写端，通知本地服务数据发送完毕
		if tcpConn, ok := localConn.(*net.TCPConn); ok {
			tcpConn.CloseWrite()
		}
		done <- struct{}{}
	}()

	// 从本地连接读取数据，写入stream
	go func() {
		io.Copy(securedStream, localConn)
		// 关闭stream的写端
		securedStream.Close()
		done <- struct{}{}
	}()

	// 等待任一方向完成
	<-done
	<-done
}

// handleError 处理错误消息
func (c *clientSession) handleError(msg *protocol.Message) {
	em, err := protocol.ParseErrorMessage(msg.Payload)
	if err != nil {
		return
	}
	log.Printf("[Client] Server error: [%d] %s", em.Code, em.Message)
}

// startNativeUDPTransport 启动原生UDP传输
func (c *clientSession) startNativeUDPTransport() error {
	// 解析服务端UDP地址
	serverUDPAddr := fmt.Sprintf("%s:%d", c.config.Client.ServerAddr, c.config.Client.ServerUDPPort)
	udpAddr, err := net.ResolveUDPAddr("udp", serverUDPAddr)
	if err != nil {
		return fmt.Errorf("failed to resolve server UDP address: %v", err)
	}

	// 创建本地UDP连接
	localAddr, err := net.ResolveUDPAddr("udp", ":0")
	if err != nil {
		return fmt.Errorf("failed to resolve local UDP address: %v", err)
	}

	conn, err := net.ListenUDP("udp", localAddr)
	if err != nil {
		return fmt.Errorf("failed to create UDP connection: %v", err)
	}

	// 设置UDP缓冲区大小，减少高流量时的丢包
	conn.SetReadBuffer(protocol.UDPReadBufferSize)
	conn.SetWriteBuffer(protocol.UDPWriteBufferSize)

	c.nativeUDPConn = conn
	c.serverUDPAddr = udpAddr

	log.Printf("[Client] Native UDP transport connected to %s (buffer: %dKB)", serverUDPAddr, protocol.UDPReadBufferSize/1024)

	// 首次注册先于处理控制流中的 UDP 数据，之后按会话定期保活。
	c.sendUDPRegisterPacket()
	go c.udpRegisterLoop()

	// 启动接收服务端UDP数据的goroutine
	go c.handleNativeUDPFromServer()

	return nil
}

// udpRegisterLoop 定期发送UDP注册包（NAT保活）
func (c *clientSession) udpRegisterLoop() {
	// 每30秒发送一次注册包，保持NAT穿透状态
	// 大多数NAT设备的UDP映射超时时间在30秒-2分钟之间
	ticker := time.NewTicker(protocol.UDPKeepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			c.sendUDPRegisterPacket()
		case <-c.session.CloseChan():
			return
		}
	}
}

// sendUDPRegisterPacket 发送UDP注册包
func (c *clientSession) sendUDPRegisterPacket() {
	registerPkt := protocol.EncodeNativeUDPRegisterPacket(c.config.Client.ClientName, c.udpAuthKey)
	_, err := c.nativeUDPConn.WriteToUDP(registerPkt, c.serverUDPAddr)
	if err != nil && !c.session.IsClosed() {
		log.Printf("[Client] Warning: Failed to send UDP register packet: %v", err)
	}
}

// handleNativeUDPFromServer 处理来自服务端的原生UDP数据
func (c *clientSession) handleNativeUDPFromServer() {
	buf := make([]byte, 65535)

	for !c.session.IsClosed() {
		c.nativeUDPConn.SetReadDeadline(time.Now().Add(60 * time.Second))
		n, _, err := c.nativeUDPConn.ReadFromUDP(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			if !c.session.IsClosed() {
				log.Printf("[Client] Native UDP read error: %v", err)
			}
			return
		}

		if n < 1 {
			continue
		}

		// 检查数据包类型
		pktType := buf[0]
		if pktType != protocol.NativeUDPTypeData {
			// 忽略非数据包
			continue
		}

		// 解析数据包（带类型前缀）
		pkt, err := protocol.DecodeNativeUDPDataPacket(buf[:n])
		if err != nil {
			log.Printf("[Client] Failed to decode native UDP packet: %v", err)
			continue
		}

		// 处理数据，转发到本地服务
		c.handleNativeUDPData(pkt)
	}
}

// handleNativeUDPData 处理原生UDP数据
func (c *clientSession) handleNativeUDPData(pkt *protocol.NativeUDPPacket) {
	// 获取或创建隧道的UDP连接管理器
	c.udpMu.RLock()
	connInfo, exists := c.udpConns[pkt.ServerPort]
	c.udpMu.RUnlock()

	if !exists {
		c.udpMu.Lock()
		// 双重检查
		connInfo, exists = c.udpConns[pkt.ServerPort]
		if !exists {
			// 查找对应的隧道配置
			var tunnel *protocol.Tunnel
			for i := range c.tunnels {
				if c.tunnels[i].Protocol == "udp" && c.tunnels[i].ServerPort == pkt.ServerPort && c.tunnels[i].ClientPort == pkt.ClientPort {
					tunnel = &c.tunnels[i]
					break
				}
			}
			if tunnel == nil {
				c.udpMu.Unlock()
				log.Printf("[Client] Tunnel not found for client port: %d", pkt.ClientPort)
				return
			}

			targetIP := tunnel.TargetIP
			if targetIP == "" {
				targetIP = "127.0.0.1"
			}

			connInfo = &UDPConnInfo{
				TunnelName: tunnel.Name,
				ClientPort: pkt.ClientPort,
				ServerPort: pkt.ServerPort,
				UDPMode:    protocol.GetUDPMode(tunnel.UDPMode),
				TargetIP:   targetIP,
				sessions:   make(map[string]*UDPSession),
			}
			c.udpConns[pkt.ServerPort] = connInfo
			log.Printf("[Client] Created UDP tunnel manager for port %d (native mode)", pkt.ClientPort)

			// 启动会话清理协程
			go c.cleanupUDPSessions(connInfo)
		}
		c.udpMu.Unlock()
	}

	data := pkt.Data
	if c.encryptionEnabled {
		plain, err := secure.DecryptBytes(pkt.Data, c.encryptionKey)
		if err != nil {
			log.Printf("[Client] Failed to decrypt native UDP payload: %v", err)
			return
		}
		data = plain
	}

	// 获取或创建此远程地址对应的会话
	session := c.getOrCreateUDPSession(connInfo, pkt.RemoteAddr)
	if session == nil {
		return
	}

	// 发送数据到本地UDP服务
	_, err := session.Conn.Write(data)
	if err != nil {
		log.Printf("[Client] Failed to write native UDP data to local service: %v", err)
	}
}

// getOrCreateUDPSession 获取或创建UDP会话
func (c *clientSession) getOrCreateUDPSession(connInfo *UDPConnInfo, remoteAddr string) *UDPSession {
	connInfo.mu.RLock()
	session, exists := connInfo.sessions[remoteAddr]
	connInfo.mu.RUnlock()

	if exists {
		// 更新最后活跃时间
		connInfo.mu.Lock()
		session.LastActive = time.Now()
		connInfo.mu.Unlock()
		return session
	}

	connInfo.mu.Lock()
	defer connInfo.mu.Unlock()
	if c.session.IsClosed() {
		return nil
	}

	// 双重检查
	session, exists = connInfo.sessions[remoteAddr]
	if exists {
		session.LastActive = time.Now()
		return session
	}

	// 为此远程地址创建新的本地UDP连接
	localAddr := net.JoinHostPort(connInfo.TargetIP, strconv.Itoa(connInfo.ClientPort))
	udpAddr, err := net.ResolveUDPAddr("udp", localAddr)
	if err != nil {
		log.Printf("[Client] Failed to resolve UDP address %s: %v", localAddr, err)
		return nil
	}

	localConn, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		log.Printf("[Client] Failed to connect to local UDP service %s: %v", localAddr, err)
		return nil
	}

	session = &UDPSession{
		Conn:       localConn,
		RemoteAddr: remoteAddr,
		LastActive: time.Now(),
	}
	connInfo.sessions[remoteAddr] = session
	log.Printf("[Client] Created UDP session for remote %s -> local port %d", remoteAddr, connInfo.ClientPort)

	// 启动此会话的响应转发
	go c.forwardUDPSessionResponse(connInfo, session)

	return session
}

// forwardUDPSessionResponse 转发单个UDP会话的响应
func (c *clientSession) forwardUDPSessionResponse(connInfo *UDPConnInfo, session *UDPSession) {
	buf := make([]byte, 65535)

	for !c.session.IsClosed() {
		session.Conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		n, err := session.Conn.Read(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				// 检查会话是否仍然有效
				connInfo.mu.RLock()
				_, exists := connInfo.sessions[session.RemoteAddr]
				connInfo.mu.RUnlock()
				if !exists {
					return // 会话已被清理
				}
				continue
			}
			if !errors.Is(err, net.ErrClosed) {
				log.Printf("[Client] UDP session read error for %s: %v", session.RemoteAddr, err)
			}
			return
		}

		// 更新最后活跃时间
		connInfo.mu.Lock()
		session.LastActive = time.Now()
		connInfo.mu.Unlock()

		// 发送响应给服务端
		c.sendUDPResponse(connInfo, session.RemoteAddr, buf[:n])
	}
}

// sendUDPResponse 发送UDP响应到服务端
func (c *clientSession) sendUDPResponse(connInfo *UDPConnInfo, remoteAddr string, data []byte) {
	payload := data
	if c.encryptionEnabled {
		encrypted, err := secure.EncryptBytes(data, c.encryptionKey)
		if err != nil {
			log.Printf("[Client] Failed to encrypt UDP payload: %v", err)
			return
		}
		payload = encrypted
	}

	// 根据UDP模式选择发送方式
	pktData := protocol.EncodeNativeUDPDataPacket(
		connInfo.ServerPort,
		connInfo.ClientPort,
		remoteAddr,
		payload,
	)
	useNativeUDP := connInfo.UDPMode == protocol.UDPModeNative && c.nativeUDPConn != nil && c.serverUDPAddr != nil
	// 如果数据包超过安全MTU大小，自动回退到TCP传输
	if useNativeUDP && len(pktData) > protocol.UDPSafeMTU {
		useNativeUDP = false
	}

	if useNativeUDP {
		// 原生UDP传输
		_, err := c.nativeUDPConn.WriteToUDP(pktData, c.serverUDPAddr)
		if err != nil {
			useNativeUDP = false
		}
	}

	if !useNativeUDP {
		// TCP封装传输（备用方法或MTU超限回退）：通过控制流发送
		msg, err := protocol.NewUDPDataMessage(connInfo.TunnelName, connInfo.ClientPort, remoteAddr, payload)
		if err != nil {
			log.Printf("[Client] Failed to create UDP response message: %v", err)
			return
		}

		if err := protocol.SendMessage(c.controlStream, msg); err != nil {
			log.Printf("[Client] Failed to send UDP response to server: %v", err)
		}
	}
}

// cleanupUDPSessions 定期清理过期的UDP会话
func (c *clientSession) cleanupUDPSessions(connInfo *UDPConnInfo) {
	ticker := time.NewTicker(protocol.UDPCleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			now := time.Now()
			connInfo.mu.Lock()
			for addr, session := range connInfo.sessions {
				if now.Sub(session.LastActive) > protocol.UDPRemoteAddrExpiry {
					session.Conn.Close()
					delete(connInfo.sessions, addr)
					log.Printf("[Client] Cleaned up expired UDP session for %s", addr)
				}
			}
			connInfo.mu.Unlock()
		case <-c.session.CloseChan():
			return
		}
	}
}

// handleUDPData 处理服务端发来的UDP数据（TCP封装模式，备用方法）
func (c *clientSession) handleUDPData(msg *protocol.Message) {
	udm, err := protocol.ParseUDPDataMessage(msg.Payload)
	if err != nil {
		log.Printf("[Client] Failed to parse UDP data message: %v", err)
		return
	}

	data := udm.Data
	if c.encryptionEnabled {
		plain, err := secure.DecryptBytes(udm.Data, c.encryptionKey)
		if err != nil {
			log.Printf("[Client] Failed to decrypt UDP payload: %v", err)
			return
		}
		data = plain
	}

	// 以服务端端口区分同一本地端口、不同目标 IP 的映射。
	var tunnel *protocol.Tunnel
	for i := range c.tunnels {
		t := &c.tunnels[i]
		if t.Protocol == "udp" && t.Name == udm.TunnelName && t.ClientPort == udm.ClientPort {
			tunnel = t
			break
		}
	}
	if tunnel == nil {
		return
	}
	c.udpMu.RLock()
	connInfo, exists := c.udpConns[tunnel.ServerPort]
	c.udpMu.RUnlock()

	if !exists {
		c.udpMu.Lock()
		// 双重检查
		connInfo, exists = c.udpConns[tunnel.ServerPort]
		if !exists {
			targetIP := tunnel.TargetIP
			if targetIP == "" {
				targetIP = "127.0.0.1"
			}

			connInfo = &UDPConnInfo{
				TunnelName: udm.TunnelName,
				ClientPort: udm.ClientPort,
				ServerPort: tunnel.ServerPort,
				UDPMode:    protocol.GetUDPMode(tunnel.UDPMode),
				TargetIP:   targetIP,
				sessions:   make(map[string]*UDPSession),
			}
			c.udpConns[tunnel.ServerPort] = connInfo
			log.Printf("[Client] Created UDP tunnel manager for port %d (TCP fallback mode)", udm.ClientPort)

			// 启动会话清理协程
			go c.cleanupUDPSessions(connInfo)
		}
		c.udpMu.Unlock()
	}

	// 获取或创建此远程地址对应的会话
	session := c.getOrCreateUDPSession(connInfo, udm.RemoteAddr)
	if session == nil {
		return
	}

	// 发送数据到本地UDP服务
	_, err = session.Conn.Write(data)
	if err != nil {
		log.Printf("[Client] Failed to write UDP data to local service: %v", err)
	}
}

// cleanup 清理资源
func (c *clientSession) cleanup() {
	c.closeOnce.Do(func() {
		c.session.Close()
		if c.nativeUDPConn != nil {
			c.nativeUDPConn.Close()
		}
		c.udpMu.Lock()
		defer c.udpMu.Unlock()
		for _, info := range c.udpConns {
			info.mu.Lock()
			for _, session := range info.sessions {
				session.Conn.Close()
			}
			clear(info.sessions)
			info.mu.Unlock()
		}
	})
}

func (c *Client) current() *clientSession {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.active
}

// Stop 停止客户端
func (c *Client) Stop() {
	c.cancel()
	if s := c.current(); s != nil {
		s.cleanup()
	}
}

// IsConnected 是否已连接
func (c *Client) IsConnected() bool {
	s := c.current()
	return s != nil && !s.session.IsClosed()
}

// GetTunnels 获取隧道配置
func (c *Client) GetTunnels() []protocol.Tunnel {
	if s := c.current(); s != nil {
		return append([]protocol.Tunnel(nil), s.tunnels...)
	}
	return nil
}

// GetClientID 获取客户端ID
func (c *Client) GetClientID() string {
	if s := c.current(); s != nil {
		return s.clientID
	}
	return ""
}

// ReportError 上报错误到服务端
func (c *Client) ReportError(errorType, message string) {
	if s := c.current(); s != nil {
		s.reportError(errorType, message)
	}
}

func (c *clientSession) reportError(errorType, message string) {
	msg, err := protocol.NewClientErrorReport(
		c.config.Client.ClientName,
		errorType,
		message,
		time.Now().Unix(),
	)
	if err != nil {
		log.Printf("[Client] Failed to create error report: %v", err)
		return
	}
	protocol.SendMessage(c.controlStream, msg)
}
