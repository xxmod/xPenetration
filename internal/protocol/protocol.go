package protocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"time"
)

// 消息类型定义
const (
	MsgTypeAuth           uint8 = 1  // 认证请求
	MsgTypeAuthResp       uint8 = 2  // 认证响应
	MsgTypeTunnelConfig   uint8 = 3  // 隧道配置下发
	MsgTypeNewConnection  uint8 = 4  // 新连接通知
	MsgTypeData           uint8 = 5  // 数据传输
	MsgTypeHeartbeat      uint8 = 6  // 心跳
	MsgTypeHeartbeatAck   uint8 = 7  // 心跳确认
	MsgTypeDisconnect     uint8 = 8  // 断开连接
	MsgTypeError          uint8 = 9  // 错误消息
	MsgTypeConnReady      uint8 = 10 // 连接就绪
	MsgTypeUDPData        uint8 = 11 // UDP数据传输（通过TCP隧道，备用方法）
	MsgTypeClientError    uint8 = 12 // 客户端错误上报
	MsgTypeAuthInit       uint8 = 13 // SPAKE2 认证初始化
	MsgTypeAuthExchange   uint8 = 14 // SPAKE2 认证交换
	MsgTypeAuthConfirm    uint8 = 15 // SPAKE2 认证确认
	MsgTypeAuthResult     uint8 = 16 // SPAKE2 认证结果
	MsgTypeRequestTunnels uint8 = 17 // 自管模式：在加密控制流中提交 TunnelConfig
	MsgTypeTunnelsReady   uint8 = 18 // 所有申请端口均已绑定
)

// UDP模式常量
const (
	UDPModeNative = "native" // 原生UDP传输（默认）
	UDPModeTCP    = "tcp"    // 通过TCP隧道传输UDP（备用方法）
)

// UDP MTU常量
// 考虑到IP头(20-60字节)和UDP头(8字节)，安全的MTU值设为1400
// 当UDP数据包超过此大小时，自动回退到TCP传输
const (
	UDPSafeMTU = 1400 // 安全的UDP MTU大小
)

// UDP缓冲区常量
const (
	UDPReadBufferSize  = 4 * 1024 * 1024 // UDP接收缓冲区大小 4MB
	UDPWriteBufferSize = 4 * 1024 * 1024 // UDP发送缓冲区大小 4MB
)

// UDP NAT保活常量
const (
	UDPKeepaliveInterval = 30 * time.Second // UDP NAT保活间隔（30秒）
	UDPRemoteAddrExpiry  = 1 * time.Minute  // UDP远程地址过期时间（1分钟）
	UDPCleanupInterval   = 1 * time.Minute  // UDP地址清理间隔（1分钟）
)

// 原生UDP数据包类型
const (
	NativeUDPTypeRegister uint8 = 0 // 注册包（客户端发送给服务端，告知UDP地址）
	NativeUDPTypeData     uint8 = 1 // 数据包
)

// GetUDPMode 获取UDP模式，默认为native
func GetUDPMode(mode string) string {
	if mode == UDPModeTCP {
		return UDPModeTCP
	}
	return UDPModeNative
}

// Message 通用消息结构
type Message struct {
	Type    uint8  `json:"type"`
	Payload []byte `json:"payload"`
}

// AuthRequest 认证请求
type AuthRequest struct {
	SecretKey  string `json:"secret_key"`
	ClientName string `json:"client_name"`
	Version    string `json:"version"`
}

// AuthInit SPAKE2 认证初始化
type AuthInit struct {
	ClientName string `json:"client_name"`
	Version    string `json:"version"`
	ClientMsg  []byte `json:"client_msg"`
}

// AuthExchange SPAKE2 认证交换
type AuthExchange struct {
	Success   bool   `json:"success"`
	Message   string `json:"message"`
	ServerMsg []byte `json:"server_msg,omitempty"`
}

// AuthConfirm SPAKE2 认证确认
type AuthConfirm struct {
	ClientConfirm []byte `json:"client_confirm"`
}

// AuthResult SPAKE2 认证结果
type AuthResult struct {
	Success           bool   `json:"success"`
	Message           string `json:"message"`
	ClientID          string `json:"client_id"`
	EncryptionEnabled bool   `json:"encryption_enabled,omitempty"`
	ServerConfirm     []byte `json:"server_confirm,omitempty"`
}

// AuthResponse 认证响应
type AuthResponse struct {
	Success  bool   `json:"success"`
	Message  string `json:"message"`
	ClientID string `json:"client_id"`
	// EncryptionEnabled indicates whether payload encryption is enabled for this session.
	EncryptionEnabled bool `json:"encryption_enabled,omitempty"`
}

// TunnelConfig 隧道配置
type TunnelConfig struct {
	Tunnels []Tunnel `json:"tunnels"`
}

// Tunnel 单个隧道配置
type Tunnel struct {
	Name       string `json:"name" yaml:"name"`
	ClientPort int    `json:"client_port" yaml:"client_port"` // 客户端本地端口
	ServerPort int    `json:"server_port" yaml:"server_port"` // 服务端暴露端口
	Protocol   string `json:"protocol" yaml:"protocol"`       // tcp/udp
	UDPMode    string `json:"udp_mode" yaml:"udp_mode"`       // UDP隧道模式: native(原生UDP) 或 tcp(TCP封装,备用)
	TargetIP   string `json:"target_ip" yaml:"target_ip"`     // 目标IP地址，默认为127.0.0.1（本机），可设置为局域网内其他设备IP
	EnableTLS  bool   `json:"enable_tls" yaml:"enable_tls"`   // 是否启用TLS（用于TCP隧道，使用Web面板的证书）
}

// NewConnection 新连接通知
type NewConnection struct {
	ConnID     string `json:"conn_id"`
	TunnelName string `json:"tunnel_name"`
	ClientPort int    `json:"client_port"`
	RemoteAddr string `json:"remote_addr"`
	TargetIP   string `json:"target_ip"` // 目标IP地址
}

// ConnReady 连接就绪通知
type ConnReady struct {
	ConnID  string `json:"conn_id"`
	Success bool   `json:"success"`
	Message string `json:"message"`
}

// DataMessage 数据消息
type DataMessage struct {
	ConnID string `json:"conn_id"`
	Data   []byte `json:"data"`
}

// DisconnectMessage 断开连接消息
type DisconnectMessage struct {
	ConnID string `json:"conn_id"`
	Reason string `json:"reason"`
}

// ErrorMessage 错误消息
type ErrorMessage struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Heartbeat 心跳消息
type Heartbeat struct {
	Timestamp int64 `json:"timestamp"`
}

// ClientErrorReport 客户端错误上报消息
type ClientErrorReport struct {
	ClientName string `json:"client_name"` // 客户端名称
	ErrorType  string `json:"error_type"`  // 错误类型
	Message    string `json:"message"`     // 错误消息
	Timestamp  int64  `json:"timestamp"`   // 时间戳
}

// UDPDataMessage UDP数据消息（通过TCP隧道传输）
type UDPDataMessage struct {
	TunnelName string `json:"tunnel_name"` // 隧道名称
	ClientPort int    `json:"client_port"` // 客户端本地端口
	RemoteAddr string `json:"remote_addr"` // 远程地址（用于响应）
	Data       []byte `json:"data"`        // UDP数据
}

// EncodeUDPDataMessage 二进制编码UDP数据消息（高性能）
// 格式: [1字节隧道名长度][隧道名][2字节端口][1字节地址长度][地址][数据]
func EncodeUDPDataMessage(tunnelName string, clientPort int, remoteAddr string, data []byte) []byte {
	tunnelNameBytes := []byte(tunnelName)
	remoteAddrBytes := []byte(remoteAddr)

	totalLen := 1 + len(tunnelNameBytes) + 2 + 1 + len(remoteAddrBytes) + len(data)
	buf := make([]byte, totalLen)

	offset := 0
	buf[offset] = byte(len(tunnelNameBytes))
	offset++
	copy(buf[offset:], tunnelNameBytes)
	offset += len(tunnelNameBytes)
	binary.BigEndian.PutUint16(buf[offset:], uint16(clientPort))
	offset += 2
	buf[offset] = byte(len(remoteAddrBytes))
	offset++
	copy(buf[offset:], remoteAddrBytes)
	offset += len(remoteAddrBytes)
	copy(buf[offset:], data)

	return buf
}

// DecodeUDPDataMessageBinary 二进制解码UDP数据消息（高性能）
func DecodeUDPDataMessageBinary(payload []byte) (*UDPDataMessage, error) {
	if len(payload) < 4 {
		return nil, fmt.Errorf("payload too short")
	}

	offset := 0
	tunnelNameLen := int(payload[offset])
	offset++

	if len(payload) < offset+tunnelNameLen+3 {
		return nil, fmt.Errorf("payload too short for tunnel name")
	}
	tunnelName := string(payload[offset : offset+tunnelNameLen])
	offset += tunnelNameLen

	clientPort := int(binary.BigEndian.Uint16(payload[offset:]))
	offset += 2

	remoteAddrLen := int(payload[offset])
	offset++

	if len(payload) < offset+remoteAddrLen {
		return nil, fmt.Errorf("payload too short for remote addr")
	}
	remoteAddr := string(payload[offset : offset+remoteAddrLen])
	offset += remoteAddrLen

	data := payload[offset:]

	return &UDPDataMessage{
		TunnelName: tunnelName,
		ClientPort: clientPort,
		RemoteAddr: remoteAddr,
		Data:       data,
	}, nil
}

// EncodeMessage 编码消息
func EncodeMessage(msg *Message) ([]byte, error) {
	// 消息格式: [1字节类型][4字节长度][payload]
	payloadLen := len(msg.Payload)
	buf := make([]byte, 5+payloadLen)
	buf[0] = msg.Type
	binary.BigEndian.PutUint32(buf[1:5], uint32(payloadLen))
	copy(buf[5:], msg.Payload)
	return buf, nil
}

// DecodeMessage 解码消息
func DecodeMessage(conn net.Conn) (*Message, error) {
	// 读取消息头
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}

	msgType := header[0]
	payloadLen := binary.BigEndian.Uint32(header[1:5])

	// 限制最大消息大小为10MB
	if payloadLen > 10*1024*1024 {
		return nil, fmt.Errorf("message too large: %d bytes", payloadLen)
	}

	// 读取payload
	payload := make([]byte, payloadLen)
	if payloadLen > 0 {
		if _, err := io.ReadFull(conn, payload); err != nil {
			return nil, err
		}
	}

	return &Message{
		Type:    msgType,
		Payload: payload,
	}, nil
}

// SendMessage 发送消息
func SendMessage(conn net.Conn, msg *Message) error {
	data, err := EncodeMessage(msg)
	if err != nil {
		return err
	}
	// 设置写超时，避免长时间阻塞其他连接
	conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err = conn.Write(data)
	// 清除写超时
	conn.SetWriteDeadline(time.Time{})
	return err
}

// NewAuthRequest 创建认证请求消息
func NewAuthRequest(secretKey, clientName string) (*Message, error) {
	req := AuthRequest{
		SecretKey:  secretKey,
		ClientName: clientName,
		Version:    "1.0.0",
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	return &Message{
		Type:    MsgTypeAuth,
		Payload: payload,
	}, nil
}

// NewAuthInit 创建SPAKE2认证初始化消息
func NewAuthInit(clientName, version string, clientMsg []byte) (*Message, error) {
	req := AuthInit{
		ClientName: clientName,
		Version:    version,
		ClientMsg:  clientMsg,
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	return &Message{
		Type:    MsgTypeAuthInit,
		Payload: payload,
	}, nil
}

// NewAuthExchange 创建SPAKE2认证交换消息
func NewAuthExchange(success bool, message string, serverMsg []byte) (*Message, error) {
	resp := AuthExchange{
		Success:   success,
		Message:   message,
		ServerMsg: serverMsg,
	}
	payload, err := json.Marshal(resp)
	if err != nil {
		return nil, err
	}
	return &Message{
		Type:    MsgTypeAuthExchange,
		Payload: payload,
	}, nil
}

// NewAuthConfirm 创建SPAKE2认证确认消息
func NewAuthConfirm(clientConfirm []byte) (*Message, error) {
	confirm := AuthConfirm{ClientConfirm: clientConfirm}
	payload, err := json.Marshal(confirm)
	if err != nil {
		return nil, err
	}
	return &Message{
		Type:    MsgTypeAuthConfirm,
		Payload: payload,
	}, nil
}

// NewAuthResult 创建SPAKE2认证结果消息
func NewAuthResult(success bool, message, clientID string, encryptionEnabled bool, serverConfirm []byte) (*Message, error) {
	resp := AuthResult{
		Success:           success,
		Message:           message,
		ClientID:          clientID,
		EncryptionEnabled: encryptionEnabled,
		ServerConfirm:     serverConfirm,
	}
	payload, err := json.Marshal(resp)
	if err != nil {
		return nil, err
	}
	return &Message{
		Type:    MsgTypeAuthResult,
		Payload: payload,
	}, nil
}

// NewAuthResponse 创建认证响应消息
func NewAuthResponse(success bool, message, clientID string, encryptionEnabled bool) (*Message, error) {
	resp := AuthResponse{
		Success:           success,
		Message:           message,
		ClientID:          clientID,
		EncryptionEnabled: encryptionEnabled,
	}
	payload, err := json.Marshal(resp)
	if err != nil {
		return nil, err
	}
	return &Message{
		Type:    MsgTypeAuthResp,
		Payload: payload,
	}, nil
}

// NewTunnelConfig 创建隧道配置消息
func NewTunnelConfig(tunnels []Tunnel) (*Message, error) {
	config := TunnelConfig{
		Tunnels: tunnels,
	}
	payload, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	return &Message{
		Type:    MsgTypeTunnelConfig,
		Payload: payload,
	}, nil
}

// NewConnectionMessage 创建新连接通知消息
func NewConnectionMessage(connID, tunnelName string, clientPort int, remoteAddr string, targetIP string) (*Message, error) {
	nc := NewConnection{
		ConnID:     connID,
		TunnelName: tunnelName,
		ClientPort: clientPort,
		RemoteAddr: remoteAddr,
		TargetIP:   targetIP,
	}
	payload, err := json.Marshal(nc)
	if err != nil {
		return nil, err
	}
	return &Message{
		Type:    MsgTypeNewConnection,
		Payload: payload,
	}, nil
}

// NewConnReadyMessage 创建连接就绪消息
func NewConnReadyMessage(connID string, success bool, message string) (*Message, error) {
	cr := ConnReady{
		ConnID:  connID,
		Success: success,
		Message: message,
	}
	payload, err := json.Marshal(cr)
	if err != nil {
		return nil, err
	}
	return &Message{
		Type:    MsgTypeConnReady,
		Payload: payload,
	}, nil
}

// NewDataMessage 创建数据传输消息
func NewDataMessage(connID string, data []byte) (*Message, error) {
	dm := DataMessage{
		ConnID: connID,
		Data:   data,
	}
	payload, err := json.Marshal(dm)
	if err != nil {
		return nil, err
	}
	return &Message{
		Type:    MsgTypeData,
		Payload: payload,
	}, nil
}

// NewDisconnectMessage 创建断开连接消息
func NewDisconnectMessage(connID, reason string) (*Message, error) {
	dm := DisconnectMessage{
		ConnID: connID,
		Reason: reason,
	}
	payload, err := json.Marshal(dm)
	if err != nil {
		return nil, err
	}
	return &Message{
		Type:    MsgTypeDisconnect,
		Payload: payload,
	}, nil
}

// NewHeartbeat 创建心跳消息
func NewHeartbeat(timestamp int64) (*Message, error) {
	hb := Heartbeat{
		Timestamp: timestamp,
	}
	payload, err := json.Marshal(hb)
	if err != nil {
		return nil, err
	}
	return &Message{
		Type:    MsgTypeHeartbeat,
		Payload: payload,
	}, nil
}

// NewHeartbeatAck 创建心跳确认消息
func NewHeartbeatAck(timestamp int64) (*Message, error) {
	hb := Heartbeat{
		Timestamp: timestamp,
	}
	payload, err := json.Marshal(hb)
	if err != nil {
		return nil, err
	}
	return &Message{
		Type:    MsgTypeHeartbeatAck,
		Payload: payload,
	}, nil
}

// NewErrorMessage 创建错误消息
func NewErrorMessage(code int, message string) (*Message, error) {
	em := ErrorMessage{
		Code:    code,
		Message: message,
	}
	payload, err := json.Marshal(em)
	if err != nil {
		return nil, err
	}
	return &Message{
		Type:    MsgTypeError,
		Payload: payload,
	}, nil
}

// ParseAuthRequest 解析认证请求
func ParseAuthRequest(payload []byte) (*AuthRequest, error) {
	var req AuthRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return nil, err
	}
	return &req, nil
}

// ParseAuthInit 解析SPAKE2认证初始化
func ParseAuthInit(payload []byte) (*AuthInit, error) {
	var req AuthInit
	if err := json.Unmarshal(payload, &req); err != nil {
		return nil, err
	}
	return &req, nil
}

// ParseAuthExchange 解析SPAKE2认证交换消息
func ParseAuthExchange(payload []byte) (*AuthExchange, error) {
	var resp AuthExchange
	if err := json.Unmarshal(payload, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ParseAuthConfirm 解析SPAKE2认证确认消息
func ParseAuthConfirm(payload []byte) (*AuthConfirm, error) {
	var confirm AuthConfirm
	if err := json.Unmarshal(payload, &confirm); err != nil {
		return nil, err
	}
	return &confirm, nil
}

// ParseAuthResult 解析SPAKE2认证结果
func ParseAuthResult(payload []byte) (*AuthResult, error) {
	var resp AuthResult
	if err := json.Unmarshal(payload, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ParseAuthResponse 解析认证响应
func ParseAuthResponse(payload []byte) (*AuthResponse, error) {
	var resp AuthResponse
	if err := json.Unmarshal(payload, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ParseTunnelConfig 解析隧道配置
func ParseTunnelConfig(payload []byte) (*TunnelConfig, error) {
	var config TunnelConfig
	if err := json.Unmarshal(payload, &config); err != nil {
		return nil, err
	}
	return &config, nil
}

// ParseNewConnection 解析新连接通知
func ParseNewConnection(payload []byte) (*NewConnection, error) {
	var nc NewConnection
	if err := json.Unmarshal(payload, &nc); err != nil {
		return nil, err
	}
	return &nc, nil
}

// ParseConnReady 解析连接就绪消息
func ParseConnReady(payload []byte) (*ConnReady, error) {
	var cr ConnReady
	if err := json.Unmarshal(payload, &cr); err != nil {
		return nil, err
	}
	return &cr, nil
}

// ParseDataMessage 解析数据消息
func ParseDataMessage(payload []byte) (*DataMessage, error) {
	var dm DataMessage
	if err := json.Unmarshal(payload, &dm); err != nil {
		return nil, err
	}
	return &dm, nil
}

// ParseDisconnectMessage 解析断开连接消息
func ParseDisconnectMessage(payload []byte) (*DisconnectMessage, error) {
	var dm DisconnectMessage
	if err := json.Unmarshal(payload, &dm); err != nil {
		return nil, err
	}
	return &dm, nil
}

// ParseHeartbeat 解析心跳消息
func ParseHeartbeat(payload []byte) (*Heartbeat, error) {
	var hb Heartbeat
	if err := json.Unmarshal(payload, &hb); err != nil {
		return nil, err
	}
	return &hb, nil
}

// ParseErrorMessage 解析错误消息
func ParseErrorMessage(payload []byte) (*ErrorMessage, error) {
	var em ErrorMessage
	if err := json.Unmarshal(payload, &em); err != nil {
		return nil, err
	}
	return &em, nil
}

// NewClientErrorReport 创建客户端错误上报消息
func NewClientErrorReport(clientName, errorType, message string, timestamp int64) (*Message, error) {
	cer := ClientErrorReport{
		ClientName: clientName,
		ErrorType:  errorType,
		Message:    message,
		Timestamp:  timestamp,
	}
	payload, err := json.Marshal(cer)
	if err != nil {
		return nil, err
	}
	return &Message{
		Type:    MsgTypeClientError,
		Payload: payload,
	}, nil
}

// ParseClientErrorReport 解析客户端错误上报消息
func ParseClientErrorReport(payload []byte) (*ClientErrorReport, error) {
	var cer ClientErrorReport
	if err := json.Unmarshal(payload, &cer); err != nil {
		return nil, err
	}
	return &cer, nil
}

// NewUDPDataMessage 创建UDP数据消息（使用二进制编码提高性能）
func NewUDPDataMessage(tunnelName string, clientPort int, remoteAddr string, data []byte) (*Message, error) {
	payload := EncodeUDPDataMessage(tunnelName, clientPort, remoteAddr, data)
	return &Message{
		Type:    MsgTypeUDPData,
		Payload: payload,
	}, nil
}

// ParseUDPDataMessage 解析UDP数据消息（使用二进制解码提高性能）
func ParseUDPDataMessage(payload []byte) (*UDPDataMessage, error) {
	return DecodeUDPDataMessageBinary(payload)
}

// NativeUDPPacket 原生UDP数据包结构（用于服务端-客户端之间的直接UDP传输）
// 格式: [2字节服务端口][2字节客户端口][1字节地址长度][远程地址][数据]
type NativeUDPPacket struct {
	ServerPort int    // 服务端暴露的端口
	ClientPort int    // 客户端本地端口
	RemoteAddr string // 外部客户端远程地址（用于响应）
	Data       []byte // 实际数据
}

// EncodeNativeUDPPacket 编码原生UDP数据包
func EncodeNativeUDPPacket(serverPort, clientPort int, remoteAddr string, data []byte) []byte {
	remoteAddrBytes := []byte(remoteAddr)
	addrLen := len(remoteAddrBytes)
	if addrLen > 255 {
		addrLen = 255
		remoteAddrBytes = remoteAddrBytes[:255]
	}

	totalLen := 2 + 2 + 1 + addrLen + len(data)
	buf := make([]byte, totalLen)

	offset := 0
	binary.BigEndian.PutUint16(buf[offset:], uint16(serverPort))
	offset += 2
	binary.BigEndian.PutUint16(buf[offset:], uint16(clientPort))
	offset += 2
	buf[offset] = byte(addrLen)
	offset++
	copy(buf[offset:], remoteAddrBytes)
	offset += addrLen
	copy(buf[offset:], data)

	return buf
}

// DecodeNativeUDPPacket 解码原生UDP数据包
func DecodeNativeUDPPacket(data []byte) (*NativeUDPPacket, error) {
	if len(data) < 5 {
		return nil, fmt.Errorf("packet too short: %d bytes", len(data))
	}

	offset := 0
	serverPort := int(binary.BigEndian.Uint16(data[offset:]))
	offset += 2
	clientPort := int(binary.BigEndian.Uint16(data[offset:]))
	offset += 2
	addrLen := int(data[offset])
	offset++

	if len(data) < offset+addrLen {
		return nil, fmt.Errorf("packet too short for address: need %d, have %d", offset+addrLen, len(data))
	}
	remoteAddr := string(data[offset : offset+addrLen])
	offset += addrLen

	return &NativeUDPPacket{
		ServerPort: serverPort,
		ClientPort: clientPort,
		RemoteAddr: remoteAddr,
		Data:       data[offset:],
	}, nil
}

// UDPRegisterMaxClockSkew 允许的最大时钟偏差（防重放）
const UDPRegisterMaxClockSkew = 60 * time.Second

// NativeUDPRegisterPacket 原生UDP注册包结构
// 格式: [1字节类型=0][8字节时间戳][1字节客户端名长度][客户端名][32字节HMAC-SHA256]
type NativeUDPRegisterPacket struct {
	ClientName string
	Timestamp  int64
}

// EncodeNativeUDPRegisterPacket 编码带HMAC签名的UDP注册包
// udpAuthKey 为TCP认证阶段协商的密钥，用于HMAC-SHA256签名
func EncodeNativeUDPRegisterPacket(clientName string, udpAuthKey []byte) []byte {
	nameBytes := []byte(clientName)
	nameLen := len(nameBytes)
	if nameLen > 255 {
		nameLen = 255
		nameBytes = nameBytes[:255]
	}

	// 格式: [1B type][8B timestamp][1B nameLen][name][32B HMAC]
	hmacSize := sha256.Size // 32 bytes
	buf := make([]byte, 1+8+1+nameLen+hmacSize)
	buf[0] = NativeUDPTypeRegister
	timestamp := time.Now().Unix()
	binary.BigEndian.PutUint64(buf[1:9], uint64(timestamp))
	buf[9] = byte(nameLen)
	copy(buf[10:], nameBytes)

	// 对 [type][timestamp][nameLen][name] 计算HMAC-SHA256
	signed := buf[:10+nameLen]
	mac := hmac.New(sha256.New, udpAuthKey)
	mac.Write(signed)
	copy(buf[10+nameLen:], mac.Sum(nil))

	return buf
}

// DecodeNativeUDPRegisterPacket 解码UDP注册包（不验证HMAC，仅解析字段）
func DecodeNativeUDPRegisterPacket(data []byte) (*NativeUDPRegisterPacket, error) {
	hmacSize := sha256.Size
	// 最小长度: 1(type) + 8(ts) + 1(nameLen) + 0(name) + 32(hmac) = 42
	if len(data) < 1+8+1+hmacSize {
		return nil, fmt.Errorf("register packet too short: %d bytes", len(data))
	}

	if data[0] != NativeUDPTypeRegister {
		return nil, fmt.Errorf("not a register packet: type=%d", data[0])
	}

	timestamp := int64(binary.BigEndian.Uint64(data[1:9]))
	nameLen := int(data[9])
	if len(data) < 10+nameLen+hmacSize {
		return nil, fmt.Errorf("register packet too short for name+hmac: need %d, have %d", 10+nameLen+hmacSize, len(data))
	}

	return &NativeUDPRegisterPacket{
		ClientName: string(data[10 : 10+nameLen]),
		Timestamp:  timestamp,
	}, nil
}

// VerifyNativeUDPRegisterPacket 验证UDP注册包的HMAC签名和时间戳
// 返回 nil 表示验证通过
func VerifyNativeUDPRegisterPacket(data []byte, udpAuthKey []byte) error {
	hmacSize := sha256.Size
	if len(data) < 1+8+1+hmacSize {
		return fmt.Errorf("packet too short for HMAC verification")
	}

	nameLen := int(data[9])
	expectedLen := 10 + nameLen + hmacSize
	if len(data) < expectedLen {
		return fmt.Errorf("packet too short: need %d, have %d", expectedLen, len(data))
	}

	// 验证时间戳（防重放）
	timestamp := int64(binary.BigEndian.Uint64(data[1:9]))
	now := time.Now().Unix()
	diff := now - timestamp
	if diff < 0 {
		diff = -diff
	}
	if diff > int64(math.Ceil(UDPRegisterMaxClockSkew.Seconds())) {
		return fmt.Errorf("timestamp expired: diff=%ds", diff)
	}

	// 验证HMAC
	signed := data[:10+nameLen]
	receivedMAC := data[10+nameLen : 10+nameLen+hmacSize]

	mac := hmac.New(sha256.New, udpAuthKey)
	mac.Write(signed)
	expectedMAC := mac.Sum(nil)

	if !hmac.Equal(receivedMAC, expectedMAC) {
		return fmt.Errorf("HMAC verification failed")
	}

	return nil
}

// EncodeNativeUDPDataPacket 编码带类型前缀的UDP数据包
func EncodeNativeUDPDataPacket(serverPort, clientPort int, remoteAddr string, data []byte) []byte {
	payload := EncodeNativeUDPPacket(serverPort, clientPort, remoteAddr, data)
	buf := make([]byte, 1+len(payload))
	buf[0] = NativeUDPTypeData // 类型: 数据
	copy(buf[1:], payload)
	return buf
}

// DecodeNativeUDPDataPacket 解码带类型前缀的UDP数据包
func DecodeNativeUDPDataPacket(data []byte) (*NativeUDPPacket, error) {
	if len(data) < 1 {
		return nil, fmt.Errorf("data packet too short")
	}
	if data[0] != NativeUDPTypeData {
		return nil, fmt.Errorf("not a data packet: type=%d", data[0])
	}
	return DecodeNativeUDPPacket(data[1:])
}
