# xPen 远程连接 · DSH Web

在运行 **DSH Web** 的机器上安装此插件。浏览器访问自己的 HTTPS 域名，用 DSH 原有登录或设备配对，不必安装 xPen。设置组件与隧道分开，隧道默认关闭，启用后只发布当前 Web 实例，不接受其他内网目标。

## 图形化配置

打开 **插件 → xPen 远程连接 → 设置**。填写控制端点、客户端名称和密钥环境变量**名称**，选择「保存配置」。保存仅更新当前配置档，不读取密钥、不启动隧道，也不改变正在运行的连接。请勿将密钥本身粘贴到表单中。

Desktop 和独立启动的 Web 使用不同配置档。在 Desktop 填写后，可展开「在另一个配置档中使用」复制已保存的非敏感配置；也可以直接在目标 Web 中填写。对外 HTTPS 根地址、信任主机与证书仍由 Web 宿主管理。确认下文的前置条件后，仅在目标 Web 的「组件」中启用 **xPen Web 隧道**。改动在下次启动隧道时读取，重启会中断已有远程连接。

原来的 `dsh-xpen` 行 ID 和手动配置仍可用。手动指定字段时以该整组配置为准，不与表单混用；若自定义补丁额外断言了模块 `name`，隧道模块名现为 `@xpenetration/dsh-xpen/tunnel`。下文的临时补丁是独立的手动方式，会覆盖图形化设置。

示例链路：浏览器 `https://dsh.example.com:18443/` → xPen 服务端 TCP `18443` → 自管隧道 → 本机 DSH `https://127.0.0.1:3080/`。`tunnel.example.com:7000` 是客户端连接的**控制端点**，不是登录网址。

## 1. 准备服务端和证书

- 使用支持客户端自管的 xPen 服务端。让 `dsh.example.com` 指向该服务端；DSH 本机持有覆盖此域名的受信任 TLS 证书链及匹配的无口令 PEM 私钥。使用 IP 访问时证书须包含对应的 IP SAN。不要使用管理面板证书。
- 在 xPen 管理面板新建 `office-dsh`，设置独立随机密钥，选择「客户端自管」，只授权 `18443`，不填写静态隧道。也可将下面的策略合并到已有服务端配置，**保留已安全配置的专属或全局密钥**。示例不含密钥，不能作为完整服务端配置。

```yaml
server:
  control_port: 7000
  encryption:
    enabled: true
clients:
  - name: office-dsh
    tunnel_mode: client
    allowed_ports: "18443"
```

服务端允许来自 DSH 机器的 TCP `7000` 和来自预期访问者的 TCP `18443`。不需要对外开放本机 `3080`、UDP 或管理端口。限制管理面板访问并启用管理认证；不要给其他客户端同一身份或端口。客户端名和映射名 `dsh-web-18443` 必须在服务端可用。

## 2. 安装到 Web profile

Windows x64 发行包解压后若已有 `bin/dsh-xpen.exe`，跳过构建。从仓库源码使用时，在仓库根目录为运行 DSH 的平台构建（Go 1.24+）：

```sh
go build -mod=readonly -trimpath -o ./plugins/dsh-xpen/bin/ ./cmd/dsh-xpen
```

打开 **Web profile** 的「插件 → 添加插件」，选择含 `package.json` 和 `bin` 的 `dsh-xpen` 本地目录。安装后保留目录。此插件使用 DSH 0.4.0-rc.1 的 Host 接口和宿主提供的 Schemastery，无安装脚本。不要只在 Desktop profile 安装后期待它影响另一个 Web 实例。仅有桌面应用时，请先确认同版本 `dsh web` 命令可用。

## 3. 一次启动试用

复制 `profile.example.yml` 到仓库外，改好以下配置。补丁会启用 `dsh-xpen` 并替换本次启动的 `web-runtime.config`（不是合并）。若已有自定义选项，请一并保留。先正常退出用于安装的 Web 实例，再启动目标实例。

| 配置 | 示例和校验 |
| --- | --- |
| `server` | `tunnel.example.com:7000`、`192.0.2.5:7000` 或 `[2001:db8::2]:7000`。不带协议、凭据和路径，端口 1–65535。国际化域名请用 ASCII 编码。 |
| `clientName` | `office-dsh`，须匹配服务端，1–255 字节，限字母、数字、点、下划线、短横线。 |
| `secretKeyEnv` | 环境变量**名称**，默认 `XPEN_DSH_SECRET_KEY`。启动 Web 进程前设置其值为 xPen 密钥，单行非空、最多 4096 字节。不是 DSH 登录凭据。 |
| `web-runtime.config.publicUrl` | `https://dsh.example.com:18443/`，必须是 HTTPS 根地址。端口即自管映射端口，省略时为 443，不能等于控制端口。无需填写本机端口到插件配置。 |

示例（PowerShell 7，在本机交互式终端运行，替换路径和域名）：

```powershell
$env:XPEN_DSH_SECRET_KEY = Read-Host 'xPen 客户端密钥' -MaskInput
try {
  dsh web --patch 'C:\Private\xpen-web.yml' `
    --host 127.0.0.1 --port 3080 `
    --tls-cert 'C:\Private\fullchain.pem' --tls-key 'C:\Private\privkey.pem' `
    --trusted-host 'dsh.example.com:18443'
} finally {
  Remove-Item Env:XPEN_DSH_SECRET_KEY -ErrorAction SilentlyContinue
}
```

在专用进程环境注入密钥，避免在命令行、项目、聊天或日志中粘贴。环境变量对同进程插件和可能继承环境的工具可见，请仅运行可信插件。插件通过匿名管道把配置发送给内置客户端，不写临时配置，不向浏览器发送密钥。示例关闭 DSH 启动链接打印，不要记录含登录凭据的完整 URL。

## 4. 确认访问和关闭

1. 等待宿主输出 `xPen: 已注册 DSH Web` 和映射端口。此时服务端已确认监听，并不代表公网 DNS、防火墙或证书已经验证。
2. 示例启用本机浏览器自动登录。若页面比隧道先打开，待注册后在原标签页重试。**没有已登录的设备时，首次启动请使用能打开浏览器且可访问对外网址的本机交互式终端。** SSH 或无头环境可能不打开浏览器，示例也不会打印登录链接，未登录设备无法自行批准配对。
3. 在另一台设备使用外部网络访问干净的对外网址，先检查证书，再请求配对。在已登录的 **设置 → 远程连接** 中核对配对码后批准。配对给予所有者权限；经隧道看到的 IP 可能是回环地址，不能据此确认身份。验证登录后能加载会话并实时收到更新。
4. **退出此次 Web 进程，确认服务端已回收映射，再不带 `--patch` 启动。** 临时补丁的 `disabled: false` 优先级高于 profile，可能覆盖插件管理器的停用选择。关闭隧道不等于撤销已发登录，必要时在原生设备管理中注销设备。

| 现象 | 检查 |
| --- | --- |
| 插件加载失败 | 检查内置客户端平台和执行权限、环境变量、回环 HTTPS 监听、对外地址和精确的 `--trusted-host`。插件不改写 Host 或 Origin。 |
| `未连接` | 每 5 秒重试。检查控制端点、服务端日志、身份与密钥、端口授权、保留端口、同名客户端或映射冲突。不会回退到服务端分配。 |
| 已注册但外网超时或 TLS 报错 | 核对 DNS、服务端入口规则和证书 SAN/证书链。TLS 由 DSH 终止，不要跳过证书校验或把明文面板映射出去。 |
| 401 / 403 | 401 配对页是未登录状态；403 检查 `publicUrl`、`--trusted-host` 和浏览器实际来源是否一致。 |

## 实现和复验

Cordis `Config` 校验字段，`apply` 在启动前读取 `webServer.getOrigin()`、`webApp.getAdvertisedUrl()`，按 DSH 远程连接面板相同的 `webserver/authorize` 事件做来源预检。`ctx.effect` 管理子进程。Go 入口复用 `internal/client` 的 SPAKE2、yamux、加密控制流注册、心跳与重连。HTTPS/WSS 原样透传；不更换 DSH 登录器，也不提供额外访客权限。宿主关闭 stdin 时客户端停止，异常退出后宿主提示重新加载。

从仓库根目录构建后验证：

```powershell
node --test --test-isolation=none plugins/dsh-xpen/test/bridge.test.js
go test -mod=readonly -count=1 -timeout=120s ./...
# 需 Node 24+、本机 DSH 安装路径 DSH_INSTALL_DIR 和对应运行时 DSH_NODE_EXECUTABLE。
# Windows 受限终端禁止子进程标准流管道时，需在允许管道的受信终端运行。
$env:XPEN_DSH_INTEGRATION = '1'
go test -mod=readonly -count=1 -timeout=50s -run '^TestDSHWebBundle$' -v ./cmd/dsh-xpen
```

集成用例在回环地址运行 xPen 服务端和独立 Cordis 树，使用临时证书、临时密钥与内存凭据，装配 DSH 原版 WebServer、WebApp、Connection、Token 和 Remote Connection。WSS 走受保护的测试回显路由，不是完整的 `remote.mux` 对话测试。真实公网仍需按第 4 步异机验收。
