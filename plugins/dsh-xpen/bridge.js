import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { isIP } from 'node:net'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'

const executable = fileURLToPath(new URL(
  process.platform === 'win32' ? './bin/dsh-xpen.exe' : './bin/dsh-xpen', import.meta.url))

function loopback(host) {
  return host === '[::1]' || (isIP(host) === 4 && host.startsWith('127.'))
}

function validDomain(host) {
  return host.length <= 253 && !/^[\d.]+$/.test(host) && host.split('.').every(
    label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
}

// 只接受控制端点，不接受 URL、路径、内嵌凭据或隐式端口。
export function settings(ctx, config, env) {
  const { server, clientName, secretKeyEnv } = config
  const match = typeof server === 'string' && /^(?:\[([\da-fA-F:.]+)\]|([^:\[\]]+)):(\d{1,5})$/.exec(server)
  if (!match || !(match[1] ? isIP(match[1]) === 6 : isIP(match[2]) === 4 || validDomain(match[2])) ||
      +match[3] < 1 || +match[3] > 65535) {
    throw new Error('xPen: server 必须是 IP/域名:控制端口，IPv6 使用 [地址]:端口')
  }
  if (typeof clientName !== 'string' || !/^[\p{L}\p{N}_.-]+$/u.test(clientName) || Buffer.byteLength(clientName) > 255) {
    throw new Error('xPen: clientName 限 1–255 字节的字母、数字、点、下划线和短横线')
  }
  if (typeof secretKeyEnv !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(secretKeyEnv)) {
    throw new Error('xPen: secretKeyEnv 必须是环境变量名')
  }
  const secretKey = env[secretKeyEnv]
  if (typeof secretKey !== 'string' || !secretKey.trim() || /[\r\n\0]/.test(secretKey) || Buffer.byteLength(secretKey) > 4096) {
    throw new Error('xPen: 请在 DSH 宿主环境设置非空、单行的密钥（最多 4096 字节）')
  }

  const local = new URL(ctx.webServer.getOrigin())
  const root = new URL(ctx.webApp.getAdvertisedUrl())
  if (local.protocol !== 'https:' || !loopback(local.hostname)) {
    throw new Error('xPen: DSH Web 需监听回环 HTTPS，请设置 --host、--tls-cert 和 --tls-key')
  }
  if (root.protocol !== 'https:' || root.pathname !== '/' || root.search || root.hash || root.username || root.password ||
      loopback(root.hostname) || root.hostname === '0.0.0.0' || root.hostname === '[::]' || /(^|\.)localhost$/.test(root.hostname)) {
    throw new Error('xPen: --public-url 必须是可对外访问的 HTTPS 根地址，不带路径前缀、参数或凭据')
  }
  const publicPort = Number(root.port || 443)
  const localPort = Number(local.port || 443)
  if (!publicPort || !localPort || publicPort === Number(match[3])) {
    throw new Error('xPen: 映射端口和本地端口不能为 0，映射端口不能与控制端口相同')
  }
  // 沿用 DSH 远程连接面板的来源预检，不注入凭据、不修改 Host/Origin。
  const admission = ctx.bail(ctx.webServer, 'webserver/authorize', {
    headers: { host: root.host, origin: root.origin }, method: 'GET', url: root, transport: 'http',
  }, 'anonymous')
  if (admission?.kind !== 'allow') {
    throw new Error('xPen: DSH 未接受对外地址，请核对 --trusted-host 与 --public-url')
  }
  const localHost = local.hostname === '[::1]' ? '::1' : local.hostname
  return { server, clientName, secretKey, localHost, localPort, publicPort }
}

export async function startBridge(ctx, config) {
  const options = settings(ctx, config, process.env)
  const child = spawn(executable, [], {
    stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true,
    env: process.platform === 'win32' ? { SystemRoot: process.env.SystemRoot } : {},
  })
  let stopping = false
  const closed = new Promise(resolve => child.once('close', resolve))
  child.on('error', () => { if (!stopping) console.error('xPen: 客户端进程错误，请检查 bin 和执行权限') })
  child.stdin.on('error', () => { if (!stopping) child.kill() })
  try {
    await once(child, 'spawn')
  } catch {
    throw new Error('xPen: 无法启动内置客户端，请检查平台及 bin 下的构建产物')
  }
  const lines = createInterface({ input: child.stdout })
  lines.on('line', state => {
    if (stopping) return
    if (state === 'ready') console.info(`xPen: 已注册 DSH Web，映射端口 ${options.publicPort}`)
    if (state === 'retrying') console.warn('xPen: 未连接，5 秒后重试；请检查控制端点、密钥、自管模式及端口授权')
  })
  closed.then(() => {
    lines.close()
    if (!stopping) console.error('xPen: 客户端意外退出，请检查构建产物并重新加载插件')
  })
  // 保持管道打开作为宿主存活信号；密钥不进命令行、子进程环境或临时文件。
  child.stdin.write(JSON.stringify(options) + '\n')
  return async () => {
    stopping = true
    child.stdin.end()
    const timer = setTimeout(() => child.kill('SIGKILL'), 3000)
    try { await closed } finally { clearTimeout(timer) }
  }
}
