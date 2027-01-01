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

// YAML can supply a number; the editor uses an empty string for automatic selection.
export function portSchema(z) {
  return z.union([z.number().min(1).max(65535).step(1), z.string().pattern(/^\d{0,5}$/)])
}

// Shared by the settings write path and the actual tunnel, including legacy patches.
export function validateConnection({ server, clientName, publicPort = '', secretKeyEnv, secretSource = 'env' }) {
  const match = typeof server === 'string' && /^(?:\[([\da-fA-F:.]+)\]|([^:\[\]]+)):(\d{1,5})$/.exec(server)
  if (!match || !(match[1] ? isIP(match[1]) === 6 : isIP(match[2]) === 4 || validDomain(match[2])) ||
      +match[3] < 1 || +match[3] > 65535) {
    throw new Error('xPen: server 必须是 IP/域名:控制端口，IPv6 使用 [地址]:端口')
  }
  if (typeof clientName !== 'string' || !/^[\p{L}\p{N}_.-]+$/u.test(clientName) || Buffer.byteLength(clientName) > 255) {
    throw new Error('xPen: clientName 限 1–255 字节的字母、数字、点、下划线和短横线')
  }
  if (publicPort !== '' && (!(Number.isInteger(publicPort) || (typeof publicPort === 'string' && /^\d{1,5}$/.test(publicPort))) ||
      +publicPort < 1 || +publicPort > 65535 || +publicPort === +match[3])) {
    throw new Error('xPen: publicPort 须为 1–65535 的整数且不能与控制端口相同，留空则自动选择')
  }
  if (secretSource !== 'secure' && secretSource !== 'env') throw new Error('xPen: 请选择密钥来源')
  if (secretSource === 'env' && (typeof secretKeyEnv !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(secretKeyEnv))) {
    throw new Error('xPen: secretKeyEnv 必须是环境变量名')
  }
  return Number(match[3])
}

export function validKey(value) {
  return typeof value === 'string' && !!value.trim() && !/[\r\n\0\p{Cs}]/u.test(value) && Buffer.byteLength(value) <= 4096
}

function webPort(url) {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('xPen: DSH Web 地址应使用 HTTP 或 HTTPS')
  return Number(url.port || (url.protocol === 'https:' ? 443 : 80))
}

export function settings(ctx, config, env, storedKey) {
  const controlPort = validateConnection(config)
  const { server, clientName, secretKeyEnv, secretSource = 'env' } = config
  const secretKey = secretSource === 'secure' ? storedKey : env[secretKeyEnv]
  if (!validKey(secretKey)) throw new Error(secretSource === 'secure'
    ? 'xPen: 请在当前 Web 配置档设置有效的客户端密钥'
    : 'xPen: 请在 DSH 宿主环境设置非空、单行的密钥（最多 4096 字节）')
  const local = new URL(ctx.webServer.getOrigin())
  if (!loopback(local.hostname)) throw new Error('xPen: DSH Web 需监听本机回环地址，例如 127.0.0.1 或 ::1')
  const localPort = webPort(local)
  // The advertised URL is only a legacy port hint. DSH returns its listener origin
  // when publicUrl is unset. Real requests still pass through DSH's own admission.
  const publicPort = config.publicPort ? Number(config.publicPort) : webPort(new URL(ctx.webApp.getAdvertisedUrl() || local))
  if (!publicPort || !localPort || publicPort === controlPort) {
    throw new Error('xPen: 映射端口和本地端口不能为 0，映射端口不能与控制端口相同')
  }
  const localHost = local.hostname === '[::1]' ? '::1' : local.hostname
  return { server, clientName, secretKey, localHost, localPort, publicPort }
}

export async function startBridge(ctx, config) {
  let storedKey
  if (config.secretSource === 'secure') {
    if (!config.credentialId) throw new Error('xPen: 请先在当前 Web 配置档设置客户端密钥')
    const { createVault } = await import('./vault.js')
    const vault = createVault(ctx.get('profileContext'))
    if (!vault) throw new Error('xPen: 当前 Web 配置档无法使用 Windows 安全存储')
    storedKey = await vault.read(config.credentialId)
  }
  const options = settings(ctx, config, process.env, storedKey)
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
