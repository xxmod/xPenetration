// Windows-only, host-only. No secret (not even a protected blob) belongs in a DSH document.
import { spawn } from 'node:child_process'
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { realpathSync } from 'node:fs'
import { mkdir, readFile, unlink, writeFile } from 'node:fs/promises'
import { hostname } from 'node:os'
import { isAbsolute, join } from 'node:path'

export const slotPattern = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})?$/
const unavailable = () => new Error('xPen: 当前主机或配置档无法使用 Windows 安全存储')

// No -File, shell expansion, secret arguments or text conversion. Both streams are private
// anonymous pipes. Only the operation name varies; DPAPI input is never PowerShell source.
function dpapi(operation, scope, input) {
  const script = `
    $ErrorActionPreference='Stop'
    try {
      Add-Type -AssemblyName System.Security
      $m=New-Object IO.MemoryStream
      [Console]::OpenStandardInput().CopyTo($m)
      $b=$m.ToArray()
      $out=[Security.Cryptography.ProtectedData]::${operation}([byte[]]$b[32..($b.Length-1)],[byte[]]$b[0..31],[Security.Cryptography.DataProtectionScope]::CurrentUser)
      [Console]::OpenStandardOutput().Write($out,0,$out.Length)
      [Array]::Clear($out,0,$out.Length)
      [Array]::Clear($b,0,$b.Length)
    } catch { exit 1 }`
  return new Promise((resolve, reject) => {
    const { SystemRoot, USERPROFILE, LOCALAPPDATA, APPDATA, TEMP, TMP } = process.env
    const exe = join(SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
    const child = spawn(exe, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script], {
      windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'], timeout: 10000,
      env: { SystemRoot, USERPROFILE, LOCALAPPDATA, APPDATA, TEMP, TMP },
    })
    const chunks = []
    let size = 0
    const abort = () => { child.kill(); reject(unavailable()) }
    child.once('error', abort)
    child.stdin.once('error', abort)
    child.stdout.once('error', abort)
    child.stdout.on('data', chunk => {
      size += chunk.length
      if (size > 16384) abort()
      else chunks.push(chunk)
    })
    child.once('close', code => {
      if (code === 0 && size > 0 && size <= 16384) resolve(Buffer.concat(chunks))
      else reject(unavailable())
      for (const chunk of chunks) chunk.fill(0)
    })
    child.stdin.write(scope)
    child.stdin.end(input)
  })
}

// The host derives the namespace; no path, account or target profile is accepted from the UI.
// A copied config's random slot is useless outside this machine/user/profile. The same scope
// is additional DPAPI entropy, so copying the encrypted file to another profile won't work.
export function createVault(profile) {
  const { LOCALAPPDATA, SystemRoot } = process.env
  const { name, dir: directory } = profile ?? { name: process.env.DSH_PROFILE, dir: process.env.DSH_PROFILE_DIR }
  if (process.platform !== 'win32' || !name || ![directory, LOCALAPPDATA, SystemRoot]
    .every(dir => dir && isAbsolute(dir) && /^[a-z]:\\/i.test(dir))) return null
  try {
    const scope = createHash('sha256').update(JSON.stringify(['dsh-xpen/1', hostname().toLowerCase(),
      name, realpathSync.native(directory).toLowerCase()])).digest()
    const dir = join(LOCALAPPDATA, 'dsh-xpen', 'vault-v1', scope.toString('hex'))
    const file = id => {
      if (typeof id !== 'string' || !id || !slotPattern.test(id)) throw unavailable()
      return join(dir, id + '.dpapi')
    }
    let probe
    async function ready() {
      const data = randomBytes(32)
      const encrypted = await dpapi('Protect', scope, data)
      const restored = await dpapi('Unprotect', scope, encrypted)
      if (!restored.equals(data) || encrypted.equals(data)) throw unavailable()
    }
    return {
      async check(id) {
        if (id) {
          const raw = await dpapi('Unprotect', scope, await readFile(file(id)))
          raw.fill(0)
        } else {
          probe ??= ready().catch(() => { probe = undefined; throw unavailable() })
          await probe
        }
      },
      async read(id) {
        try {
          const raw = await dpapi('Unprotect', scope, await readFile(file(id)))
          try { return raw.toString('utf8') } finally { raw.fill(0) }
        } catch { throw unavailable() }
      },
      async stage(text) {
        const raw = Buffer.from(text, 'utf8')
        try {
          const encrypted = await dpapi('Protect', scope, raw)
          if (encrypted.length <= raw.length) throw unavailable()
          const verified = await dpapi('Unprotect', scope, encrypted)
          try { if (!raw.equals(verified)) throw unavailable() } finally { verified.fill(0) }
          await mkdir(dir, { recursive: true, mode: 0o700 })
          const id = randomUUID()
          await writeFile(file(id), encrypted, { flag: 'wx', mode: 0o600, flush: true })
          return id
        } finally { raw.fill(0) }
      },
      async remove(id) {
        try { await unlink(file(id)) } catch (err) { if (err.code !== 'ENOENT') throw unavailable() }
      },
    }
  } catch { return null }
}
