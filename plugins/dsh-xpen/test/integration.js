// 由 TestDSHWebBundle 启动，使用独立 Cordis 树和内存凭据，不使用已登录的 DSH。
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { get as httpGet } from 'node:http'
import { get as httpsGet } from 'node:https'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import * as plugin from '../tunnel.js'

const [dir, server, portText] = process.argv.slice(2)
const port = Number(portText)
const requireHost = createRequire(join(process.env.DSH_INSTALL_DIR, 'package.json'))
const { Context } = requireHost('@deepseek-ai/cordis')
const { WebSocket, WebSocketServer } = requireHost('ws')
const { parse } = requireHost('yaml')
const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const [{ insert: [preferences, row] }] = parse(read('cordis.patch.yml'))
const [example] = parse(read('profile.example.yml'))
assert.equal(row.id, example.id)
assert.equal(row.disabled, true)
assert.equal(preferences.name, JSON.parse(read('package.json')).name)
assert.equal(row.name, preferences.name + '/tunnel')
const hostname = 'dsh.example.test'
const authority = `${hostname}:${port}`
const origin = `https://${authority}`
const tls = { keyFile: join(dir, 'key.pem'), certFile: join(dir, 'cert.pem') }
const transport = { host: '127.0.0.1', port }
const secureTransport = { ...transport, servername: hostname, ca: readFileSync(join(dir, 'root.pem')) }

function request(path, headers = {}, secure = true) {
  return new Promise((resolve, reject) => {
    const get = secure ? httpsGet : httpGet
    const req = get({ ...(secure ? secureTransport : transport), path, agent: false, headers: { host: authority, origin, ...headers } }, res => {
      let body = ''
      res.setEncoding('utf8')
      res.on('data', data => { body += data })
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }))
      res.on('error', reject)
    })
    req.setTimeout(5000, () => req.destroy(new Error('DSH request timeout')))
    req.on('error', reject)
  })
}

async function waitForMapping(open, probe = () => request('/')) {
  for (let i = 0; i < 100; i++) {
    try {
      const res = await probe()
      if (open) return res
    } catch (e) {
      if (e.code !== 'ECONNREFUSED' && e.code !== 'ECONNRESET') throw e
      if (!open && e.code === 'ECONNREFUSED') return
    }
    await delay(75)
  }
  throw new Error(open ? 'mapping was not established' : 'mapping was not released')
}

async function exercise(ctx, secure) {
  const records = new Map()
  ctx.provide('credentials', {
    async readRecord(key) { return records.get(String(key)) },
    async modifyRecord(key, change) {
      const id = String(key)
      const next = await change(records.get(id))
      if (next !== undefined) records.set(id, next)
      return records.get(id)
    },
  })
  await ctx.plugin(requireHost('@deepseek-ai/dsh-host-webserver').default, { host: '127.0.0.1', port: 0, ...(secure && { tls }) })
  await ctx.plugin(requireHost('@deepseek-ai/dsh-client-connection'), secure ? { trustedHosts: [authority] } : {})
  await ctx.plugin(requireHost('@deepseek-ai/dsh-web-app'), {
    ...(secure && { publicUrl: origin }), openBrowser: false, printUrl: false, surfaceContext: false,
  })
  await ctx.plugin(requireHost('@deepseek-ai/dsh-host-authentication-token'), {})
  await ctx.plugin(requireHost('@deepseek-ai/dsh-client-remote-connection').default, {})
  const config = { ...example.config, server, publicPort: port }
  if (!secure) {
    const local = new URL(ctx.webServer.getOrigin())
    assert.equal(local.protocol, 'http:')
    assert.equal(new URL(ctx.webApp.getAdvertisedUrl()).origin, local.origin)
    const probe = (headers = {}) => request('/', { host: local.host, origin: local.origin, ...headers }, false)
    const fiber = ctx.plugin(plugin, config)
    await fiber
    assert.equal((await waitForMapping(true, probe)).status, 401)
    assert.equal((await probe({ origin })).status, 403)
    assert.equal((await probe({ host: authority, origin })).status, 403)
    await fiber.dispose()
    await waitForMapping(false, probe)
    console.log('DSH: HTTP loopback without TLS, publicUrl or trustedHosts; 401, foreign Origin/Host 403, port released')
    return
  }
  // Existing installations derive the port from the advertised HTTPS URL.
  delete config.publicPort
  const ws = new WebSocketServer({ noServer: true })
  ctx.webServer.registerUpgrade({
    path: '/test-echo', auth: 'required',
    handler(req, socket, head) {
      ws.handleUpgrade(req, socket, head, client => client.on('message', data => client.send(data)))
    },
  })
  const fiber = ctx.plugin(plugin, config)
  await fiber
  const login = await waitForMapping(true)
  assert.equal(login.status, 401)
  assert.ok(login.body.includes('dsh-device-pairing'))
  assert.equal((await request('/', { origin: 'https://untrusted.example.test' })).status, 403)
  assert.equal((await request('/api/')).status, 401)
  console.log('DSH: pairing page 401, unauthenticated API 401, foreign Origin 403')

  // 仅在这个测试实例内，经官方入口完成临时登录。不要输出 URL、响应头或 Cookie。
  const entries = []
  ctx.emit(ctx.webServer, 'webserver/entry-url', origin + '/', entries)
  const entry = entries.find(item => item.label === 'dsh web')
  assert.ok(entry)
  const exchange = await request('/' + new URL(entry.url).search)
  assert.equal(exchange.status, 303)
  const signed = exchange.headers['set-cookie']?.[0]
  assert.ok(signed?.includes('Secure'))
  const cookie = signed.split(';', 1)[0]
  const page = await request('/', { cookie })
  assert.equal(page.status, 200)
  assert.ok(page.body.includes('<script') && !page.body.includes('dsh-device-pairing'))
  console.log('DSH: HTTPS login 303, Secure cookie and authenticated Web shell 200')

  const socket = new WebSocket(`wss://127.0.0.1:${port}/test-echo`, {
    ca: secureTransport.ca, servername: hostname, origin, headers: { host: authority, cookie }, handshakeTimeout: 5000,
  })
  try {
    await once(socket, 'open')
    const reply = once(socket, 'message')
    const data = Buffer.alloc(96 * 1024, 7)
    socket.send(data)
    assert.ok((await reply)[0].equals(data))
    socket.close()
    await once(socket, 'close')
  } finally {
    socket.terminate()
    ws.close()
  }
  await fiber.dispose()
  await waitForMapping(false)
  console.log('DSH: authenticated WSS echo 96 KiB, plugin disposal released port')
}

for (const secure of [false, true]) {
  const ctx = new Context()
  try { await exercise(ctx, secure) } finally { await ctx.fiber.dispose() }
}
