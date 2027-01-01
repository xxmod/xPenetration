import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { settings } from '../bridge.js'

const config = { server: 'tunnel.example.com:7000', clientName: '办公室-1', secretKeyEnv: 'XPEN_TEST' }
const env = { XPEN_TEST: randomBytes(32).toString('hex') }
const origin = 'https://web.example.test:18443'

function host(root = origin, local = 'https://127.0.0.1:3080', decision = 'allow') {
  return {
    webServer: { getOrigin: () => local },
    webApp: { getAdvertisedUrl: () => root },
    bail(subject, event, request, policy) {
      assert.equal(subject, this.webServer)
      assert.equal(event, 'webserver/authorize')
      assert.equal(policy, 'anonymous')
      assert.deepEqual(request.headers, { host: new URL(root).host, origin: new URL(root).origin })
      return { kind: decision }
    },
  }
}

test('从 Host 获取实际端口，支持域名、IPv4、IPv6 和默认 HTTPS 端口', () => {
  for (const server of ['tunnel.example.com:7000', '192.0.2.5:1', '[2001:db8::2]:65535']) {
    const options = settings(host(), { ...config, server }, env)
    assert.equal(options.server, server)
    assert.equal(options.clientName, config.clientName)
    assert.equal(options.localHost, '127.0.0.1')
    assert.equal(options.localPort, 3080)
    assert.equal(options.publicPort, 18443)
    assert.ok(options.secretKey === env.XPEN_TEST)
  }
  const v6 = settings(host('https://web.example.test', 'https://[::1]:443'), config, env)
  assert.equal(v6.localHost, '::1')
  assert.equal(v6.publicPort, 443)
  assert.equal(v6.localPort, 443)
})

test('拒绝错误地址、端口和客户端名称', () => {
  for (const server of ['', 'host', 'host:0', 'host:65536', 'host:-1', 'host:1.2', 'host:18443', 'host: 123',
    'https://host:80', 'host:12/path', 'a@host:12', '2001:db8::1:88', '[invalid]:80', '300.1.2.3:80',
    '-host:80', 'a..b:80', 'a b:80', 'a_:80', 'host:80\n']) {
    assert.throws(() => settings(host(), { ...config, server }, env), /xPen:/)
  }
  for (const clientName of [null, '', ' ', 'desk\n', 'a b', '🖥', '名'.repeat(86)]) {
    assert.throws(() => settings(host(), { ...config, clientName }, env), /clientName/)
  }
})

test('缺少或无效密钥不启动，报错不回显值', () => {
  for (const XPEN_TEST of [undefined, ' ', env.XPEN_TEST + '\n', 'x'.repeat(4097)]) {
    assert.throws(() => settings(host(), config, { XPEN_TEST }), e => e.message.includes('密钥') && !e.message.includes(env.XPEN_TEST))
  }
  assert.throws(() => settings(host(), { ...config, secretKeyEnv: 'not an env' }, env), /secretKeyEnv/)
})

test('拒绝非回环监听、明文、公网地址不匹配和 Host 围栏拒绝', () => {
  for (const local of ['https://192.0.2.1:3080', 'http://127.0.0.1:3080', 'https://[::]:80']) {
    assert.throws(() => settings(host(origin, local), config, env), /回环 HTTPS/)
  }
  for (const root of ['https://localhost', 'https://127.0.0.1', 'https://[::1]', 'https://0.0.0.0', 'https://[::]',
    'https://host:0', 'http://host:3443', origin + '/base/', origin + '?x=1', origin + '#a', 'https://a@host']) {
    assert.throws(() => settings(host(root), config, env), /xPen:/)
  }
  assert.throws(() => settings(host(origin, undefined, 'deny'), config, env), /trusted-host/)
})

test('包、资源、插件 ID 与默认关闭状态一致', () => {
  const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8')
  const manifest = JSON.parse(read('package.json'))
  const patch = read(manifest.dsh.bundle.patch)
  assert.ok(patch.includes(manifest.name) && patch.includes('disabled: true'))
  const example = read('profile.example.yml')
  assert.ok(example.includes('id: dsh-xpen') && example.includes('disabled: false'))
  assert.ok(example.includes('id: web-runtime') && example.includes('printUrl: false'))
  assert.ok(example.includes('publicUrl:') && !example.includes('secretKey:'))
  for (const lang of ['zh', 'en']) {
    const { meta } = JSON.parse(read(manifest.exports['./locale/*.json'].replace('*', lang)))
    assert.ok(meta.title.includes('xPen') && meta.description.includes('HTTPS'))
  }
  assert.ok(read(manifest.exports['./icon']).startsWith('<svg '))
})
