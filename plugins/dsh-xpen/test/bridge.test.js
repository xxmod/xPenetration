import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import test from 'node:test'
import { settings } from '../bridge.js'

const config = { server: 'tunnel.example.com:7000', clientName: '办公室-1', secretKeyEnv: 'XPEN_TEST' }
const env = { XPEN_TEST: randomBytes(32).toString('hex') }
const origin = 'https://web.example.test:18443'

function host(root = origin, local = 'https://127.0.0.1:3080') {
  return {
    webServer: { getOrigin: () => local },
    webApp: { getAdvertisedUrl: () => root },
    bail() { assert.fail('启动隧道不应模拟 Host/Origin 预检') },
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

test('回环 HTTP 无需对外网址或受信主机，自动端口兼容已有 HTTP 和 HTTPS 网址', () => {
  const local = 'http://127.0.0.1:51597'
  for (const [root, expected] of [[local, 51597], ['', 51597], ['http://proxy.example/base/', 80], [origin, 18443], ['https://proxy.example/', 443]]) {
    const options = settings(host(root, local), { ...config, publicPort: '' }, env)
    assert.equal(options.localHost, '127.0.0.1')
    assert.equal(options.localPort, 51597)
    assert.equal(options.publicPort, expected)
  }
  const v6 = settings(host('http://[::1]', 'http://[::1]'), config, env)
  assert.equal(v6.localHost, '::1')
  assert.equal(v6.localPort, 80)
  assert.equal(v6.publicPort, 80)
})

test('指定端口优先，反代入口与本地监听端口互不影响', () => {
  const ctx = host(origin, 'http://127.0.0.1:3080')
  ctx.webApp.getAdvertisedUrl = () => assert.fail('指定端口后不应读取对外网址')
  for (const publicPort of [1, '18080', 65535]) {
    const options = settings(ctx, { ...config, publicPort }, env)
    assert.equal(options.localPort, 3080)
    assert.equal(options.publicPort, Number(publicPort))
  }
})

test('拒绝非回环目标、无效映射端口及与控制端口冲突的自动端口', () => {
  for (const local of ['https://192.0.2.1:3080', 'http://0.0.0.0:3080', 'https://[::]:80', 'ftp://127.0.0.1:3080', 'http://127.0.0.1:0']) {
    assert.throws(() => settings(host(origin, local), config, env), /xPen:/)
  }
  for (const publicPort of [0, -1, 65536, 1.5, 7000, '07000', '0', '65536', '1.5', '1e3', ' 80', '80\n', null, false, [80]]) {
    assert.throws(() => settings(host(), { ...config, publicPort }, env), /publicPort/)
  }
  assert.throws(() => settings(host('http://127.0.0.1:7000', 'http://127.0.0.1:7000'), config, env), /控制端口/)
  assert.throws(() => settings(host('https://host:0'), config, env), /映射端口/)
})

test('包、资源、插件 ID 与默认关闭状态一致', () => {
  const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8')
  const manifest = JSON.parse(read('package.json'))
  const patch = read(manifest.dsh.bundle.patch)
  assert.ok(patch.includes(manifest.name) && patch.includes('disabled: true'))
  const example = read('profile.example.yml')
  assert.ok(example.includes('id: dsh-xpen') && example.includes('disabled: false'))
  assert.ok(example.includes('id: web-runtime') && example.includes('printUrl: false'))
  assert.ok(example.includes('publicPort: 18443') && !example.includes('publicUrl:') && !example.includes('secretKey:'))
  assert.ok(read(manifest.exports['./icon']).startsWith('<svg '))
})

test('设置和隧道各自导出独立语言目录，DSH 可按实际文件名逐个解析', () => {
  const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  for (const suffix of ['', '/tunnel']) {
    const spec = manifest.name + suffix + '/locale/'
    const directory = new URL('.', import.meta.resolve(spec + 'en.json'))
    const names = readdirSync(directory).filter(name => name.endsWith('.json')).sort()
    assert.deepEqual(names, ['en.json', 'zh.json'])
    assert.ok(manifest.files.includes(manifest.exports['.' + suffix + '/locale/*.json'].slice(2)))
    for (const name of names) {
      const url = new URL(import.meta.resolve(spec + name))
      assert.equal(url.href, new URL(name, directory).href)
      const { meta } = JSON.parse(readFileSync(url, 'utf8'))
      assert.ok(meta.title.includes('xPen') && meta.description)
      assert.match(meta.description, suffix ? /反向代理|reverse proxy/ : /映射端口|mapped port/)
      assert.equal(/tunnel|隧道/i.test(meta.title), suffix === '/tunnel')
    }
  }
})
