import assert from 'node:assert/strict'
import test from 'node:test'
import { createAllowlist } from '../allowlist.js'
import { preferencesRoute } from '../settings-api.js'

const startup = { __jsExpr: 'ctx.webStartup.trustedHosts' }
const local = 'http://127.0.0.1:3080'
const base = { maxRequestBodyBytes: 123456, recovery: { backoffMaxMs: 1234 } }

function setup(raw, profile = 'desktop') {
  const row = { options: { id: 'connection', name: '@deepseek-ai/dsh-client-connection',
    config: { ...base, ...(raw !== undefined && { trustedHosts: raw }) } } }
  const editor = {
    entries: () => [row],
    async edit(entry, change) {
      assert.equal(entry, row)
      row.options.config = change(structuredClone(entry.options.config))
    },
  }
  const manager = createAllowlist(editor, profile)
  const save = (hosts, state = manager.status()) => manager.apply({ version: state.version, enabled: true, hosts })
  return { row, editor, manager, save }
}

test('启动表达式、静态名单和省略字段均可原样撤销；保留其他连接选项', async () => {
  for (const raw of [undefined, [], ['keep.example', '[2001:db8::1]:6443'], startup]) {
    const { row, manager, editor, save } = setup(raw)
    const initial = structuredClone(row.options.config)
    assert.deepEqual(manager.status().hosts, [])
    const added = await save(['DSH.EXAMPLE', 'dsh.example', 'other.example:8843', '[2001:db8::2]:443', '192.0.2.3'])
    assert.deepEqual(added.hosts, ['dsh.example', 'other.example:8843', '[2001:db8::2]:443', '192.0.2.3'])
    assert.deepEqual(createAllowlist(editor, 'desktop').status(), added)
    assert.equal(createAllowlist(editor, 'web').status().error, 'hostsCustom')
    const edited = await save(['new.example'])
    assert.deepEqual(edited.hosts, ['new.example'])
    assert.equal((await save(['stale.example'], added)).error, 'hostsConflict')
    assert.deepEqual((await manager.apply({ enabled: false, hosts: [], version: edited.version })).hosts, [])
    assert.deepEqual(row.options.config, initial)
  }
})

test('白名单拒绝网址、通配、JS、控制字符、歧义地址和无效端口，且不写入配置', async () => {
  const { editor, manager, save } = setup(startup)
  let edits = 0
  editor.edit = () => { edits++ }
  for (const item of [null, 1, {}, '', '*', '*.example.com', 'foo;bar', 'web/path', 'https://web', 'web@host', 'a#b',
    'a\nb', 'web\u0000', 'x?y', 'a..b', '.foo', 'bar.', 'foo:65536', 'foo:0', 'foo:088', 'foo:', 'a\\b', 'web,other',
    '127.1', '127.0.0.1', 'localhost', 'a.localhost', '0.0.0.0', '0x7f000001', '[::1]', '[::]', '::1', '012.0.0.1', '[::ffff:7f00:1]',
    '1.2.3.999', '"', "'", '${ctx}', 'a`', 'a'.repeat(64)]) {
    assert.equal((await save([item])).error, 'hostsInvalid', String(item))
  }
  for (const list of [null, [], 'web.example', Array(33).fill('web.example')]) assert.equal((await save(list)).error, 'hostsInvalid')
  assert.equal((await manager.apply({ enabled: false, hosts: ['a'] })).error, 'hostsInvalid')
  assert.equal(edits, 0)
})

test('遇到自定义规则、并发修改、编辑失败或缺少配置编辑器时拒绝覆盖', async () => {
  const custom = { __jsExpr: 'ctx.custom.hosts' }
  const { row, editor, manager, save } = setup(custom)
  assert.equal(manager.status().error, 'hostsCustom')
  assert.equal(createAllowlist(undefined, 'web').status().error, 'hostsUnavailable')
  assert.equal((await save(['new.example'])).error, 'hostsConflict')
  assert.deepEqual(row.options.config.trustedHosts, custom)
  row.options.config.trustedHosts = startup
  const before = manager.status()
  row.options.config.trustedHosts = ['other.example']
  assert.equal((await save(['new.example'], before)).error, 'hostsConflict')
  editor.edit = async () => { throw Error('private diagnostic') }
  assert.deepEqual(await save(['new.example']), { error: 'hostsFailed' })
  assert.deepEqual(row.options.config.trustedHosts, ['other.example'])
  row.options.config = { __jsExpr: 'ctx.other.connection' }
  assert.equal(manager.status().error, 'hostsCustom')
})

test('只允许 Desktop 或本机 Web 的所有者入口单独应用白名单，不读取密钥或改写连接参数', async () => {
  const { manager } = setup(startup)
  const settings = { writable: true }
  const route = preferencesRoute(settings, assert.fail, null, { allowlist: manager, desktopOrigin: () => local })
  const send = async (body, origin = local) => {
    const headers = { host: new URL(origin ?? local).host, 'content-type': 'application/json', 'x-xpen-settings': origin ? '1' : 'desktop' }
    if (origin) headers.origin = origin
    return (await route.fetch(new Request(local + route.path, { method: 'POST', headers, body: JSON.stringify(body) }))).json()
  }
  const before = await send({ op: 'hosts' })
  const grant = { ...before, op: 'applyHosts', enabled: true, hosts: ['dsh.example'] }
  assert.equal((await send(grant, 'https://dsh.example')).error, 'hostsLocal')
  assert.equal((await send({ ...grant, instance: 'stale' })).error, 'hostsConflict')
  settings.writable = false
  assert.equal((await send(grant)).error, 'readOnly')
  settings.writable = true
  const added = await send(grant, null)
  assert.deepEqual(added.hosts, grant.hosts)
  assert.equal((await send(grant)).error, 'hostsConflict')
  assert.deepEqual((await send({ ...added, op: 'applyHosts', enabled: false, hosts: [] })).hosts, [])
})
