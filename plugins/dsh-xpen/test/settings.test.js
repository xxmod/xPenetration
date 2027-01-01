import test from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { preferencesRoute } from '../settings-api.js'
import { settings } from '../bridge.js'

const key = () => randomBytes(24).toString('hex')
const value = { server: '[::1]:7000', clientName: 'desk', secretSource: 'secure', secretKeyEnv: 'XPEN_TEST' }
const local = 'http://127.0.0.1:3080'

function setup(initial = {}, supported = true, transport) {
  let revision = 0
  const config = { ...value, credentialId: '', ...initial }
  const records = new Map()
  const api = {
    writable: true,
    describe: () => [{ ns: 'dsh-xpen-settings', revision }],
    async mutate(ns, ops, expected) {
      assert.equal(ns, 'dsh-xpen-settings')
      assert.equal(expected, revision)
      for (const op of ops) config[op.path[0]] = op.value
      revision++
    },
  }
  const store = {
    async check(id) { if (id && !records.has(id)) throw Error() },
    async stage(input) { const id = randomUUID(); records.set(id, input); return id },
    async remove(id) { records.delete(id) },
  }
  const route = preferencesRoute(api, () => ({ ...config }), supported ? store : null, transport)
  async function send(body = { op: 'status' }, origin = local, overrides) {
    const headers = new Headers({ host: new URL(origin || local).host, 'content-type': 'application/json', 'x-xpen-settings': '1', ...overrides })
    if (origin !== null) headers.set('origin', origin)
    const response = await route.fetch(new Request(local + route.path, { method: 'POST',
      headers, body: JSON.stringify(body) }))
    assert.equal(response.headers.get('cache-control'), 'no-store')
    const text = await response.text()
    if (body.input) assert.ok(!text.includes(body.input))
    return JSON.parse(text)
  }
  const save = (state, changes) => send({ op: 'save', instance: state.instance, revision: state.revision,
    ...state.value, action: 'keep', ...changes })
  return { config, records, api, store, send, save }
}

test('Desktop 主进程转发：仅限真实回环监听地址，读取、保存均适用', async () => {
  const desktop = { 'x-xpen-settings': 'desktop' }
  let listener = local
  const { send, records } = setup({}, true, { profile: 'desktop', desktopOrigin: () => listener })
  const state = await send(undefined, null, desktop)
  assert.equal(state.profile, 'desktop')
  const payload = { op: 'save', revision: state.revision, instance: state.instance, ...state.value, action: 'replace', input: key() }
  for (const headers of [{}, { ...desktop, host: '' }, { ...desktop, host: '127.0.0.1:3081' }, { ...desktop, host: 'web.example.test' }]) {
    assert.equal((await send(payload, null, headers)).error, 'insecure')
  }
  assert.equal((await send(payload, local, desktop)).error, 'insecure')
  assert.equal((await send(payload, '', desktop)).error, 'insecure')
  assert.equal((await send(payload, null, { ...desktop, 'content-type': 'text/plain' })).error, 'invalid')
  listener = 'http://192.0.2.1:3080'
  assert.equal((await send(payload, null, { ...desktop, host: '192.0.2.1:3080' })).error, 'insecure')
  listener = undefined
  assert.equal((await send(payload, null, desktop)).error, 'insecure')
  assert.equal(records.size, 0)
  listener = local
  assert.ok((await send(payload, null, desktop)).configured)
  assert.ok((await send(undefined, null, desktop)).configured)
})

test('Web 必须有同源 Origin；配置档名称、请求头都不能单独开启 Desktop 路径', async () => {
  for (const profile of ['web', 'desktop']) {
    const { send } = setup({}, true, { profile })
    assert.equal((await send(undefined, null)).error, 'insecure')
    assert.equal((await send(undefined, null, { 'x-xpen-settings': 'desktop' })).error, 'insecure')
    assert.equal((await send(undefined, local, { host: 'localhost:3080' })).error, 'insecure')
    assert.equal((await send(undefined, 'dsh-app://app')).error, 'insecure')
    for (const origin of ['http://localhost:3080', 'http://[::1]:3080', 'https://web.example.test:8443']) {
      assert.equal((await send(undefined, origin)).profile, profile)
    }
  }
})

test('密钥不进入配置或状态，普通更改保留原值，清除须确认，旧版本不能误删', async () => {
  const { send, save, config, records } = setup({ secretSource: '' })
  const initial = await send()
  assert.equal(initial.value.secretSource, 'secure')
  assert.equal((await save(initial, {})).error, 'needKey')
  const input = key()
  const first = await save(initial, { action: 'replace', input })
  assert.ok(first.configured && !JSON.stringify([config, await send()]).includes(input))
  const other = await save(first, { clientName: 'other' })
  assert.ok(records.get(config.credentialId) === input)
  const second = await save(other, { action: 'replace', input: key() })
  assert.ok(records.size === 1 && records.get(config.credentialId) !== input)
  assert.equal((await save(other, { action: 'clear', confirmed: true })).error, 'conflict')
  assert.equal((await save(second, { action: 'clear' })).error, 'invalid')
  assert.equal(records.size, 1)
  const clear = await save(second, { action: 'clear', confirmed: true })
  assert.ok(!clear.configured && records.size === 0 && clear.value.secretSource === 'secure')
})

test('可选映射端口能保存、保留和清空，不接受无效值或与控制端口冲突的更新', async () => {
  const { send, save, config } = setup({ secretSource: 'env' })
  const before = await send()
  assert.equal(before.value.publicPort, '')
  for (const publicPort of ['7000', '0', 65536, '1e3', null, true]) {
    assert.equal((await save(before, { publicPort })).error, 'invalid')
  }
  const mapped = await save(before, { publicPort: '18443' })
  assert.equal(mapped.value.publicPort, '18443')
  assert.equal(config.publicPort, '18443')
  assert.equal((await save(mapped, { server: 'host:18443' })).error, 'invalid')
  assert.equal((await save(before, { publicPort: '8080' })).error, 'conflict')
  const legacy = await save(mapped, { publicPort: undefined, clientName: 'other' })
  assert.equal(legacy.value.publicPort, '18443')
  assert.equal((await save(legacy, { publicPort: '' })).value.publicPort, '')
})

test('保存失败回收新记录，不删除原密钥，不回传异常信息', async () => {
  const { send, save, api, records, config } = setup()
  const first = await save(await send(), { action: 'replace', input: key() })
  const oldId = config.credentialId
  const input = key()
  api.mutate = async () => { throw Error(input) }
  assert.equal((await save(first, { action: 'replace', input })).error, 'failed')
  assert.equal((await save(first, { action: 'clear', confirmed: true })).error, 'failed')
  assert.ok(records.size === 1 && records.has(oldId) && config.credentialId === oldId)
})

test('不支持时明确选择来源，环境变量与安全存储互不兜底', async () => {
  const { save, send } = setup({ secretSource: '' }, false)
  const blank = await send()
  assert.ok(!blank.available && !blank.value.secretSource)
  assert.equal((await save(blank, { secretSource: 'secure', action: 'replace', input: key() })).error, 'unsupported')
  const env = await save(blank, { secretSource: 'env' })
  assert.equal(env.value.secretSource, 'env')
  assert.throws(() => settings({}, value, { XPEN_TEST: key() }), /密钥/)
  assert.throws(() => settings({}, env.value, {}, key()), /密钥/)
  const host = setup({ secretSource: 'env' })
  const state = await host.send()
  assert.equal(state.value.secretSource, 'env')
  const secured = await host.save(state, { secretSource: 'secure', action: 'replace', input: key() })
  const switched = await host.save(secured, { secretSource: 'env' })
  assert.ok(switched.configured && switched.value.secretSource === 'env')
  assert.ok((await host.save(switched, { secretSource: 'secure' })).configured)
})

test('无效字段、明文远程来源、只读配置档与无效密钥均不写入', async () => {
  const { send, save, api, records } = setup()
  const first = await send()
  assert.equal((await send({ op: 'status' }, 'http://web.example.test')).error, 'insecure')
  for (const input of [' ', key() + '\n', randomBytes(2050).toString('hex')]) {
    assert.equal((await save(first, { action: 'replace', input })).error, 'invalidKey')
  }
  for (const server of ['host:0', 'bad:65536', '123.45.67.999:45', '::1:89', 'https://host:80']) {
    assert.equal((await save(first, { server })).error, 'invalid')
  }
  api.writable = false
  assert.equal((await save(first, { action: 'replace', input: key() })).error, 'readOnly')
  assert.equal(records.size, 0)
})
