// Run via DSH's Electron in Node mode. Real Loader, HTTP and Connection;
// only the configuration storage and credentials are in memory.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { get } from 'node:http'
import { setTimeout as delay } from 'node:timers/promises'
import * as plugin from '../index.js'

const rh = createRequire(join(process.env.DSH_INSTALL_DIR, 'package.json'))
const { Context } = rh('@deepseek-ai/cordis')
const { Loader } = rh('@deepseek-ai/cordis-plugin-loader')
const { parseEntryYaml } = rh('@deepseek-ai/cordis-plugin-include')
const { Scalar, stringify } = rh('yaml')
const name = '@deepseek-ai/dsh-client-connection'
const original = { trustedHosts: { __jsExpr: 'ctx.webStartup.trustedHosts' } }
const hostname = 'dsh.example.test'

async function exercise(profile) {
  const ctx = new Context()
  const loader = new Loader(ctx)
  const records = new Map()
  const options = { id: 'connection', name, config: original }
  const row = { options }
  ctx.provide('profileContext', { name: profile })
  ctx.provide('webStartup', { trustedHosts: ['existing.example.test'] })
  ctx.provide('credentials', {
    async readRecord(key) { return records.get(JSON.stringify(key)) },
    async modifyRecord(key, change) {
      const next = await change(records.get(JSON.stringify(key)))
      if (next !== undefined) records.set(JSON.stringify(key), next)
      return records.get(JSON.stringify(key))
    },
  })
  ctx.provide('configEditor', {
    entries: () => [row],
    configuration: () => [{ entry: row, inherited: original, override: options.config }],
    async edit(entry, change) {
      assert.equal(entry, row)
      const next = change(structuredClone(options.config), original)
      const actual = loader.store.connection
      actual.fiber.resolveConfig(next)
      const expression = new Scalar(next.trustedHosts.__jsExpr)
      expression.tag = 'tag:yaml.org,2002:js'
      const [patch] = parseEntryYaml(stringify([{ id: options.id, config: { trustedHosts: expression } }]))
      assert.deepEqual(patch.config, next)
      await actual.update({ config: patch.config })
      await loader.await()
      options.config = actual.options.config
    },
  })
  loader.builtins.connectionTest = rh(name)
  loader.builtins.xpenTest = plugin
  loader.builtins.tokenTest = rh('@deepseek-ai/dsh-host-authentication-token')
  loader.builtins.remoteTest = rh('@deepseek-ai/dsh-client-remote-connection').default
  try {
    await ctx.plugin(rh('@deepseek-ai/dsh-settings').SettingsForms)
    await ctx.plugin(rh('@deepseek-ai/dsh-host-webserver').default, { host: '127.0.0.1', port: 0 })
    await loader.root.create({ id: 'connection', name: 'cordis:connectionTest', inject: ['webStartup'], config: original })
    await loader.await()
    await ctx.plugin(rh('@deepseek-ai/dsh-web-app'), { openBrowser: false, printUrl: false, surfaceContext: false })
    await loader.root.create({ id: 'authentication-token', name: 'cordis:tokenTest', config: {} })
    await loader.root.create({ id: 'remote-connection', name: 'cordis:remoteTest', config: {} })
    await loader.root.create({ id: 'dsh-xpen-settings', name: 'cordis:xpenTest', config: {} })
    await loader.await()
    const local = ctx.webServer.getOrigin()
    const probe = (host, origin = 'https://' + host) => new Promise((resolve, reject) => {
      const req = get(local, { agent: false, headers: { host, origin } }, res => {
        let body = ''
        res.on('data', bytes => { body += bytes })
        res.on('end', () => resolve([res.statusCode, body.includes('dsh-device-pairing')]))
        res.on('error', reject)
      })
      req.setTimeout(3000, () => req.destroy(Error('test timeout')))
      req.on('error', reject)
    })
    // The async Remote provider may still be re-registering its 401 page when
    // Connection has resumed admission. Never accept a non-401 during recovery.
    async function pairing(host) {
      for (let i = 0; i < 40; i++) {
        const [status, hasPairing] = await probe(host)
        assert.equal(status, 401)
        if (hasPairing) return
        await delay(25)
      }
      assert.fail('pairing page did not recover')
    }
    const post = (body, peer = ctx.connection.browserPeer) => ctx.connection.createSharedFetchHandler('/api').fetch(
      new Request(local + '/api/xpen/preferences', { method: 'POST', body: JSON.stringify(body), headers: {
        host: new URL(local).host, origin: local, 'content-type': 'application/json', 'x-xpen-settings': '1',
      } }), peer)
    const owner = async body => {
      const response = await post(body)
      assert.equal(response.status, 200, 'owner settings route must survive a Connection reload')
      return response.json()
    }
    const update = async hosts => {
      const state = await owner({ op: 'hosts' })
      assert.ok(!state.error, state.error)
      const request = { ...state, op: 'applyHosts', enabled: !!hosts.length, hosts }
      assert.equal((await post(request, { principal: { kind: 'guest' } })).status, 403)
      const result = await owner(request)
      assert.ok(!result.error, result.error)
      assert.deepEqual(result.hosts, hosts)
      const fresh = await owner({ op: 'hosts' })
      assert.deepEqual(fresh.hosts, hosts)
      assert.equal(fresh.version, result.version)
      assert.notEqual(fresh.instance, state.instance, 'Connection must re-register the settings route')
      // Even with the current version, the old form must not modify the new route.
      const stale = { ...request, version: fresh.version, enabled: true, hosts: ['stale.example.test'] }
      assert.equal((await owner(stale)).error, 'hostsConflict')
      assert.deepEqual(await owner({ op: 'hosts' }), fresh)
    }
    assert.deepEqual(await probe(hostname), [403, false])
    assert.deepEqual(await probe('existing.example.test'), [401, true])
    await update([hostname, 'port.example.test:8443'])
    await pairing(hostname)
    assert.deepEqual(await probe('existing.example.test'), [401, true])
    assert.deepEqual(await probe('port.example.test:8443'), [401, true])
    assert.deepEqual(await probe('port.example.test:8888'), [403, false])
    assert.deepEqual(await probe('other.example.test'), [403, false])
    assert.deepEqual(await probe(hostname, 'https://other.example.test'), [403, false])
    await update([hostname])
    await pairing(hostname)
    assert.deepEqual(await probe('port.example.test:8443'), [403, false])
    assert.deepEqual(await probe('existing.example.test'), [401, true])
    await update([])
    assert.deepEqual(options.config, original)
    assert.deepEqual(await probe(hostname), [403, false])
    await pairing('existing.example.test')
    console.log(profile + ': 403 -> 401 pairing -> 403; partial revoke, stale form, port, origin, guest and CLI hosts OK')
  } finally { await ctx.fiber.dispose() }
}

for (const profile of ['desktop', 'web']) await exercise(profile)
