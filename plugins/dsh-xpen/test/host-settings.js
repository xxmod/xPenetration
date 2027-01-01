// Run with the installed Electron CLI runtime, with an isolated profile and no listening socket.
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtemp, mkdir, readdir, readFile, rm } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import * as plugin from '../index.js'
import { Config as TunnelConfig, resolvePreferences } from '../tunnel.js'
import { createVault } from '../vault.js'

const requireHost = createRequire(join(process.env.DSH_INSTALL_DIR, 'package.json'))
const { Context } = requireHost('@deepseek-ai/cordis')
const { Loader } = requireHost('@deepseek-ai/cordis-plugin-loader')
const { SettingsForms } = requireHost('@deepseek-ai/dsh-settings')
const temp = await mkdtemp(join(tmpdir(), 'xpen-host-'))
const ctx = new Context()
const origin = 'http://127.0.0.1:3080'
const route = origin + '/api/xpen/preferences'
const ns = 'dsh-xpen-settings'
const profile = join(temp, 'web')
const local = join(temp, 'local')
const initial = { server: 'service.example:7000', clientName: 'client' }
const freshKey = () => randomBytes(2048).toString('hex')

async function run() {
  await mkdir(profile)
  await mkdir(local)
  Object.assign(process.env, { DSH_PROFILE_DIR: profile, DSH_PROFILE: 'web', DSH_HOME: temp })
  // Real settings service, in-memory editor. No user profile or real credential file is opened.
  let entry
  ctx.provide('profileContext', { home: temp, dir: profile, name: 'web' })
  const loader = new Loader(ctx)
  loader.builtins.xpen = plugin
  ctx.provide('configEditor', {
    entries: () => entry ? [entry] : [],
    configuration: () => entry ? [{ entry, inherited: {}, override: entry.options.config }] : [],
    async edit(row, change) {
      const next = change(row.options.config, {})
      await row.update({ config: next })
    },
  })
  await ctx.plugin(SettingsForms)
  await ctx.plugin(requireHost('@deepseek-ai/dsh-client-connection'), {})
  // Loader initialization may pin a native addon in its own Windows cache until process exit.
  // Only redirect the plugin's storage after the Harness runtime has initialized.
  process.env.LOCALAPPDATA = local
  // The Host supplies profileContext; the shell's DSH_* variables need not exist here.
  delete process.env.DSH_PROFILE
  delete process.env.DSH_PROFILE_DIR
  await loader.root.create({ id: ns, name: 'cordis:xpen', config: initial })
  await loader.await()
  entry = loader.store[ns]
  const originalRead = ctx.get('xPenPreferences').read
  const handler = ctx.connection.createSharedFetchHandler('/api')
  const post = (body, peer = ctx.connection.browserPeer) => handler.fetch(new Request(route, {
    method: 'POST', headers: { origin, host: new URL(origin).host, 'content-type': 'application/json', 'x-xpen-settings': '1' },
    body: JSON.stringify(body),
  }), peer)
  const status = async () => (await post({ op: 'status' })).json()
  const save = async (s, changes) => (await post({ op: 'save', revision: s.revision, instance: s.instance, ...s.value, ...changes })).json()
  assert.equal((await post({ op: 'status' }, { principal: { kind: 'guest' } })).status, 403)
  assert.equal(resolvePreferences(ctx, {}).secretSource, 'env')
  assert.equal(resolvePreferences(ctx, TunnelConfig({})).publicPort, '')
  assert.equal(resolvePreferences(ctx, TunnelConfig({ ...initial, publicPort: 18443 })).publicPort, 18443)
  assert.throws(() => resolvePreferences(ctx, { publicPort: 18443 }))
  assert.equal(resolvePreferences(ctx, initial).secretKeyEnv, 'XPEN_DSH_SECRET_KEY')
  assert.throws(() => resolvePreferences(ctx, { server: initial.server }))
  const before = await status()
  assert.equal(before.profile, 'web')
  assert.equal(before.value.secretSource, 'env')
  assert.equal(before.available, true)
  console.log('Cordis + owner-only Connection route, legacy and manual precedence: OK')
  const input = freshKey()
  const first = await save(before, { publicPort: '18443', secretSource: 'secure', action: 'replace', input })
  assert.ok(!first.error, first.error || 'save failed')
  assert.ok(first.revision > before.revision, 'settings revision did not advance')
  assert.ok(entry.options.config.credentialId, 'editor did not receive locator')
  assert.ok(resolvePreferences(ctx, {}).credentialId, 'live preference lacks locator')
  assert.ok(first.hasRecord, 'status did not see the new locator')
  assert.ok(first.configured, 'stored record not readable')
  const snapshot = await status()
  assert.ok(!JSON.stringify([snapshot, first, ctx.settings.describe(), entry.options]).includes(input))
  const selected = resolvePreferences(ctx, {})
  assert.equal(selected.secretSource, 'secure')
  assert.equal(selected.publicPort, '18443')
  assert.equal(snapshot.value.publicPort, '18443')
  assert.equal(resolvePreferences(ctx, initial).publicPort, undefined)
  assert.ok(await createVault(ctx.get('profileContext')).read(selected.credentialId) === input)
  Object.assign(process.env, { DSH_PROFILE_DIR: profile, DSH_PROFILE: 'web' })
  assert.ok(await createVault().read(selected.credentialId) === input)
  const paths = (await readdir(local, { recursive: true })).filter(p => p.endsWith('.dpapi'))
  assert.equal(paths.length, 1)
  const bytes = await readFile(join(local, paths[0]))
  assert.ok(!bytes.includes(Buffer.from(input)) && !bytes.includes(Buffer.from(input, 'utf16le')))
  console.log('4096-byte random key, encrypted file, snapshot redaction and fresh reader: OK')
  process.env.DSH_PROFILE = 'desktop'
  await assert.rejects(createVault().read(selected.credentialId))
  process.env.DSH_PROFILE = 'web'
  const kept = await save(snapshot, { publicPort: '', action: 'keep' })
  assert.equal(resolvePreferences(ctx, {}).publicPort, '')
  assert.ok(kept.configured && resolvePreferences(ctx, {}).credentialId === selected.credentialId)
  const replacement = freshKey()
  const changed = await save(kept, { action: 'replace', input: replacement })
  assert.ok(changed.configured && await createVault().read(resolvePreferences(ctx, {}).credentialId) === replacement)
  await assert.rejects(createVault().read(selected.credentialId))
  assert.equal((await save(kept, { action: 'clear', confirmed: true })).error, 'conflict')
  const cleared = await save(changed, { action: 'clear', confirmed: true })
  assert.ok(!cleared.error && !cleared.configured && !cleared.hasRecord && cleared.value.secretSource === 'secure')
  assert.ok(!(await readdir(local, { recursive: true })).some(p => p.endsWith('.dpapi')))
  console.log('Separate namespaces, keep, replace, conflict and confirmed deletion: OK')
  assert.equal(ctx.get('xPenPreferences').read, originalRead)
  await entry.update({ disabled: true })
  entry = undefined
  assert.equal((await post({ op: 'status' })).status, 404)
  console.log('Route disposal: OK')
}
try { await run() } finally {
  await ctx.fiber.dispose()
  if (resolve(temp).startsWith(join(resolve(tmpdir()), 'xpen-host-'))) await rm(temp, { recursive: true, force: true })
}
