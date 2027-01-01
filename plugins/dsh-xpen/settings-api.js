import { randomUUID } from 'node:crypto'
import { validateConnection, validKey } from './bridge.js'

const ns = 'dsh-xpen-settings'
const fields = ['server', 'clientName', 'secretSource', 'secretKeyEnv']
const fail = error => ({ error })

// Exact Connection Fetch routes are owner-only, behind DSH authentication and Host/Origin
// checks. Require a same-origin JSON POST as well; never place input in URLs or diagnostics.
export function preferencesRoute(settings, read, vault) {
  const instance = randomUUID()
  const profile = process.env.DSH_PROFILE || '—'
  const revision = () => settings.describe({ redactSecrets: true }).find(row => row.ns === ns)?.revision
  let busy = false

  async function status() {
    const version = revision()
    if (!Number.isInteger(version)) return fail('unavailable')
    const { server, clientName, secretSource, secretKeyEnv, credentialId } = read()
    let available = false
    let configured = false
    if (vault) {
      try {
        await vault.check(credentialId)
        available = true
        configured = !!credentialId
      } catch {
        // A missing/copied/corrupt record can be replaced, never read from the environment.
        if (credentialId) try { await vault.check(''); available = true } catch {}
      }
    }
    if (version !== revision()) return fail('conflict')
    return { profile, instance, revision: version, writable: settings.writable === true,
      available, configured, hasRecord: !!credentialId, fresh: !secretSource,
      value: { server, clientName, secretKeyEnv, secretSource: secretSource || (available ? 'secure' : '') } }
  }

  async function save(body) {
    if (settings.writable !== true) return fail('readOnly')
    if (body.instance !== instance || !Number.isInteger(body.revision) || body.revision !== revision()) return fail('conflict')
    const current = read()
    const { server, clientName, secretSource, secretKeyEnv, action } = body
    if (!['env', 'secure'].includes(secretSource) || !['keep', 'replace', 'clear'].includes(action)) return fail('invalid')
    const next = { server, clientName, secretSource, secretKeyEnv: secretSource === 'env' ? secretKeyEnv : current.secretKeyEnv }
    try { validateConnection(next) } catch { return fail('invalid') }
    if (action === 'replace' ? !validKey(body.input) : Object.hasOwn(body, 'input')) return fail('invalidKey')
    if (action !== 'keep' && (secretSource !== 'secure' || !vault)) return fail('unsupported')
    if (action === 'clear' && (!current.credentialId || body.confirmed !== true)) return fail('invalid')
    if (secretSource === 'secure' && action === 'keep' && current.secretSource !== 'secure') {
      if (!current.credentialId || !vault) return fail('needKey')
      try { await vault.check(current.credentialId) } catch { return fail('needKey') }
    }
    // A new immutable, profile-bound encrypted file is staged FIRST. The single DSH CAS below
    // publishes the new locator alongside the public values. A conflict cannot overwrite the
    // old key. Even a key-only change advances the same revision as a normal config edit.
    const ops = fields.filter(k => next[k] !== current[k]).map(k => ({ op: 'set', path: [k], value: next[k] }))
    let staged = ''
    if (action !== 'keep') {
      if (action === 'replace') {
        try { staged = await vault.stage(body.input) } catch { return fail('storageFailed') }
      }
      ops.push({ op: 'set', path: ['credentialId'], value: staged })
    }
    try {
      if (ops.length) await settings.mutate(ns, ops, body.revision)
    } catch {
      if (staged && read().credentialId !== staged) {
        try { await vault.remove(staged) } catch { return fail('cleanupFailed') }
      }
      return fail(revision() !== body.revision ? 'conflict' : 'failed')
    }
    // Never retire the old record if a higher layer or remount hid the committed change.
    if (action !== 'keep' && read().credentialId !== staged) return fail('uncertain')
    let cleanupFailed = false
    if (action !== 'keep' && current.credentialId) {
      try { await vault.remove(current.credentialId) } catch { cleanupFailed = true }
    }
    try {
      const result = await status()
      return result.error ? fail('uncertain') : { ...result, cleanupFailed }
    } catch { return fail('uncertain') }
  }

  async function dispatch(req) {
    if (!req.headers.get('origin') || !req.headers.get('host')) return fail('insecure')
    const origin = new URL(req.headers.get('origin'))
    if (origin.host !== new URL(origin.protocol + '//' + req.headers.get('host')).host || (origin.protocol !== 'https:' &&
      !(origin.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(origin.hostname)))) return fail('insecure')
    if (req.headers.get('content-type') !== 'application/json' || req.headers.get('x-xpen-settings') !== '1') return fail('invalid')
    const text = await req.text()
    if (text.length > 32768) return fail('invalid')
    const body = JSON.parse(text)
    if (body.op === 'status') return status()
    if (body.op !== 'save') return fail('invalid')
    if (busy) return fail('conflict')
    busy = true
    try { return await save(body) } finally { busy = false }
  }
  return {
    path: '/api/xpen/preferences', methods: ['POST'], requestBody: 'buffered',
    async fetch(req) {
      let result
      try { result = await dispatch(req) } catch { result = fail('failed') }
      return Response.json(result, { headers: { 'Cache-Control': 'no-store' } })
    },
  }
}
