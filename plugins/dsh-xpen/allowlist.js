import { createHash } from 'node:crypto'
import { isIP } from 'node:net'

const startup = 'ctx.webStartup.trustedHosts'
const prefix = '/*dsh-xpen:v1*/[...'
const suffix = ':[])]'
const connection = '@deepseek-ai/dsh-client-connection'

// DSH accepts bare authorities, not URLs. Reject input the URL parser would silently
// reinterpret (including shorthand IPs, non-canonical IPv6 and zero-padded ports).
function authority(value) {
  if (typeof value !== 'string' || value.length > 259) throw new Error('host')
  const m = /^(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::([1-9]\d{0,4}))?$/i.exec(value)
  if (!m || Number(m[2]) > 65535) throw new Error('host')
  const host = m[1].toLowerCase()
  if (host.length > 253 || new URL('http://' + host).hostname !== host) throw new Error('host')
  if (host === 'localhost' || host.endsWith('.localhost') || host === '0.0.0.0' || host.startsWith('[::ffff:') ||
      host === '[::]' || host === '[::1]' || (isIP(host) === 4 && host.startsWith('127.'))) throw new Error('host')
  if (!host.startsWith('[') && !host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw new Error('host')
  }
  return value.toLowerCase()
}

function normalize(hosts) {
  if (!Array.isArray(hosts) || !hosts.length || hosts.length > 32) throw new Error('hosts')
  return [...new Set(hosts.map(authority))]
}

// Keep the original source and our additions in ONE ConfigEditor transaction. In
// particular never replace --trusted-host with a snapshot of this launch's flags.
// The loader owns evaluation. Only emit a fixed template with validated JSON data;
// never splice an arbitrary expression, URL or user-supplied profile name into it.
function baseText(base) {
  if (base === undefined) return '/*unset*/[]'
  if (base?.__jsExpr === startup && Object.keys(base).length === 1) return startup
  if (Array.isArray(base) && base.every(s => typeof s === 'string' && /^[a-z0-9.\[\]:_-]+$/i.test(s))) return JSON.stringify(base)
  throw new Error('custom')
}

function separator(profile) {
  // ConfigEditor may target an existing shared home override. Never grant
  // another profile access, even when that override is shared.
  if (profile !== 'desktop' && profile !== 'web') throw new Error('profile')
  return `,...(ctx.get('profileContext')?.name==='${profile}'?`
}

function encode(base, profile, hosts) {
  return prefix + baseText(base) + separator(profile) + JSON.stringify(hosts) + suffix
}

function decode(raw, profile) {
  const split = separator(profile)
  const text = raw?.__jsExpr
  if (typeof text !== 'string' || !text.startsWith(prefix)) {
    baseText(raw) // Unknown dynamic policies must remain untouched.
    return { base: raw, hosts: [] }
  }
  const pos = text.indexOf(split)
  if (pos < 0 || Object.keys(raw).length !== 1) throw new Error('custom')
  const original = text.slice(prefix.length, pos)
  const base = original === startup ? { __jsExpr: startup } : original === '/*unset*/[]' ? undefined : JSON.parse(original)
  const hosts = normalize(JSON.parse(text.slice(pos + split.length, -suffix.length)))
  if (text !== encode(base, profile, hosts)) throw new Error('custom')
  return { base, hosts }
}

function revision(raw) {
  return createHash('sha256').update(JSON.stringify(raw) ?? 'unset').digest('hex')
}

function policy(config) {
  if (config !== undefined && (!config || typeof config !== 'object' || Array.isArray(config) || Object.hasOwn(config, '__jsExpr'))) {
    throw new Error('custom')
  }
  return config?.trustedHosts
}

export function createAllowlist(editor, profile) {
  function row() {
    const rows = editor?.entries().filter(item => item.options.id === 'connection' && item.options.name === connection)
    return rows?.length === 1 ? rows[0] : undefined
  }

  function status() {
    const entry = row()
    if (!entry) return { error: 'hostsUnavailable' }
    try {
      const raw = policy(entry.options.config)
      return { hosts: decode(raw, profile).hosts, version: revision(raw) }
    } catch { return { error: 'hostsCustom' } }
  }

  async function apply({ enabled, hosts, version }) {
    const entry = row()
    if (!entry) return { error: 'hostsUnavailable' }
    let wanted
    try {
      if (enabled === true) wanted = normalize(hosts)
      else if (enabled === false && Array.isArray(hosts) && !hosts.length) wanted = []
      else return { error: 'hostsInvalid' }
    } catch { return { error: 'hostsInvalid' } }
    let reason = 'hostsFailed'
    try {
      await editor.edit(entry, current => {
        const raw = policy(current)
        if (revision(raw) !== version) {
          reason = 'hostsConflict'
          throw new Error('stale allowlist')
        }
        const { base } = decode(raw, profile)
        const next = { ...current }
        if (wanted.length) next.trustedHosts = { __jsExpr: encode(base, profile, wanted) }
        else if (base === undefined) delete next.trustedHosts
        else next.trustedHosts = base
        return next
      })
    } catch { return { error: reason } }
    const saved = status()
    return JSON.stringify(saved.hosts) === JSON.stringify(wanted) ? saved : { error: 'hostsUncertain' }
  }
  return { status, apply }
}
