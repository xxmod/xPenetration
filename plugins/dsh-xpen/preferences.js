import { createRequire } from 'node:module'
import { join } from 'node:path'
import { portSchema } from './bridge.js'
import { createVault, slotPattern } from './vault.js'
import { preferencesRoute } from './settings-api.js'
import { createAllowlist } from './allowlist.js'

const requireHost = createRequire(process.env.DSH_INSTALL_DIR
  ? join(process.env.DSH_INSTALL_DIR, 'package.json') : import.meta.url)
const z = requireHost('@deepseek-ai/schemastery')

// This row never starts the tunnel. The slot is a random local record locator, not a key.
export const name = 'dsh-xpen-settings'
export const Config = z.object({
  server: z.string().max(259).default('').volatile(),
  clientName: z.string().max(255).default('').volatile(),
  publicPort: portSchema(z).default('').volatile(),
  secretKeyEnv: z.string().pattern(/^[A-Za-z_][A-Za-z0-9_]*$/).default('XPEN_DSH_SECRET_KEY').volatile(),
  secretSource: z.string().pattern(/^(?:secure|env)?$/).default('').volatile(),
  credentialId: z.string().pattern(slotPattern).default('').volatile(),
})

export function apply(ctx, config) {
  const read = () => {
    const server = config.server.get()
    const clientName = config.clientName.get()
    const publicPort = String(config.publicPort.get())
    const secretKeyEnv = config.secretKeyEnv.get()
    const credentialId = config.credentialId.get()
    const legacy = server || clientName || secretKeyEnv !== 'XPEN_DSH_SECRET_KEY' ||
      Object.hasOwn(ctx.fiber.entry?.options?.config ?? {}, 'secretKeyEnv')
    const secretSource = config.secretSource.get() || (credentialId ? 'secure' : legacy ? 'env' : '')
    return { server, clientName, publicPort, secretKeyEnv, secretSource, credentialId }
  }
  ctx.provide('xPenPreferences', { read })
  // Editing trustedHosts remounts Connection. The settings namespace belongs
  // to this long-lived row and must not be registered again for each transport.
  ctx.inject(['settings'], host => {
    host.settings.configure({ auto: false }, ctx.fiber)
  })
  ctx.inject(['connection', 'settings'], host => {
    const profile = host.get('profileContext')
    // Only the Electron-owned child can accept Desktop's origin-stripped forwarding.
    const desktopOrigin = profile?.name === 'desktop' && process.versions.electron && process.connected
      ? () => host.get('webServer')?.getOrigin() : undefined
    host.connection.fetch.register(preferencesRoute(host.settings, read, createVault(profile), {
      profile: profile?.name, desktopOrigin, allowlist: createAllowlist(host.get('configEditor'), profile?.name),
    }))
  })
}
