import { createRequire } from 'node:module'
import { join } from 'node:path'

const requireHost = createRequire(process.env.DSH_INSTALL_DIR
  ? join(process.env.DSH_INSTALL_DIR, 'package.json') : import.meta.url)
const z = requireHost('@deepseek-ai/schemastery')

// This row has no Web dependency and never reads a key or opens a connection.
export const name = 'dsh-xpen-settings'
export const Config = z.object({
  server: z.string().max(259).default('').volatile(),
  clientName: z.string().max(255).default('').volatile(),
  secretKeyEnv: z.string().pattern(/^[A-Za-z_][A-Za-z0-9_]*$/).default('XPEN_DSH_SECRET_KEY').volatile(),
})

export function apply(ctx, config) {
  ctx.provide('xPenPreferences', {
    read: () => ({
      server: config.server.get(),
      clientName: config.clientName.get(),
      secretKeyEnv: config.secretKeyEnv.get(),
    }),
  })
}
