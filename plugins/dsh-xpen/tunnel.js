import { createRequire } from 'node:module'
import { join } from 'node:path'
import { portSchema, startBridge } from './bridge.js'

// 用当前 Host 的配置库，避免本地链接包加载另一份 Schemastery。
const requireHost = createRequire(process.env.DSH_INSTALL_DIR
  ? join(process.env.DSH_INSTALL_DIR, 'package.json') : import.meta.url)
const z = requireHost('@deepseek-ai/schemastery')

export const name = 'dsh-xpen'
export const inject = ['webServer', 'webApp', 'connection']
export const Config = z.object({
  server: z.string(),
  clientName: z.string(),
  publicPort: portSchema(z),
  secretKeyEnv: z.string(),
})

// A manual Web patch is one complete source, never mixed with GUI values.
export function resolvePreferences(ctx, config) {
  if (config.server !== undefined || config.clientName !== undefined || config.publicPort !== undefined || config.secretKeyEnv !== undefined) {
    if (!config.server || !config.clientName) throw new Error('xPen: 手动配置须同时提供 server 和 clientName')
    return { server: config.server, clientName: config.clientName, publicPort: config.publicPort,
      secretKeyEnv: config.secretKeyEnv ?? 'XPEN_DSH_SECRET_KEY' }
  }
  const saved = ctx.get('xPenPreferences')?.read()
  if (!saved?.server || !saved.clientName) throw new Error('xPen: 请先在「插件 → xPen 远程连接 → 设置」保存连接参数')
  return saved
}

export async function apply(ctx, config) {
  const options = resolvePreferences(ctx, config)
  await ctx.effect(() => startBridge(ctx, options), 'dsh-xpen: managed Web tunnel')
}
