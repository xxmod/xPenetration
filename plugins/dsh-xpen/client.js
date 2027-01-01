window.__ModuleLoader__.load({
  id: '@xpenetration/dsh-xpen',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const fields = ['server', 'clientName', 'publicPort', 'secretSource', 'secretKeyEnv']
    const examples = { server: 'tunnel.example.com:7000', clientName: 'office-dsh', secretKeyEnv: 'XPEN_DSH_SECRET_KEY' }
    const messages = {
      zh: {
        title: '连接参数', profile: '当前配置档：', scope: '保存不会启动或重连隧道。下次启动时读取，手动隧道配置优先。',
        desktop: '这里只保存到 Desktop。要连接独立 Web，请在该 Web 的插件设置中单独填写密钥。',
        clientKey: '客户端密钥', keyHelp: '由当前主机的 Windows 用户加密保存。已保存的密钥不可查看。',
        advanced: '高级设置', source: '密钥来源', secure: '安全存储（Windows DPAPI）', env: '环境变量',
        envActive: '使用环境变量。可在「高级设置」中切换或修改变量名。', envKeep: '切换来源不会删除已保存的密钥。',
        configured: '已配置', setKey: '输入客户端密钥', newKey: '输入新密钥，留空保留原密钥',
        show: '显示', hide: '隐藏', replace: '更换密钥', remove: '清除密钥', cancel: '取消',
        askClear: '清除当前配置档的密钥？保存后无法恢复，下一次启动前需要重新填写。',
        confirm: '确认清除', pending: '将在保存时清除密钥', undoClear: '取消清除', retry: '重新读取',
        needKey: '请填写客户端密钥，或在高级设置中明确选择环境变量。', invalid: '请检查控制端点、客户端名称、映射端口和密钥来源。',
        invalidKey: '密钥必须为非空单行文本，最多 4096 字节。', insecure: '无法确认请求来源。请从 Desktop 主窗口、HTTPS 或本机回环地址打开设置。',
        desktopRejected: 'Desktop 无法验证本机连接。若刚更新插件，请完全退出并重新启动 Desktop，再打开设置。',
        restart: '插件宿主尚未加载映射端口设置。请完全退出并重启当前 DSH 实例，再打开设置。',
        unsupported: '当前主机无法使用安全存储。不会保存明文或自动切换来源，可在高级设置中选择环境变量。',
        missing: '当前配置档的密钥缺失或无法解密。请重新输入或明确切换来源。',
        choose: '尚未选择密钥来源。请展开「高级设置」选择。',
        uncertain: '未能确认保存结果。请重新读取配置核对后再操作。',
        storageFailed: '安全存储写入失败，未切换密钥。请检查 Windows 用户权限。',
        cleanupFailed: '有旧的加密记录未能删除。请重新读取配置并检查本机存储权限。',
        server: '控制端点', serverHelp: '填写域名或 IP 和控制端口，不是浏览器登录网址。',
        serverError: '请输入主机和 1–65535 的端口，例如 tunnel.example.com:7000 或 [::1]:7000。',
        clientName: '客户端名称', clientNameHelp: '与 xPen 服务端分配的名称一致。',
        clientNameError: '请输入 1–255 字节的名称，仅限字母、数字、点、下划线和短横线。',
        publicPort: '映射端口（可选）', autoPort: '自动',
        publicPortHelp: '反向代理连接的 xPen 服务端端口，例如 18443。留空时用 DSH 对外网址的端口，未配置网址则用本机监听端口。',
        publicPortError: '请留空或输入 1–65535 的整数，不能与控制端口相同。',
        secretKeyEnv: '密钥环境变量名', secretKeyEnvHelp: '只填变量名，不要粘贴密钥。请在运行 Web 的主机上设置变量值。',
        secretKeyEnvError: '请输入环境变量名，以英文字母或下划线开头，后续可含数字。',
        save: '保存配置', discard: '撤销修改', saving: '正在保存…', saved: '配置已保存，未改变连接状态。',
        dirty: '有未保存的修改', loading: '正在读取配置…', unavailable: '无法读取配置。请确认设置组件已启用，并用所有者身份打开。',
        readOnly: '当前配置档只读，无法保存。', failed: '未保存。请检查写入权限和启动参数，草稿已保留。',
        conflict: '配置已在别处更改。请先保留需要的内容，再点「撤销修改」载入最新值。',
        transfer: '在另一个配置档中使用', transferHelp: 'Desktop 与 Web 不会自动同步。下方是已保存的设置，不含密钥，也不会启用隧道。',
        web: '请在目标实例的「组件」中启用「xPen Web 隧道」。本机回环可用 HTTP；由远端反向代理提供 HTTPS 时，请限制映射端口仅供反代访问。',
        hostsTitle: '外部访问白名单', hostsSwitch: '允许指定主机访问（点击应用后生效）', hostsLabel: '浏览器访问的域名或 IP',
        hostsHelp: '每行一个，最多 32 个。只填主机，不带 https:// 或路径。非默认端口写成域名:端口；省略端口时匹配该主机的所有端口。',
        hostsScope: '独立应用到本配置档的 DSH，不仅限于隧道。保留登录、同源检查及原有名单。应用时连接可能短暂中断。',
        hostsRevoke: '关闭并应用会移除 xPen 增加的全部主机。停止隧道或卸载插件不会撤销授权。',
        hostsApply: '应用白名单', hostsDisable: '移除 xPen 授权', hostsSaved: '白名单已应用。', hostsRemoved: '已移除 xPen 添加的主机。',
        hostsPending: '请先保存或撤销上方的连接参数修改。', hostsInvalid: '请填 1–32 个有效外部主机，每行一个。不支持通配符、网址、回环地址或无效端口。',
        hostsLocal: '请在 Desktop 主窗口或通过本机回环地址打开已登录的 Web 设置来管理白名单。',
        hostsCustom: '现有可信主机使用自定义表达式或其他配置档的规则，无法安全合并。请在原配置处管理。',
        hostsUnavailable: '当前宿主不支持白名单编辑。若刚更新，请完全退出并重启 DSH。',
        hostsConflict: '白名单或连接已更新。请先复制要保留的草稿，再重新读取。',
        hostsFailed: '白名单未能应用。请检查配置档权限和启动覆盖项，再重新读取。',
        hostsUncertain: '连接可能已重载，暂不能确认结果。请恢复连接后重新读取并核对。',
      },
      en: {
        title: 'Connection details', profile: 'Current profile: ', scope: 'Saving never starts or reconnects a tunnel. Manual tunnel options take precedence on the next start.',
        desktop: 'This saves to Desktop only. For a separate Web instance, enter the key in that Web instance’s plugin settings.',
        clientKey: 'Client key', keyHelp: 'Encrypted for the Windows user on this host. A saved key cannot be displayed.',
        advanced: 'Advanced settings', source: 'Key source', secure: 'Secure storage (Windows DPAPI)', env: 'Environment variable',
        envActive: 'Using an environment variable. Change its name or source under Advanced settings.', envKeep: 'Changing the source does not delete the stored key.',
        configured: 'Configured', setKey: 'Enter client key', newKey: 'Enter a new key or leave blank to keep the current one',
        show: 'Show', hide: 'Hide', replace: 'Replace key', remove: 'Clear key', cancel: 'Cancel',
        askClear: 'Clear this profile’s key? Saving makes this irreversible. Enter a key before the next start.',
        confirm: 'Confirm removal', pending: 'Key will be cleared on save', undoClear: 'Keep key', retry: 'Reload',
        needKey: 'Enter a client key or explicitly choose the environment variable under Advanced settings.', invalid: 'Check the endpoint, client name, mapped port and key source.',
        invalidKey: 'Use one non-blank line of up to 4096 bytes.', insecure: 'Could not verify the request origin. Open settings in the main Desktop window, over HTTPS or on loopback.',
        desktopRejected: 'Desktop could not verify the local connection. If you just updated the plugin, quit and restart Desktop, then reopen settings.',
        restart: 'The plugin host has not loaded the mapped port setting. Fully quit and restart this DSH instance, then reopen settings.',
        unsupported: 'Secure storage is unavailable on this host. No plaintext or automatic fallback. You can select an environment variable under Advanced settings.',
        missing: 'The stored key is missing or unreadable in this profile. Enter it again or explicitly change the source.',
        choose: 'No key source selected. Choose one under Advanced settings.',
        uncertain: 'Save result unknown. Reload and check the settings before trying again.',
        storageFailed: 'Secure storage failed. The key was not switched. Check Windows user permissions.',
        cleanupFailed: 'An old encrypted record could not be removed. Reload and check local storage permissions.',
        server: 'Control endpoint', serverHelp: 'Enter the host or IP and control port, not the browser sign-in URL.',
        serverError: 'Enter a host and port (1–65535), such as tunnel.example.com:7000 or [::1]:7000.',
        clientName: 'Client name', clientNameHelp: 'Use the name assigned on the xPen server.',
        clientNameError: 'Use 1–255 bytes of letters, digits, periods, underscores or hyphens.',
        publicPort: 'Mapped port (optional)', autoPort: 'Automatic',
        publicPortHelp: 'Port your proxy connects to on the xPen server, e.g. 18443. Leave blank to use the DSH public URL port, or the local listener port if no URL is set.',
        publicPortError: 'Leave blank or enter an integer from 1 to 65535 different from the control port.',
        secretKeyEnv: 'Key environment variable', secretKeyEnvHelp: 'Enter the variable name only, never the key. Set its value on the Web host.',
        secretKeyEnvError: 'Use a variable name starting with a letter or underscore, followed by letters, digits or underscores.',
        save: 'Save settings', discard: 'Discard changes', saving: 'Saving…', saved: 'Saved. Connection state unchanged.',
        dirty: 'Unsaved changes', loading: 'Loading settings…', unavailable: 'Settings unavailable. Check that the settings component is on and open this page as the owner.',
        readOnly: 'This profile is read-only.', failed: 'Not saved. Check permissions and startup overrides. Your draft is still here.',
        conflict: 'Settings changed elsewhere. Keep any edits you need, then discard changes to load the latest values.',
        transfer: 'Use in another profile', transferHelp: 'Desktop and Web do not sync. These saved settings contain no key and do not enable the tunnel.',
        web: 'Enable the xPen Web tunnel under Components on the target instance. Loopback HTTP is supported. If a remote proxy handles HTTPS, restrict the mapped port to that proxy.',
        hostsTitle: 'External access allowlist', hostsSwitch: 'Allow selected hosts (apply to take effect)', hostsLabel: 'Browser hostnames or IP addresses',
        hostsHelp: 'One per line, up to 32. Omit https:// and paths. Use host:port for a custom port. A host without a port matches all its ports.',
        hostsScope: 'Applies separately to DSH in this profile, not just the tunnel. Sign-in, origin checks and existing hosts stay in place. Applying may briefly disconnect clients.',
        hostsRevoke: 'Switch off and apply to remove all xPen additions. Stopping the tunnel or uninstalling does not revoke them.',
        hostsApply: 'Apply allowlist', hostsDisable: 'Remove xPen grants', hostsSaved: 'Allowlist applied.', hostsRemoved: 'Removed hosts added by xPen.',
        hostsPending: 'Save or discard the connection changes above first.', hostsInvalid: 'Enter 1–32 external hosts, one per line. No wildcards, URLs, loopback addresses or invalid ports.',
        hostsLocal: 'Manage the allowlist from the main Desktop window or a signed-in Web page on loopback.',
        hostsCustom: 'A custom expression or another profile manages trusted hosts. Edit that configuration instead.',
        hostsUnavailable: 'Allowlist editing is unavailable. If you just updated, fully quit and restart DSH.',
        hostsConflict: 'The allowlist or connection changed. Copy any draft you need, then reload.',
        hostsFailed: 'Could not apply the allowlist. Check permissions and startup overrides, then reload.',
        hostsUncertain: 'The connection may have reloaded. Reconnect and reload to check the result.',
      },
    }

    function validEndpoint(text) {
      const m = /^(\[[\da-fA-F:.]+\]|[a-zA-Z0-9.-]+):(\d{1,5})$/.exec(text)
      if (!m || +m[2] < 1 || +m[2] > 65535) return false
      const host = m[1]
      if (host.startsWith('[')) {
        try { return new URL('https://' + host).hostname.startsWith('[') } catch { return false }
      }
      if (/^[\d.]+$/.test(host)) {
        const ip = host.split('.')
        return ip.length === 4 && ip.every(s => /^(0|[1-9]\d{0,2})$/.test(s) && +s < 256)
      }
      return host.length <= 253 && host.split('.').every(s => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(s))
    }

    function errors(value) {
      const port = value.publicPort ?? ''
      return {
        server: !validEndpoint(value.server),
        clientName: !/^[\p{L}\p{N}_.-]+$/u.test(value.clientName) || new TextEncoder().encode(value.clientName).length > 255,
        publicPort: port !== '' && (!/^\d{1,5}$/.test(port) || +port < 1 || +port > 65535 || +port === Number(value.server.split(':').at(-1))),
        secretKeyEnv: value.secretSource === 'env' && !/^[A-Za-z_][A-Za-z0-9_]*$/.test(value.secretKeyEnv),
      }
    }

    const css = `
      .xpen-ui { color:var(--dsw-alias-label-primary); font-size:14px; line-height:1.55; container-type:inline-size }
      .xpen-ui h3 { margin:0 0 4px; font-size:16px; font-weight:600 }
      .xpen-ui p, .xpen-ui small { display:block; margin:0; font-size:13px; color:var(--dsw-alias-label-secondary) }
      .xpen-ui .xp-field { display:grid; gap:6px 20px; grid-template-columns:minmax(160px,1fr) minmax(200px,1.15fr); align-items:center; padding:18px 0; border-bottom:1px solid var(--dsw-alias-border-l1) }
      .xpen-ui label { font-weight:500; cursor:text } .xpen-ui small { margin-top:3px; font-weight:400 }
      .xpen-ui input, .xpen-ui textarea, .xpen-ui select { box-sizing:border-box; width:100%; min-width:0; padding:9px 12px; border:1px solid var(--dsw-alias-border-l2); border-radius:9px; background:var(--dsw-alias-bg-base); color:inherit; font:inherit }
      .xpen-ui .xp-key { display:flex; gap:8px; align-items:center; flex-wrap:wrap }
      .xpen-ui .xp-key input { flex:1 1 120px }
      .xpen-ui .xp-key button { padding:6px 10px }
      .xpen-ui .xp-key small { flex-basis:100% }
      .xpen-ui .xp-scope { margin:12px 0 6px; border-left:3px solid var(--dsw-alias-border-l2); padding-left:12px; overflow-wrap:anywhere }
      .xpen-ui .xp-scope b { font-weight:600; color:var(--dsw-alias-label-primary) }
      .xpen-ui .xp-hosts { margin-top:24px; padding-top:16px; border-top:1px solid var(--dsw-alias-border-l1) }
      .xpen-ui .xp-switch { display:flex; gap:10px; align-items:center; cursor:pointer; margin:14px 0 8px }
      .xpen-ui .xp-switch input { appearance:none; width:36px; flex:none; border-radius:12px; padding:3px; margin:0; background:var(--dsw-alias-bg-layer-1); cursor:pointer }
      .xpen-ui .xp-switch input::before { content:''; display:block; width:14px; height:14px; border-radius:50%; background:var(--dsw-alias-label-secondary) }
      .xpen-ui .xp-switch input:checked { background:var(--dsw-alias-brand-primary) }
      .xpen-ui .xp-switch input:checked::before { transform:translateX(14px); background:var(--dsw-alias-bg-base) }
      .xpen-ui .xp-switch input:disabled { cursor:default; opacity:.6 }
      .xpen-ui select:focus-visible { outline:2px solid var(--dsw-alias-brand-primary); outline-offset:2px }
      .xpen-ui :is(input,textarea,button,summary):focus-visible { outline:2px solid var(--dsw-alias-brand-primary); outline-offset:2px }
      .xpen-ui :is(input,textarea)[aria-invalid=true] { border-color:var(--dsw-alias-state-error-primary) }
      .xpen-ui .xp-actions { display:flex; gap:10px; align-items:center; justify-content:flex-end; flex-wrap:wrap; margin:18px 0 }
      .xpen-ui button { cursor:pointer; min-height:36px; padding:6px 16px; border-radius:9px; background:var(--dsw-alias-bg-layer-1); border:1px solid var(--dsw-alias-border-l2); color:inherit; font:inherit; font-weight:500 }
      .xpen-ui button[type=submit] { color:var(--dsw-alias-bg-base); background:var(--dsw-alias-label-primary); border-color:var(--dsw-alias-label-primary) }
      .xpen-ui button:disabled { cursor:default; opacity:.5 } .xpen-ui button:hover:not(:disabled) { opacity:.85 }
      .xpen-ui [role=status] { flex:1 1 150px; font-size:13px; color:var(--dsw-alias-label-secondary) }
      .xpen-ui .xp-error { color:var(--dsw-alias-state-error-primary) } .xpen-ui .xp-saved { color:var(--dsw-alias-state-success-primary) }
      .xpen-ui details { margin-top:12px; font-size:13px } .xpen-ui summary { cursor:pointer; font-weight:500 }
      .xpen-ui details p, .xpen-ui textarea { margin-top:8px } .xpen-ui textarea { resize:vertical; font-family:monospace }
      @container (max-width:520px) { .xpen-ui .xp-field { grid-template-columns:minmax(0,1fr) } .xpen-ui [role=status] { flex-basis:100% } }
      @media (pointer:coarse) { .xpen-ui input { font-size:16px } .xpen-ui button { min-height:44px } }
    `

    function settingsEndpoint(page, base) {
      if (page.protocol === 'dsh-app:' && page.host === 'app') {
        // Never send the key to a renderer-supplied base URL or directly to the Host port.
        return { url: new URL('/api/xpen/preferences', page.href), marker: 'desktop' }
      }
      const url = new URL('api/xpen/preferences', base)
      if (url.origin !== page.origin || (page.protocol !== 'https:' &&
        !(page.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(page.hostname)))) return null
      return { url, marker: '1' }
    }

    async function request(payload, signal) {
      const endpoint = settingsEndpoint(location, document.baseURI)
      if (!endpoint) return { error: 'insecure' }
      const { url, marker } = endpoint
      const response = await fetch(url, {
        method: 'POST', mode: 'same-origin', credentials: 'same-origin', redirect: 'error', cache: 'no-store',
        headers: { 'content-type': 'application/json', 'x-xpen-settings': marker }, body: JSON.stringify(payload), signal,
      })
      if (!response.ok) throw new Error('xPen')
      const result = await response.json()
      if (payload.op === 'hosts' || payload.op === 'applyHosts') {
        if (result.error === 'invalid' || (!result.error && !Array.isArray(result.hosts))) return { error: 'hostsUnavailable' }
        return result
      }
      // A newly loaded form must not let an older Host silently discard the port.
      if (!result.error && !Object.hasOwn(result.value, 'publicPort')) return { error: 'restart' }
      return marker === 'desktop' && result.error === 'insecure' ? { error: 'desktopRejected' } : result
    }

    function HostEditor({ t, blocked, writable, onBusy, onApplied }) {
      const id = React.useId()
      const [saved, setSaved] = React.useState(null)
      const [enabled, setEnabled] = React.useState(false)
      const [text, setText] = React.useState('')
      const [notice, setNotice] = React.useState('loading')
      const [reload, setReload] = React.useState(0)
      const applying = notice === 'saving'
      const stale = ['hostsConflict', 'hostsUncertain', 'hostsFailed'].includes(notice)
      const dirty = saved && (enabled !== !!saved.hosts.length || (enabled && text !== saved.hosts.join('\n')))
      const locked = !writable || stale || applying
      function load(result, message) {
        setSaved(result); setText(result.hosts.join('\n')); setEnabled(!!result.hosts.length); setNotice(message)
        if (message) onApplied()
      }
      React.useEffect(() => {
        const abort = new AbortController()
        request({ op: 'hosts' }, abort.signal).then(result => {
          if (abort.signal.aborted) return
          if (result.error) setNotice(result.error)
          else load(result, '')
        }).catch(() => { if (!abort.signal.aborted) setNotice('hostsUnavailable') })
        return () => abort.abort()
      }, [reload])
      function refresh() { setSaved(null); setNotice('loading'); setReload(n => n + 1) }
      async function apply() {
        if (locked || blocked || !dirty) return
        const hosts = enabled ? text.split(/\r?\n/).map(s => s.trim()).filter(Boolean) : []
        if (enabled && (!hosts.length || hosts.length > 32)) { setNotice('hostsInvalid'); return }
        setNotice('saving'); onBusy(true)
        try {
          const result = await request({ op: 'applyHosts', instance: saved.instance, version: saved.version, enabled, hosts })
          if (result.error) { setNotice(result.error); return }
          // Connection is not volatile. Re-read from the newly registered owner route.
          const fresh = await request({ op: 'hosts' })
          if (fresh.error || fresh.version !== result.version) { setNotice('hostsUncertain'); return }
          load(fresh, enabled ? 'hostsSaved' : 'hostsRemoved')
        } catch { setNotice('hostsUncertain') } finally { onBusy(false) }
      }
      const message = blocked && !applying && dirty && !stale ? 'hostsPending' : notice || (dirty ? 'dirty' : '')
      const success = ['hostsSaved', 'hostsRemoved'].includes(message)
      return h('section', { className: 'xp-hosts', 'aria-busy': applying, 'aria-labelledby': id + '-title' },
        h('h3', { id: id + '-title' }, t('hostsTitle')),
        saved && h(React.Fragment, null,
          h('p', null, t('hostsScope')),
          h('label', { className: 'xp-switch' }, h('input', { type: 'checkbox', role: 'switch', checked: enabled,
            'aria-checked': enabled, disabled: locked, onChange: e => { setEnabled(e.target.checked); setNotice('') } }), t('hostsSwitch')),
          enabled && h('div', { className: 'xp-field' },
            h('div', null, h('label', { htmlFor: id }, t('hostsLabel')), h('small', { id: id + '-help' }, t('hostsHelp'))),
            h('textarea', { id, rows: 3, spellCheck: false, autoCapitalize: 'none', autoComplete: 'off', maxLength: 8400,
              'aria-invalid': notice === 'hostsInvalid', 'aria-describedby': id + '-help ' + id + '-status', readOnly: locked,
              placeholder: 'dsh.example.com\noffice.example.com:8443', value: text,
              onChange: e => { setText(e.target.value); setNotice('') } })),
          h('small', null, t('hostsRevoke'))),
        h('div', { className: 'xp-actions' },
          h('span', { id: id + '-status', role: 'status', className: success ? 'xp-saved' :
            ['loading', 'dirty', 'saving', 'hostsLocal', ''].includes(message) ? '' : 'xp-error' }, message && t(message)),
          (dirty || stale || (!saved && notice !== 'loading' && notice !== 'hostsLocal')) &&
            h('button', { type: 'button', onClick: refresh, disabled: applying }, t(stale || !saved ? 'retry' : 'discard')),
          saved && h('button', { type: 'button', onClick: apply, disabled: locked || blocked || !dirty },
            t(applying ? 'saving' : !enabled && saved.hosts.length ? 'hostsDisable' : 'hostsApply'))))
    }

    function configuration(form) {
      const subscribe = fn => form.subscribe(fn)
      const snapshot = () => form.getSnapshot()
      function Editor({ t }) {
        const state = React.useSyncExternalStore(subscribe, snapshot)
        const prefix = React.useId()
        const input = React.useRef(null)
        const advanced = React.useRef(null)
        const [saved, setSaved] = React.useState(null)
        const [reload, setReload] = React.useState(0)
        const [draft, setDraft] = React.useState(null)
        const [status, setStatus] = React.useState('')
        const [checked, setChecked] = React.useState(false)
        const [mode, setMode] = React.useState('keep')
        const [visible, setVisible] = React.useState(false)
        const [entered, setEntered] = React.useState(false)
        const [hostsBusy, setHostsBusy] = React.useState(false)
        const saving = status === 'saving' || hostsBusy
        const dirty = entered || mode === 'clear' || !!(draft && fields.some(k => draft[k] !== saved.value[k]))
        const editing = dirty || mode !== 'keep'
        const newer = saved && state.status === 'ready' && state.revision > saved.revision
        const refresh = () => { setStatus(''); setSaved(null); setReload(n => n + 1) }
        React.useEffect(() => {
          if (saved && (!newer || editing || saving)) return
          const controller = new AbortController()
          request({ op: 'status' }, controller.signal).then(result => {
            if (controller.signal.aborted) return
            if (result.error) setStatus(result.error)
            else { setDraft(null); setSaved(result); setStatus('') }
          }).catch(() => { if (!controller.signal.aborted) setStatus('unavailable') })
          return () => controller.abort()
        }, [reload, state.revision, editing, saving, saved])
        // Keep the independent allowlist draft mounted when connection edits are discarded.
        const page = connectionForm => h('div', { className: 'xpen-ui' }, h('style', null, css), connectionForm,
          h('div', { hidden: !saved }, h(HostEditor, { t, writable: saved?.writable,
            blocked: editing || status === 'saving' || status === 'uncertain', onBusy: setHostsBusy, onApplied: refresh })))
        if (!saved) {
          return page(h('div', null,
            h('p', { role: 'status', className: status ? 'xp-error' : '' }, t(status || 'loading')),
            status && h('button', { type: 'button', onClick: refresh }, t('retry'))))
        }
        const value = draft ?? saved.value
        const secure = value.secretSource === 'secure'
        const invalid = errors(value)
        const conflict = status === 'conflict' || (newer && editing && !saving)
        const locked = !saved.writable || saving || status === 'uncertain'
        const notice = !saved.writable ? 'readOnly' : status === 'uncertain' ? status : conflict ? 'conflict' : status || (dirty ? 'dirty' : '')
        const change = (key, next) => {
          if (!conflict) setStatus('')
          setDraft({ ...value, [key]: next })
        }
        function resetKey(next = 'keep') {
          if (input.current) input.current.value = ''
          setVisible(false); setEntered(false); setMode(next)
          if (!conflict) setStatus('')
        }
        function discard() {
          resetKey(); setChecked(false); setDraft(null); refresh()
        }
        async function save(e) {
          e.preventDefault()
          if (!dirty || locked || conflict || mode === 'ask') return
          setChecked(true)
          const first = fields.find(key => invalid[key])
          if (first) {
            if (first === 'secretKeyEnv') advanced.current.open = true
            e.currentTarget.elements.namedItem(first)?.focus(); return
          }
          if (!value.secretSource) { advanced.current.open = true; setStatus('needKey'); return }
          const key = secure && entered ? input.current?.value || '' : ''
          if (key && (!key.trim() || /[\r\n\0\p{Cs}]/u.test(key) || new TextEncoder().encode(key).length > 4096)) {
            setStatus('invalidKey'); input.current.focus(); return
          }
          if (secure && !saved.configured && !key && mode !== 'clear' && (saved.fresh || saved.value.secretSource !== 'secure')) {
            setStatus('needKey'); input.current?.focus(); return
          }
          setVisible(false)
          setStatus('saving')
          try {
            const result = await request({ op: 'save', ...value, instance: saved.instance, revision: saved.revision,
              ...(mode === 'clear' ? { action: 'clear', confirmed: true } : key ? { action: 'replace', input: key } : { action: 'keep' }) })
            if (result.error) { setStatus(result.error); return }
            resetKey(); setDraft(null); setChecked(false); setSaved(result); setStatus(result.cleanupFailed ? 'cleanupFailed' : 'saved')
          } catch { setStatus('uncertain') }
        }
        const field = key => {
            const id = prefix + key
            const show = checked && invalid[key]
            return h('div', { key, className: 'xp-field' },
              h('div', null, h('label', { htmlFor: id }, t(key)), h('small', { id: id + '-help' }, t(key + 'Help'))),
              h('div', null, h('input', {
                id, name: key, type: 'text', autoComplete: 'off', spellCheck: false, autoCapitalize: 'none',
                required: key !== 'publicPort', readOnly: locked, value: value[key] ?? '',
                inputMode: key === 'publicPort' ? 'numeric' : undefined, placeholder: key === 'publicPort' ? t('autoPort') : examples[key],
                'aria-invalid': show, 'aria-describedby': id + '-help' + (show ? ' ' + id + '-error' : ''),
                onChange: e => change(key, e.target.value),
              }), show && h('small', { id: id + '-error', className: 'xp-error', role: 'alert' }, t(key + 'Error'))))
        }
        const button = (label, onClick, disabled = false) => h('button', { type: 'button', disabled: locked || disabled, onClick }, t(label))
        function keyControls() {
          if (!secure) return h('small', null, t(value.secretSource ? 'envActive' : 'choose'))
          if (mode === 'ask') return h('div', { className: 'xp-key' }, h('small', { role: 'alert' }, t('askClear')),
            button('cancel', () => resetKey()), button('confirm', () => resetKey('clear')))
          if (mode === 'clear') return h('div', { className: 'xp-key' }, t('pending'), button('undoClear', () => resetKey()))
          if (saved.configured && mode !== 'replace') return h('div', { className: 'xp-key' },
            h('span', { className: 'xp-saved' }, t('configured')), button('replace', () => resetKey('replace')), button('remove', () => resetKey('ask')))
          return h('div', { className: 'xp-key' },
            saved.hasRecord && !saved.configured && h('small', { className: 'xp-error' }, t('missing')),
            saved.available && h('input', { ref: input, type: visible ? 'text' : 'password', 'aria-label': t('clientKey'),
              autoComplete: 'new-password', autoCapitalize: 'none', spellCheck: false, readOnly: locked,
              placeholder: t(saved.configured ? 'newKey' : 'setKey'), 'aria-invalid': status === 'invalidKey',
              onChange: e => { const has = !!e.target.value; setEntered(has); if (!has) setVisible(false); if (!conflict) setStatus('') } }),
            saved.available && button(visible ? 'hide' : 'show', () => setVisible(!visible), !entered),
            saved.configured && button('cancel', () => resetKey()),
            saved.hasRecord && !saved.configured && saved.available && button('remove', () => resetKey('ask')))
        }
        const canTransfer = saved.value.secretSource && !Object.values(errors(saved.value)).some(Boolean)
        const transferFields = fields.filter(k => (k !== 'secretKeyEnv' || saved.value.secretSource === 'env') &&
          (k !== 'publicPort' || saved.value.publicPort))
        return page(h('form', { onSubmit: save, noValidate: true, autoComplete: 'off', 'aria-busy': saving },
          h('h3', null, t('title')),
          h('div', { className: 'xp-scope' }, h('b', null, t('profile') + saved.profile),
            saved.profile === 'desktop' && h('p', null, t('desktop')), h('p', null, t('scope'))),
          field('server'), field('clientName'), field('publicPort'),
          h('div', { className: 'xp-field' }, h('div', null, h('label', null, t('clientKey')),
            secure && saved.available && h('small', null, t('keyHelp'))), keyControls()),
          !saved.available && h('small', { className: 'xp-error', role: 'status' }, t('unsupported')),
          h('details', { ref: advanced }, h('summary', null, t('advanced')),
            h('div', { className: 'xp-field' }, h('label', { htmlFor: prefix + 'source' }, t('source')),
              h('select', { id: prefix + 'source', disabled: locked || entered || mode === 'ask' || mode === 'clear', value: value.secretSource,
                onChange: e => { resetKey(); change('secretSource', e.target.value) } },
              !value.secretSource && h('option', { value: '', disabled: true }, '—'),
              h('option', { value: 'secure', disabled: !saved.available }, t('secure')),
              h('option', { value: 'env' }, t('env')))),
            value.secretSource === 'env' && field('secretKeyEnv'),
            saved.hasRecord && h('small', null, t('envKeep'))),
          h('div', { className: 'xp-actions' },
            h('span', { role: 'status', className: notice === 'saved' ? 'xp-saved' : ['dirty', 'saving'].includes(notice) ? '' : 'xp-error' }, notice && t(notice)),
            h('button', { type: 'button', disabled: saving || (!editing && !conflict && !status), onClick: discard }, t(status === 'uncertain' ? 'retry' : 'discard')),
            h('button', { type: 'submit', disabled: !dirty || locked || !!conflict || mode === 'ask' }, t(status === 'saving' ? 'saving' : 'save'))),
          h('p', null, t('web')),
          canTransfer && h('details', null, h('summary', null, t('transfer')), h('p', null, t('transferHelp')),
            h('textarea', { readOnly: true, rows: transferFields.length + 2, 'aria-label': t('transfer'), spellCheck: false,
              value: ['- id: dsh-xpen-settings', '  config:', ...transferFields.map(k => '    ' + k + ': ' + JSON.stringify(saved.value[k]))].join('\n'),
              onFocus: e => e.target.select() }))))
      }
      return ({ t, view }) => view === 'page' ? h(Editor, { t }) : t('title')
    }

    return {
      inject: ['slots', 'locale', 'configForms'],
      apply(ctx) {
        ctx.effect(() => ctx.locale.register('xpenPreferences', messages), 'xpen: form translations')
        const Form = configuration(ctx.configForms.get('dsh-xpen-settings'))
        ctx.slots.inject('plugins.bundle.config', () => ctx.slots.register({
          name: 'plugins.bundle.config', key: '@xpenetration/dsh-xpen', locale: 'xpenPreferences',
        }, Form))
      },
    }
  },
})
