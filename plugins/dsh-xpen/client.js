window.__ModuleLoader__.load({
  id: '@xpenetration/dsh-xpen',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const fields = ['server', 'clientName', 'secretSource', 'secretKeyEnv']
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
        needKey: '请填写客户端密钥，或在高级设置中明确选择环境变量。', invalid: '请检查控制端点、客户端名称及密钥来源。',
        invalidKey: '密钥必须为非空单行文本，最多 4096 字节。', insecure: '请通过 HTTPS 或本机回环地址配置密钥。',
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
        secretKeyEnv: '密钥环境变量名', secretKeyEnvHelp: '只填变量名，不要粘贴密钥。请在运行 Web 的主机上设置变量值。',
        secretKeyEnvError: '请输入环境变量名，以英文字母或下划线开头，后续可含数字。',
        save: '保存配置', discard: '撤销修改', saving: '正在保存…', saved: '配置已保存，未改变连接状态。',
        dirty: '有未保存的修改', loading: '正在读取配置…', unavailable: '无法读取配置。请确认设置组件已启用，并用所有者身份打开。',
        readOnly: '当前配置档只读，无法保存。', failed: '未保存。请检查写入权限和启动参数，草稿已保留。',
        conflict: '配置已在别处更改。请先保留需要的内容，再点「撤销修改」载入最新值。',
        transfer: '在另一个配置档中使用', transferHelp: 'Desktop 与 Web 不会自动同步。下方是已保存的设置，不含密钥，也不会启用隧道。',
        web: '仅在已配置 HTTPS、对外网址和受信主机的 DSH Web 中启用「xPen Web 隧道」。',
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
        needKey: 'Enter a client key or explicitly choose the environment variable under Advanced settings.', invalid: 'Check the endpoint, client name and key source.',
        invalidKey: 'Use one non-blank line of up to 4096 bytes.', insecure: 'Use HTTPS or a local loopback address to configure keys.',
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
        secretKeyEnv: 'Key environment variable', secretKeyEnvHelp: 'Enter the variable name only, never the key. Set its value on the Web host.',
        secretKeyEnvError: 'Use a variable name starting with a letter or underscore, followed by letters, digits or underscores.',
        save: 'Save settings', discard: 'Discard changes', saving: 'Saving…', saved: 'Saved. Connection state unchanged.',
        dirty: 'Unsaved changes', loading: 'Loading settings…', unavailable: 'Settings unavailable. Check that the settings component is on and open this page as the owner.',
        readOnly: 'This profile is read-only.', failed: 'Not saved. Check permissions and startup overrides. Your draft is still here.',
        conflict: 'Settings changed elsewhere. Keep any edits you need, then discard changes to load the latest values.',
        transfer: 'Use in another profile', transferHelp: 'Desktop and Web do not sync. These saved settings contain no key and do not enable the tunnel.',
        web: 'Enable the xPen Web tunnel only on DSH Web with HTTPS, a public URL and a trusted host.',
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
      return {
        server: !validEndpoint(value.server),
        clientName: !/^[\p{L}\p{N}_.-]+$/u.test(value.clientName) || new TextEncoder().encode(value.clientName).length > 255,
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
      .xpen-ui select:focus-visible { outline:2px solid var(--dsw-alias-brand-primary); outline-offset:2px }
      .xpen-ui :is(input,textarea,button,summary):focus-visible { outline:2px solid var(--dsw-alias-brand-primary); outline-offset:2px }
      .xpen-ui input[aria-invalid=true] { border-color:var(--dsw-alias-state-error-primary) }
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

    async function request(payload, signal) {
      const url = new URL('api/xpen/preferences', document.baseURI)
      if (url.origin !== location.origin || (location.protocol !== 'https:' &&
        !(location.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname)))) return { error: 'insecure' }
      const response = await fetch(url, {
        method: 'POST', mode: 'same-origin', credentials: 'same-origin', redirect: 'error', cache: 'no-store',
        headers: { 'content-type': 'application/json', 'x-xpen-settings': '1' }, body: JSON.stringify(payload), signal,
      })
      if (!response.ok) throw new Error('xPen')
      return response.json()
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
        const saving = status === 'saving'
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
        if (!saved) {
          return h('div', { className: 'xpen-ui' }, h('style', null, css), h('p', { role: 'status' }, t(status || 'loading')),
            status && h('button', { type: 'button', onClick: refresh }, t('retry')))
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
                required: true, readOnly: locked, placeholder: examples[key], value: value[key],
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
        const transferFields = fields.filter(k => k !== 'secretKeyEnv' || saved.value.secretSource === 'env')
        return h('form', { className: 'xpen-ui', onSubmit: save, noValidate: true, autoComplete: 'off', 'aria-busy': saving },
          h('style', null, css), h('h3', null, t('title')),
          h('div', { className: 'xp-scope' }, h('b', null, t('profile') + saved.profile),
            saved.profile === 'desktop' && h('p', null, t('desktop')), h('p', null, t('scope'))),
          field('server'), field('clientName'),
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
            h('button', { type: 'submit', disabled: !dirty || locked || !!conflict || mode === 'ask' }, t(saving ? 'saving' : 'save'))),
          h('p', null, t('web')),
          canTransfer && h('details', null, h('summary', null, t('transfer')), h('p', null, t('transferHelp')),
            h('textarea', { readOnly: true, rows: 5, 'aria-label': t('transfer'), spellCheck: false,
              value: ['- id: dsh-xpen-settings', '  config:', ...transferFields.map(k => '    ' + k + ': ' + JSON.stringify(saved.value[k]))].join('\n'),
              onFocus: e => e.target.select() })))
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
