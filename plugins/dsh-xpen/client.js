window.__ModuleLoader__.load({
  id: '@xpenetration/dsh-xpen',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const fields = ['server', 'clientName', 'secretKeyEnv']
    const examples = ['tunnel.example.com:7000', 'office-dsh', 'XPEN_DSH_SECRET_KEY']
    const messages = {
      zh: {
        title: '连接参数', scope: '仅保存在当前配置档，不会启动或重连隧道。下次启动隧道时读取，手动指定的隧道参数优先。',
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
        title: 'Connection details', scope: 'Saving affects this profile only and never starts or reconnects a tunnel. On the next start, manual tunnel options take precedence over these settings.',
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
        secretKeyEnv: !/^[A-Za-z_][A-Za-z0-9_]*$/.test(value.secretKeyEnv),
      }
    }

    const css = `
      .xpen-ui { color:var(--dsw-alias-label-primary); font-size:14px; line-height:1.55; container-type:inline-size }
      .xpen-ui h3 { margin:0 0 4px; font-size:16px; font-weight:600 }
      .xpen-ui p, .xpen-ui small { display:block; margin:0; font-size:13px; color:var(--dsw-alias-label-secondary) }
      .xpen-ui .xp-field { display:grid; gap:6px 20px; grid-template-columns:minmax(160px,1fr) minmax(200px,1.15fr); align-items:center; padding:18px 0; border-bottom:1px solid var(--dsw-alias-border-l1) }
      .xpen-ui label { font-weight:500; cursor:text } .xpen-ui small { margin-top:3px; font-weight:400 }
      .xpen-ui input, .xpen-ui textarea { box-sizing:border-box; width:100%; min-width:0; padding:9px 12px; border:1px solid var(--dsw-alias-border-l2); border-radius:9px; background:var(--dsw-alias-bg-base); color:inherit; font:inherit }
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

    function configuration(form) {
      const subscribe = fn => form.subscribe(fn)
      const snapshot = () => form.getSnapshot()
      return function Preferences({ t, view }) {
        const state = React.useSyncExternalStore(subscribe, snapshot)
        const prefix = React.useId()
        const [draft, setDraft] = React.useState(null)
        const [status, setStatus] = React.useState('')
        const [checked, setChecked] = React.useState(false)
        const saving = status === 'saving'
        if (view !== 'page') return t('title')
        if (state.status !== 'ready' || !state.value || state.revision === undefined) {
          return h('p', { role: 'status' }, t(state.status === 'loading' ? 'loading' : 'unavailable'))
        }
        const value = draft?.value ?? state.value
        const invalid = errors(value)
        const conflict = draft && draft.revision !== state.revision && !saving
        const dirty = fields.some(key => value[key] !== state.value[key])
        const notice = !state.writable ? 'readOnly' : conflict ? 'conflict' : status || (dirty ? 'dirty' : '')
        const change = (key, next) => {
          setStatus('')
          setDraft({ revision: draft?.revision ?? state.revision, value: { ...value, [key]: next } })
        }
        function clear() { setChecked(false); setDraft(null); setStatus('') }
        async function save(e) {
          e.preventDefault()
          if (!dirty || saving || conflict || !state.writable) return
          setChecked(true)
          const first = fields.find(key => invalid[key])
          if (first) { e.currentTarget.elements.namedItem(first)?.focus(); return }
          setStatus('saving')
          try {
            const ops = fields.filter(k => value[k] !== state.value[k]).map(k => ({ op: 'set', path: [k], value: value[k] }))
            if (await form.mutate(ops, draft.revision)) { clear(); setStatus('saved') }
            else setStatus('failed')
          } catch { setStatus('failed') }
        }
        const canTransfer = !Object.values(errors(state.value)).some(Boolean)
        return h('form', { className: 'xpen-ui', onSubmit: save, noValidate: true, 'aria-busy': saving },
          h('style', null, css), h('h3', null, t('title')), h('p', null, t('scope')),
          fields.map((key, i) => {
            const id = prefix + key
            const show = checked && invalid[key]
            return h('div', { key, className: 'xp-field' },
              h('div', null, h('label', { htmlFor: id }, t(key)), h('small', { id: id + '-help' }, t(key + 'Help'))),
              h('div', null, h('input', {
                id, name: key, type: 'text', autoComplete: 'off', spellCheck: false, autoCapitalize: 'none',
                required: true, readOnly: !state.writable || saving, placeholder: examples[i], value: value[key],
                'aria-invalid': show, 'aria-describedby': id + '-help' + (show ? ' ' + id + '-error' : ''),
                onChange: e => change(key, e.target.value),
              }), show && h('small', { id: id + '-error', className: 'xp-error', role: 'alert' }, t(key + 'Error'))))
          }),
          h('div', { className: 'xp-actions' },
            h('span', { role: 'status', className: ['failed', 'conflict'].includes(notice) ? 'xp-error' : notice === 'saved' ? 'xp-saved' : '' }, notice && t(notice)),
            h('button', { type: 'button', disabled: !draft || saving, onClick: clear }, t('discard')),
            h('button', { type: 'submit', disabled: !dirty || saving || !state.writable || !!conflict }, t(saving ? 'saving' : 'save'))),
          h('p', null, t('web')),
          canTransfer && h('details', null, h('summary', null, t('transfer')), h('p', null, t('transferHelp')),
            h('textarea', { readOnly: true, rows: 5, 'aria-label': t('transfer'), spellCheck: false,
              value: ['- id: dsh-xpen-settings', '  config:', ...fields.map(k => '    ' + k + ': ' + JSON.stringify(state.value[k]))].join('\n'),
              onFocus: e => e.target.select() })))
      }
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
