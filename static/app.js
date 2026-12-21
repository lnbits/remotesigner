'use strict'
const { h, ref, createApp } = Vue
const { call, followTheme } = window.portBridge
const { app, title, fields, customer, notice } = {
  app: 'remotesigner',
  title: 'Remote Signer',
  fields:
    'title description peer relay:url importKey:password unlock:password permissions:text:get_public_key,sign_event:1 daily:number:0 expires:number:0 auto:checkbox',
  customer: '',
  notice:
    'Admin only. Use disposable test keys. Leave client blank to create a single-use invitation. Imported signing keys need a separate Nostr wrapping key for every approval.',
}
const origin = new URL(location.href).origin
const page = ref({}),
  busy = ref(false),
  error = ref(''),
  result = ref(null)
const view = ref('loading'),
  offset = ref(0)
let key, timer
const url = (id) => origin + '/ext/' + app + '/p/' + id
const api = (route) => origin + '/api/v1/ext/' + app + route
const card = (...children) => h('section', children)
const note = (text) => h('p', text)
const detail = (x) => h('pre', JSON.stringify(x, null, 2))
const qr = (value) =>
  h('div', { class: 'qr' }, [
    h(QrcodeVue.default, { value, size: 228, level: 'M' }),
  ])
const link = (href, label = href) =>
  h('a', { href, target: '_blank', rel: 'noreferrer noopener' }, label)
async function run(fn) {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    await fn()
  } catch (e) {
    error.value = e.message || 'Operation failed'
  } finally {
    busy.value = false
  }
}
const button = (label, fn) =>
  h(
    'button',
    { type: 'button', disabled: busy.value, onClick: () => run(fn) },
    label,
  )
const labels = {
  importKey: 'Optional test signing key (nsec or hex)',
  unlock: 'Separate wrapping key (nsec or hex)',
  permissions: 'NIP-46 permissions, comma separated',
  expires: 'Expiry (Unix seconds, 0 for none)',
  daily: 'Posts per 24 hours (0 unlimited)',
  auto: 'Automatically sign explicitly allowed kinds',
  relay: 'Public relay (wss://)',
  peer: 'Optional client public key (hex)',
}
function form(spec, submit, handler, initial = {}) {
  const inputs = spec
    .split(' ')
    .filter(Boolean)
    .map((item) => {
      const [name, kind = 'text', ...parts] = item.split(':')
      const fallback = parts.join(':')
      const options =
        kind === 'wallet'
          ? page.value.wallets.map((w) => [w.id, w.name + ' · ' + w.type])
          : name === 'stage'
            ? ['todo', 'doing', 'done'].map((t) => [t, t])
            : name === 'tag'
              ? (page.value.tags || []).map((t) => [t, t])
              : null
      const props = {
        name,
        type: kind,
        autocomplete: 'off',
        required:
          kind !== 'checkbox' &&
          ![
            'peer',
            'unlock',
            'importKey',
            'words',
            'description',
            'comment',
            'password',
            'notes',
            'assignee',
            'email',
            'location',
            'starts',
          ].includes(name),
        value: initial[name] ?? fallback,
      }
      if (kind === 'checkbox') props.checked = initial[name] === true
      if (kind === 'number') props.min = 0
      const input = options
        ? h(
            'select',
            { name, required: true },
            options.map(([id, text]) =>
              h('option', { value: id, selected: initial[name] === id }, text),
            ),
          )
        : h('input', props)
      return h('label', [
        labels[name] || name[0].toUpperCase() + name.slice(1),
        input,
      ])
    })
  return h(
    'div',
    {
      class: 'editor',
      onClick: (event) => {
        if (event.target.tagName !== 'BUTTON') return
        event.preventDefault()
        const node = event.currentTarget,
          values = {}
        for (const field of node.querySelectorAll('input,select')) {
          if (!field.reportValidity()) return
          if (field.name)
            values[field.name] =
              field.type === 'checkbox'
                ? field.checked
                : field.type === 'number'
                  ? field.valueAsNumber
                  : field.value
        }
        run(async () => {
          await handler(values)
          for (const input of node.querySelectorAll('input[type=password]'))
            input.value = ''
        })
      },
    },
    [...inputs, h('button', { type: 'button', disabled: busy.value }, submit)],
  )
}
async function reload() {
  page.value = await call('/dashboard?offset=' + offset.value)
}
async function action(data) {
  const res = await call('/manage', 'POST', data)
  result.value = res
  await reload()
}

function entry(e) {
  const change = (name, data = {}) =>
    action({ action: name, id: e.id, ...data })
  return card(
    h('h2', e.title),
    note(e.description),
    note(e.active ? 'Active' : 'Paused'),
    note('Identity · ' + e.signer),
    note('Relay · ' + e.relay),
    note(e.peer ? 'Client · ' + e.peer : 'No client paired'),
    e.active && [
      button('Pause', () => change('toggle')),
      button('Connect', () => change('connect')),
      button('Disconnect', () => change('disconnect')),
      e.peer
        ? button('Revoke client', () => change('revoke'))
        : button('Invite client', () => change('invite')),
      h('details', [
        h('summary', 'Signing policy'),
        form(
          'permissions daily:number expires:number auto:checkbox',
          'Save policy',
          (data) => change('policy', data),
          { ...e, permissions: (e.permissions || []).join(',') },
        ),
      ]),
      h('details', [
        h('summary', 'Edit identity'),
        form('title description', 'Save', (data) => change('edit', data), e),
      ]),
      h('details', [
        h('summary', 'Retire identity'),
        note('This permanently deletes the stored keys.'),
        button('Erase keys', () => change('retire')),
      ]),
    ],
    !e.active && button('Resume', () => change('toggle')),
  )
}
function record(o) {
  const change = (name, data = {}) =>
    action({ action: name, id: o.parent, order: o.id, ...data })
  const e = page.value.entries.find((x) => x.id === o.parent)
  return card(
    h('strong', o.status),
    note(o.client),
    note(o.request),
    detail(o.event),
    o.status === 'awaiting approval' && [
      e?.locked
        ? form('unlock:password', 'Approve signature', (data) =>
            change('approve', data),
          )
        : button('Approve signature', () => change('approve')),
      button('Reject', () => change('reject')),
    ],
    ['approved', 'rejected'].includes(o.status) &&
      button('Resend reply', () => change('resend')),
  )
}
function owner() {
  const { entries, orders } = page.value
  return [
    button('Refresh', reload),
    offset.value > 0 &&
      button('Previous', () => {
        offset.value -= 100
        return reload()
      }),
    Math.max(entries.length, orders.length) === 100 &&
      button('Next', () => {
        offset.value += 100
        return reload()
      }),
    result.value?.bunker &&
      card(
        note('Private invitation · single use · expires in ten minutes'),
        h('code', result.value.bunker),
        qr(result.value.bunker),
        button('Hide', () => {
          result.value = null
        }),
      ),
    h('div', { class: 'columns' }, [
      h('div', [
        card(
          h('details', { open: !entries.length }, [
            h('summary', 'New signer'),
            form(fields, 'Create', (v) =>
              action({ ...v, action: 'create', origin }),
            ),
          ]),
        ),
        ...entries.map(entry),
      ]),
      h('div', [h('h2', 'Signing requests'), ...orders.map(record)]),
    ]),
  ]
}
createApp({
  render: () =>
    h('main', [
      h('h1', title),
      note(notice),
      error.value && h('aside', { role: 'alert' }, error.value),
      view.value === 'loading' ? note('Connecting…') : owner(),
    ]),
})
  .use(Quasar)
  .mount('#app')
run(async () => {
  await followTheme()
  page.value = await call('/dashboard')
  view.value = 'owner'
})
