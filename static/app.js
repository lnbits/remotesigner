'use strict'
const { h, ref, createApp } = Vue
const { call, followTheme } = window.portBridge
const { title, fields, notice } = {
  title: 'Remote Signer',
  fields:
    'title description peer relay:url importKey:password unlock:password permissions:text:get_public_key,sign_event:1 daily:number:0 expires:number:0 auto:checkbox',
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
const card = (...children) => h('section', children)
const note = (text) => h('p', text)
const detail = (x) => h('pre', JSON.stringify(x, null, 2))
const qr = (value) =>
  h('div', { class: 'qr' }, [
    h(QrcodeVue.default, { value, size: 228, level: 'M' }),
  ])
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
  uri: 'Private nostrconnect:// URI',
}
function form(spec, submit, handler, initial = {}) {
  const inputs = spec
    .split(' ')
    .filter(Boolean)
    .map((item) => {
      const [name, kind = 'text', ...parts] = item.split(':')
      const fallback = parts.join(':')
      const props = {
        name,
        type: kind,
        autocomplete: 'off',
        required:
          kind !== 'checkbox' &&
          !['peer', 'unlock', 'importKey', 'description'].includes(name),
        value: initial[name] ?? fallback,
      }
      if (kind === 'checkbox') props.checked = initial[name] === true
      if (kind === 'number') props.min = 0
      const input = h('input', props)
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
const identity = ref('')
function filterRequests(id) {
  identity.value = id
  offset.value = 0
  return reload()
}
async function reload() {
  page.value = await call(
    '/dashboard?offset=' +
      offset.value +
      '&identity=' +
      encodeURIComponent(identity.value),
  )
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
    note(e.retired ? 'Retired' : e.active ? 'Active' : 'Paused'),
    note('Identity · ' + e.signer),
    e.signerId &&
      note(
        'Additional connection · Requires the original identity to be active',
      ),
    button('Show requests for this connection', () => filterRequests(e.id)),
    note('Relay · ' + e.relay),
    note(e.relayState || 'Disconnected'),
    e.delivery && note('Latest reply · ' + e.delivery),
    note(e.peer ? 'Client · ' + e.peer : 'No client paired'),
    e.active && [
      !e.signerId &&
        h('details', [
          h('summary', 'Add client connection'),
          note(
            'Create an independent client policy and relay connection using this signing key. Pair the client from its own entry.',
          ),
          form(
            'title description peer relay:url permissions:text:get_public_key,sign_event:1 daily:number:0 expires:number:0 auto:checkbox',
            'Add connection',
            (data) => change('client', data),
            { relay: e.relay },
          ),
        ]),
      button('Pause', () => change('toggle')),
      button('Connect', () => change('connect')),
      button('Disconnect', () => change('disconnect')),
      e.peer
        ? button('Revoke client', () => change('revoke'))
        : [
            button('Invite client', () => change('invite')),
            h('details', [
              h('summary', 'Pair with client URI'),
              form('uri:password', 'Pair', (data) => change('pair', data)),
            ]),
          ],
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
        h('summary', e.signerId ? 'Retire connection' : 'Retire identity'),
        note(
          e.signerId
            ? 'This erases this connection’s transport key.'
            : 'This permanently deletes the stored keys and blocks every linked connection.',
        ),
        button('Erase keys', () => change('retire')),
      ]),
    ],

    !e.active && !e.retired && button('Resume', () => change('toggle')),
  )
}
function record(o) {
  if (o.status === 'cleared')
    return card(
      note('Request cleared'),
      note(new Date(o.created * 1000).toLocaleString()),
    )
  const change = (name, data = {}) =>
    action({ action: name, id: o.parent, order: o.id, ...data })
  return card(
    h('strong', o.status),
    note('Identity · ' + o.title + ' · ' + o.signer),
    note('Client · ' + o.client),
    o.status === 'awaiting approval' &&
      note(
        'Approve by ' + new Date((o.created + 300) * 1000).toLocaleTimeString(),
      ),
    note(o.request),
    detail(o.event),
    o.status === 'awaiting approval' && [
      o.locked
        ? form('unlock:password', 'Approve signature', (data) =>
            change('approve', data),
          )
        : button('Approve signature', () => change('approve')),
      button('Reject', () => change('reject')),
    ],
    ['approved', 'rejected'].includes(o.status) &&
      button('Resend reply', () => change('resend')),
    o.status !== 'awaiting approval' &&
      h('details', [
        h('summary', 'Clear request contents'),
        note(
          'This erases the event and saved reply permanently. The request ID stays blocked against replay.',
        ),
        button('Clear permanently', () => change('erase')),
      ]),
  )
}
function owner() {
  const { entries, orders } = page.value
  return [
    button('Refresh', reload),
    offset.value > 0 &&
      button('Previous', () => {
        offset.value -= 8
        return reload()
      }),
    Math.max(entries.length, orders.length) === 8 &&
      button('Next', () => {
        offset.value += 8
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
      h('div', [
        h('h2', 'Signing requests'),
        identity.value && button('Show all requests', () => filterRequests('')),
        ...orders.map(record),
      ]),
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
