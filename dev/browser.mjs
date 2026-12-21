import assert from 'node:assert/strict'
import { createRequire } from 'node:module'

const { chromium } = createRequire(
  process.env.LNBITS_CORE_PATH + '/package.json',
)('playwright')
const config = createRequire(import.meta.url)('../config.json')
const { BASE_URL: base, ADMIN_TOKEN: token, ENTRY_ID: id } = process.env
assert.equal(new URL(base).hostname, '127.0.0.1')
const browser = await chromium.launch()
const errors = []

async function visit(path, width, owner, exercise) {
  const context = await browser.newContext({
    viewport: { width, height: width === 390 ? 844 : 960 },
  })
  try {
    if (owner)
      await context.addCookies([
        { name: 'cookie_access_token', value: token, url: base },
        { name: 'is_lnbits_user_authorized', value: 'true', url: base },
      ])
    await context.route('**/*', (route) =>
      new URL(route.request().url()).origin === base
        ? route.continue()
        : route.abort(),
    )
    const page = await context.newPage()
    page.setDefaultTimeout(20000)
    await page.addInitScript(() => {
      if (window === window.top)
        localStorage.setItem('lnbits.disclaimerShown', 'true')
    })
    page.on('request', (req) => {
      if (new URL(req.url()).pathname === '/api/v1/ext/remotesigner/manage') {
        const payload = req.postDataJSON()
        if (payload.importKey || payload.unlock || payload.uri)
          errors.push('Unencrypted sensitive management request')
      }
    })
    page.on('pageerror', (err) => errors.push(err.message))
    page.on('console', (msg) => {
      if (/content security policy|violates.*directive/i.test(msg.text()))
        errors.push(msg.text())
    })
    await page.goto(base + path + '?dark=' + (width === 390))
    const frame = page.frameLocator('iframe.wasm-extension-frame')
    await exercise(frame, width, page)
    await frame
      .locator('body')
      .evaluate(() => document.fonts.ready.then(() => true))
    assert.ok(
      await frame
        .locator('html')
        .evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
      'Horizontal overflow at ' + width,
    )
    assert.equal(await frame.getByRole('alert').count(), 0)
    if (process.env.SCREENSHOTS)
      await page.screenshot({
        path: 'dist/' + (owner ? 'owner' : 'public') + '-' + width + '.png',
      })
  } finally {
    await context.close()
  }
}

async function management(frame, width) {
  await frame.getByText('Fixture', { exact: true }).first().waitFor()
  const fixture = frame.locator('section').filter({ hasText: 'Fixture' })
  await fixture
    .getByRole('button', { name: 'Pause', exact: true })
    .first()
    .click()
  await fixture
    .getByRole('button', { name: 'Resume', exact: true })
    .first()
    .click()
  await fixture
    .getByRole('button', { name: 'Pause', exact: true })
    .first()
    .waitFor()
  await fixture.getByText('Signing policy', { exact: true }).click()
  await fixture.locator('[name=daily]:visible').first().fill('3')
  await fixture.getByRole('button', { name: 'Save policy' }).click()
  await frame.getByRole('button', { name: 'Refresh' }).click()
  await frame.locator('button:enabled').filter({ hasText: 'Refresh' }).waitFor()
  await frame.getByText('approved', { exact: true }).first().waitFor()
  assert.equal(
    await fixture.locator('[name=daily]:visible').first().inputValue(),
    '3',
  )
  const secondary = 'wss://backup' + width + '.example.com/'
  const library = frame.locator('section').filter({ hasText: 'Shared relays' })
  await library.locator('summary').click()
  await library.locator('[name=relay]').fill(secondary)
  await library.getByRole('button', { name: 'Remember relay' }).click()
  await library.getByText(secondary, { exact: true }).waitFor()
  await fixture.getByText('Relay priority', { exact: true }).click()
  await fixture.locator('[name=backup1]:visible').fill(secondary)
  await fixture.getByRole('button', { name: 'Save relays' }).click()
  await fixture.getByText(secondary, { exact: true }).waitFor()
  await library
    .locator('article')
    .filter({ hasText: secondary })
    .getByRole('button', { name: 'Forget relay' })
    .click()
  await library
    .getByText(secondary, { exact: true })
    .waitFor({ state: 'detached' })
  const request = frame
    .locator('section')
    .filter({ hasText: 'approval-' + width })
  await request.getByText('Review on ' + width, { exact: false }).waitFor()
  await request.getByRole('button', { name: 'Approve signature' }).click()
  await request.getByText('approved', { exact: true }).waitFor()
  await request.getByText('Clear request contents').click()
  await request.getByRole('button', { name: 'Clear permanently' }).click()
  await request.waitFor({ state: 'detached' })
  await frame.getByText('Request cleared', { exact: true }).first().waitFor()
  const create = frame.locator('section').filter({ hasText: 'New signer' })
  await create.locator('summary').click()
  await create.locator('[name=title]').fill('Sealed import ' + width)
  await create.locator('[name=relay]').fill(secondary)
  // Disposable inputs are generated inside the iframe and never returned.
  await create
    .locator('[name=importKey], [name=unlock]')
    .evaluateAll((fields) => {
      for (const field of fields) {
        field.value = Array.from(NostrTools.generateSecretKey(), (b) =>
          b.toString(16).padStart(2, '0'),
        ).join('')
      }
    })
  await create.getByRole('button', { name: 'Create' }).click()
  await frame.getByText('Sealed import ' + width, { exact: true }).waitFor()
}

try {
  for (const width of [1440, 390]) {
    const prefix = '/ext/' + config.id
    await visit(prefix, width, true, management)
  }
  assert.deepEqual(errors, [])
  console.log('Verified desktop and mobile LNbits frames', config.id)
} finally {
  await browser.close()
}
