// Use core's locked independent NIP-46 client. Only the relay transport
// is simulated. Invitation and encrypted events stay on private pipes.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { createInterface } from 'node:readline'

const require = createRequire(process.env.LNBITS_CORE_PATH + '/package.json')
const { generateSecretKey, verifyEvent } = require('nostr-tools')
const { BunkerSigner, parseBunkerInput } = require('nostr-tools/nip46')
const input = createInterface({ input: process.stdin })[Symbol.asyncIterator]()
const read = async () => JSON.parse((await input.next()).value)
let receiver
const pool = {
  subscribe(relays, filter, { onevent }) {
    assert.equal(relays.length, 2)
    assert.deepEqual(filter.kinds, [24133])
    receiver = onevent
    return { close() {} }
  },
  publish(relays, event) {
    assert.equal(relays.length, 2)
    process.stdout.write(JSON.stringify(event) + '\n')
    return [
      read().then((response) => {
        assert.ok(verifyEvent(response))
        return receiver(response)
      }),
    ]
  },
}

try {
  const { bunker, signer } = await read()
  const pointer = await parseBunkerInput(bunker)
  const client = BunkerSigner.fromBunker(generateSecretKey(), pointer, {
    pool,
    timeout: 10000,
  })
  await client.connect({ name: 'Local test' })
  await client.ping()
  assert.equal(await client.getPublicKey(), signer)
  assert.deepEqual(
    JSON.parse(await client.sendRequest('switch_relays', [])),
    pointer.relays,
  )
  const event = {
    created_at: Math.floor(Date.now() / 1000),
    kind: 1,
    tags: [],
    content: 'Local client signing test',
  }
  const signed = await client.signEvent(event)
  assert.ok(verifyEvent(signed) && signed.pubkey === signer)
  await assert.rejects(client.signEvent({ ...event, kind: 2 }))
  await client.close()
  process.stdout.write('verified\n')
} catch {
  process.exitCode = 1
} finally {
  process.stdin.destroy()
}
