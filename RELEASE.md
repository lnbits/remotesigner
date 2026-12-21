# Remote Signer 0.2.0 development prerelease

This [Nostr Bunker](https://github.com/lnbits/nostr_bunker) migration now shares named sockets across connections, supports up to four prioritized relays per connection, reports relay health and recovers subscriptions with bounded backoff. Persistent request IDs guard against replay across relays. The management UI encrypts sensitive inputs to a single-use NIP-44 challenge.

Requires LNbits 1.8.0-rc1 with the APIs in [tested dev commit 1e194543](https://github.com/lnbits/lnbits/commit/1e19454393f2f3b8479ec2decd1e1ff636c20ea8). Earlier builds may lack required APIs. No new permissions. Admin-only WebSockets and owner schedules remain required. Migration 2 retains existing signers, single-relay settings and history. Reload existing sessions after upgrading.

Use disposable keys and an isolated FakeWallet host. Online keys remain available to the server. Keep request-body logging disabled. Tests use simulated relays and the nostr-tools client. Live relay reliability and production key protection remain unverified. Verify the ZIP against SHA256SUMS before installing.
