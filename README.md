# Remote Signer

Rust WASM migration of [lnbits/nostr_bunker](https://github.com/lnbits/nostr_bunker/tree/db50dadf86c4d719acbc3fab1cc2f2ff975e5353) for LNbits [dev 1e194543](https://github.com/lnbits/lnbits/commit/1e19454393f2f3b8479ec2decd1e1ff636c20ea8). Use an isolated FakeWallet instance and disposable test data. The extension is admin-only. Existing Python databases are outside the scope of this migration.

## Pairing and signing

Create an identity with one to four public WSS relay URLs and an optional hex client public key. Select **Connect** to subscribe and schedule recovery. For a new client, choose Invite and transfer the private bunker URL securely. The invitation expires after ten minutes and successful pairing consumes it. For a client-initiated connection, paste its private nostrconnect:// URI into the pairing form. It must include at least one selected relay and request a subset of the policy. Only owner-selected relays are contacted. **Revoke client** rotates the transport key and invalidates pending requests and old invitations for that connection. Pausing and editing permissions invalidate invitations. Disconnect cancels the subscription and recovery job.

Use comma-separated NIP-46 permissions such as `get_public_key,sign_event:1`. The default requires manual approval. Optionally limit posts in a rolling 24-hour window and set a Unix expiry. Automated signing requires explicit kinds. Encryption and decryption methods for NIP-04 and NIP-44 require explicit grants on generated identities. The management dashboard shows requests and can resend a saved response without signing again.

## Relays and recovery

**Shared relays** remembers up to 32 addresses per owner. The active connections share a named socket for each URL, with separate subscriptions, client policies and backoff. Forgetting an idle library entry leaves the saved signer configuration intact. To change destinations, disconnect, edit **Relay priority**, save and reconnect. If the client fails to discover the new list with `switch_relays`, update the client's relay settings. Edits invalidate unused invitations.

The signer listens on all selected relays. An invitation advertises them in priority order. A disconnect or rejected subscription leaves the remaining subscriptions active. The dashboard identifies the preferred available subscription and shows each relay's status, retry time and latest reply delivery. A relay acknowledgment only confirms relay acceptance. The signer sends the same encrypted response event across available relays, starting with the verified incoming socket for immediate replies. The client must also listen on a healthy relay.

The owner schedule probes named sockets every minute. A rejected subscription can retry on the next tick. Repeated failures back off exponentially to 15 minutes. A failed handshake can interrupt a host call. The saved schedule tries untried or healthier relays first on its next invocation. If delivery of an approved or rejected signature is uncertain, reconnect and use **Resend reply**. A lost pairing reply may require revoking and pairing the client again.

Envelope IDs and client request IDs survive reconnects and restarts. A client must choose a fresh random request ID per operation. An interrupted or invalid request can leave its ID blocked. Check the request history before deciding whether to initiate another request. Clearing a completed or expired request discards its event and saved reply while retaining replay protection.

## Key handling and tests

Use disposable keys only. The authenticated UI encrypts imports, wrapping keys and client invitation URIs with NIP-44 to a single-use owner-scoped challenge key. The challenge expires in one minute. Starting a new challenge replaces any unused one. The server rejects plaintext sensitive fields. Require HTTPS and keep request-body logging disabled because middleware sees incoming bodies before extension validation.

Online signing identities and NIP-46 transport keys are generated separately and live in private owner-scoped storage. Delegated message decryption uses the signing identity. To use a different signing identity, import a test secret with an independent, randomly generated Nostr wrapping key. The server stores the imported key as NIP-44 ciphertext and needs the wrapping key again on each approval. Keep it separate and backed up. Retiring deletes the stored keys. Every management route requires authentication. The extension has no public pages or public key-management API.

The simulated Nostr SDK client exercises both pairing directions, independent policies on a shared signing identity, parent retirement, automatic signing and rate limits, NIP-04 and NIP-44 round trips, rejected relay acknowledgments, subscription closure, invitation consumption, imported-key approval, signature verification, denial of a disallowed kind, replay under the same and a new envelope, revocation and scheduled reconnection. Chromium exercises pause, resume, policy editing, manual approval and clearing request contents at both screen sizes. Separate interoperability tests run the independent nostr-tools BunkerSigner with two simulated relays, including disconnection of the primary during signing. Browser tests also exercise the relay library, priority editing and an encrypted import.

## Limits

Use **Add client connection** for a second app using the same identity. Each connection has an independent transport key, client, relay list, policy, rate limit and request log. The signing key remains in the original identity record. Pausing or retiring that identity blocks linked clients. Reconnect them after resuming. Retiring a client connection erases its transport key. Filter requests by connection and check the signing public key on each approval. The schedule policy allows four active connections per user. The default core limit is four distinct outbound sockets per user across this extension. Online keys and the temporary challenge key are available to the running server. At the pinned revision, the [host API registry](https://github.com/lnbits/lnbits/blob/1e19454393f2f3b8479ec2decd1e1ff636c20ea8/lnbits/core/wasm_ext/api/registry.py) and [Nostr implementation](https://github.com/lnbits/lnbits/blob/1e19454393f2f3b8479ec2decd1e1ff636c20ea8/lnbits/core/wasm_ext/api/nostr.py) expose owner storage and operations taking key material directly. There is no hardware-backed vault or isolated signing handle for authenticated actions, schedules or WebSocket callbacks. Live relay and additional client interoperability and independent production security review remain outstanding.

## Upgrading from 0.1.0

Storage migration 2 creates private relay and challenge tables. Existing signer records, keys, request history, approvals, replay receipts and jobs stay in place. A legacy relay is used as the single primary until edited. No new permissions are required. Reload open sessions to use the new encrypted management flow. Use the packaged ZIP, which includes the unchanged nostr-tools browser bundle from the pinned LNbits npm installation and its licenses.

## Build and verification

Use Rust 1.96.1, Node.js 24 and Python 3.12. Set `LNBITS_CORE_PATH` to an absolute path to the clean LNbits checkout linked above. In that checkout, run `uv sync --locked`, `npm ci --ignore-scripts` and `npx playwright install chromium`. From this repository run

    rustup target add wasm32-wasip2
    make check
    make test-integration PYTHON="$LNBITS_CORE_PATH/.venv/bin/python"
    (cd dist && shasum -a 256 -c SHA256SUMS)

The CI verify job checks formatting, Clippy on native and WASI targets, Rust tests, the release component, ZIP integrity, Wasmtime exports, manifest permissions and activation on a disposable LNbits host. Chromium exercises the LNbits wrapper at 1440 and 390 pixels. The harness adapts code from LNbits OfflinePOS and Twenty One. See the included licenses. The original tile image is from the linked Python extension.
