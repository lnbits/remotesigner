# Remote Signer

Rust WASM migration of [lnbits/nostr_bunker](https://github.com/lnbits/nostr_bunker/tree/db50dadf86c4d719acbc3fab1cc2f2ff975e5353) for LNbits [dev 1e194543](https://github.com/lnbits/lnbits/commit/1e19454393f2f3b8479ec2decd1e1ff636c20ea8). Use an isolated FakeWallet instance and disposable test data. No Python database import, registry change or release is included.

## Pairing and signing

Create an identity with an administrator-selected public WSS relay and either a client hex public key or an empty client field. Connect opens a named relay subscription with a per-user recovery schedule. For a new client, choose Invite and transfer the private bunker URL securely. The invitation expires after ten minutes and successful pairing consumes it. For a client-initiated connection, paste its private nostrconnect:// URI into the pairing form. It must include the configured relay and request a subset of the policy. Revoke invalidates pending requests for that client. Pausing and editing permissions invalidate invitations. Disconnect cancels the subscription and recovery job.

Use comma-separated NIP-46 permissions such as `get_public_key,sign_event:1`. The default requires manual approval. Optionally limit posts in a rolling 24-hour window and set a Unix expiry. Automated signing requires explicit kinds. Encryption and decryption methods for NIP-04 and NIP-44 require explicit grants on generated identities. The management dashboard shows requests and can resend a saved response without signing again.

## Key handling and tests

Use disposable keys only. Disable request-body logging for the management endpoint before submitting sensitive data. Online signing identities and NIP-46 transport keys are generated separately and live in private owner-scoped storage. Delegated message decryption uses the signing identity. To use a different signing identity, import a test secret with an independent, randomly generated Nostr wrapping key. The server stores the imported key as NIP-44 ciphertext and needs the wrapping key again on each approval. Keep it separate and backed up. Retiring deletes the stored keys. Every management route requires authentication. The extension has no public pages or public key-management API.

The simulated Nostr SDK client exercises both pairing directions, independent policies on a shared signing identity, parent retirement, automatic signing and rate limits, NIP-04 and NIP-44 round trips, rejected relay acknowledgments, subscription closure, invitation consumption, imported-key approval, signature verification, denial of a disallowed kind, replay under the same and a new envelope, revocation and scheduled reconnection. Chromium exercises pause, resume, policy editing, manual approval and clearing request contents at both screen sizes. The client verifies each returned signature. Clearing a completed or expired request discards its event and saved reply, retaining the request ID for replay protection.

## Limits

Use **Add client connection** for a second app using the same identity. Each connection has an independent transport key, client, relay, policy, rate limit and request log. The signing key remains in the original identity record. Pausing or retiring that identity blocks linked clients. Reconnect them after resuming. Retiring a client connection erases its transport key. Filter requests by connection and check the signing public key on each approval. The scheduler allows four active connections per user. The displayed delivery status tracks the latest reply only. No shared relay catalog, external key vault or automatic failover between relays. The generated online identity is available to the running server. Independent NIP-46 apps, live relays and all combinations of delegated encryption and signing policies still need interoperability and security review.

## Build and verification

Use Rust 1.96.1, Node.js 24 and Python 3.12. Set `LNBITS_CORE_PATH` to an absolute path to the clean LNbits checkout linked above. In that checkout, run `uv sync --locked`, `npm ci --ignore-scripts` and `npx playwright install chromium`. From this repository run

    rustup target add wasm32-wasip2
    make check
    make test-integration PYTHON="$LNBITS_CORE_PATH/.venv/bin/python"
    (cd dist && shasum -a 256 -c SHA256SUMS)

The CI verify job checks formatting, Clippy on native and WASI targets, Rust tests, the release component, ZIP integrity, Wasmtime exports, manifest permissions and activation on a disposable LNbits host. Chromium exercises the LNbits wrapper at 1440 and 390 pixels. The harness adapts code from LNbits OfflinePOS and Twenty One. See the included licenses. The original tile image is from the linked Python extension.
