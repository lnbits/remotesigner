# Remote Signer

Rust WASM migration of [lnbits/nostr_bunker](https://github.com/lnbits/nostr_bunker/tree/db50dadf86c4d719acbc3fab1cc2f2ff975e5353) for LNbits [dev 65ac92cb](https://github.com/lnbits/lnbits/commit/65ac92cb83845e841560c122f2f4f53720c8f9ae). Use an isolated FakeWallet instance and disposable test data. No Python database import, registry change or release is included.

## Pairing and signing

Create an identity with an administrator-selected public WSS relay and either a client hex public key or an empty client field. Connect opens a named relay subscription with a per-user recovery schedule. For a new client, choose Invite and transfer the private bunker URL securely. The invitation expires after ten minutes and successful pairing consumes it. Revoke invalidates pending requests for that client. Disconnect cancels the subscription and recovery job.

Use comma-separated NIP-46 permissions such as `get_public_key,sign_event:1`. The default requires manual approval. Optionally limit posts in a rolling 24-hour window and set a Unix expiry. Automated signing requires explicit kinds. Encryption and decryption methods for NIP-04 and NIP-44 require explicit grants on generated identities. The management dashboard shows requests and can resend a saved response without signing again.

## Key handling and tests

Use disposable keys only. The generated online identity and transport key live in private owner-scoped storage. To use a different signing identity, import a test secret with an independent, randomly generated Nostr wrapping key. The server stores the imported key as NIP-44 ciphertext and needs the wrapping key again on each approval. Keep it separate and backed up. Retiring deletes the stored keys. Every management route requires authentication. The extension has no public pages or public key-management API.

The simulated Nostr SDK client exercises encrypted pairing, invitation consumption, imported-key approval, signature verification, denial of a disallowed kind, replay under the same and a new envelope, revocation and scheduled reconnection. Chromium exercises pause, resume and policy editing.

## Limits

One relay and one paired client per entry. Use separate entries for independent policies. No shared Nostrclient relay catalog, external key vault or automatic failover between relays. The generated online identity is available to the running server. Independent NIP-46 apps, live relays and all combinations of delegated encryption and signing policies still need interoperability and security review.

## Build and verification

Use Rust 1.96.1, Node.js 24 and Python 3.12. Set `LNBITS_CORE_PATH` to an absolute path to the clean LNbits checkout linked above. In that checkout, run `uv sync --locked`, `npm ci --ignore-scripts` and `npx playwright install chromium`. From this repository run

    rustup target add wasm32-wasip2
    make check
    make test-integration PYTHON="$LNBITS_CORE_PATH/.venv/bin/python"
    (cd dist && shasum -a 256 -c SHA256SUMS)

The CI verify job checks formatting, Clippy on native and WASI targets, Rust tests, the release component, ZIP integrity, Wasmtime exports, manifest permissions and activation on a disposable LNbits host. Chromium exercises the LNbits wrapper at 1440 and 390 pixels. The harness adapts code from LNbits OfflinePOS and Twenty One. See the included licenses. The original tile image is from the linked Python extension.
