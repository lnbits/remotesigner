"""Exercise the actual LNbits extension manager in a disposable FakeWallet server."""

import asyncio
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import sys
import tempfile
from zipfile import ZipFile
from unittest.mock import patch
import httpx
import uvicorn

ROOT = Path(__file__).resolve().parents[1]
CORE = Path(os.environ["LNBITS_CORE_PATH"]).resolve()
CONFIG = json.loads((ROOT / "config.json").read_text())
EXT, VERSION = (CONFIG["id"], CONFIG["version"])
ZIP = ROOT / "dist" / f"{EXT}-{VERSION}.zip"
REGISTRY = "https://raw.githubusercontent.com/lnbits/lnbits-extensions-wasm/main/extensions-dev.json"
PUBLISHED = False
SOURCE = REGISTRY if PUBLISHED else "https://fixtures.invalid/extensions-dev.json"
ORIGINAL = None
ORIGINAL_MANIFEST = "https://fixtures.invalid/python.json"


def local_artifacts():
    """Only substitute external fixture bytes. The installer checks the digest."""
    from lnbits.core.models import extensions
    from wasmtime import Engine
    from wasmtime.component import Component

    with ZipFile(ZIP) as archive:
        engine = Engine()
        module = Component(engine, archive.read(f"{EXT}/" + CONFIG["wasm"]["module"]))
        exports = module.type.exports(engine)
        for export in CONFIG["wasm"]["exports"]:
            assert export["name"] in exports, export
    archive_url = f"https://fixtures.invalid/{ZIP.name}"
    details_url = "https://fixtures.invalid/config.json"
    release = dict(
        CONFIG,
        archive=archive_url,
        details_link=details_url,
        hash=hashlib.sha256(ZIP.read_bytes()).hexdigest(),
        repo=f"https://github.com/lnbits/{EXT}",
    )
    metadata = {SOURCE: {"extensions": [release]}, details_url: CONFIG}
    archives = {archive_url: ZIP}

    async def fetch(url, error_msg):
        return metadata[url]

    async def download(url, save_path):
        save_path.write_bytes(archives[url].read_bytes())

    extensions.extension_metadata_get = fetch
    extensions.download_url_async = download


async def run_tests(base):
    from lnbits.settings import settings

    manager = "/api/v1/extension"
    endpoint = f"{manager}/{EXT}"
    async with httpx.AsyncClient(base_url=base, timeout=90, trust_env=False) as api:
        password = secrets.token_hex(18)
        login = await api.put(
            "/api/v1/auth/first_install",
            json={
                "username": "extension_admin",
                "password": password,
                "password_repeat": password,
                "first_install_token": "",
            },
        )
        token = login.raise_for_status().json()["access_token"]
        api.headers["Authorization"] = f"Bearer {token}"
        releases = (await api.get(endpoint + "/releases")).raise_for_status().json()
        matches = [
            r
            for r in releases
            if r["version"] == VERSION and r["source_repo"] == SOURCE
        ]
        assert len(matches) == 1, releases
        release = matches[0]
        assert release["hash"] == hashlib.sha256(ZIP.read_bytes()).hexdigest()
        assert {p["id"] for p in release["permissions"]} == {
            p["id"] for p in CONFIG["permissions"]
        }
        response = await api.post(
            manager,
            json={
                "ext_id": EXT,
                "archive": release["archive"],
                "source_repo": SOURCE,
                "version": VERSION,
                "permissions": release["permissions"],
            },
        )
        if response.is_error:
            raise RuntimeError(
                f"Install failed ({response.status_code}) {response.text[:400]}"
            )
        for action in ("deactivate", "activate", "enable"):
            result = await api.put(f"{endpoint}/{action}")
            assert result.raise_for_status().json()["success"], action
        print("Verified installation, permissions and reactivation", EXT, flush=True)
        url = "/api/v1/ext/" + EXT
        wallet = (
            (await api.post("/api/v1/wallet", json={"name": "Test"}))
            .raise_for_status()
            .json()
        )

        async def sealed(payload):
            challenge = await call(
                "POST", "/manage", dict(action="prepare", operation=payload["action"])
            )
            assert set(challenge) == {"nonce", "publicKey"}
            ephemeral = nip.Keys.generate()
            ciphertext = await nip.NostrSigner.keys(ephemeral).nip44_encrypt(
                nip.PublicKey.parse(challenge["publicKey"]),
                json.dumps(dict(payload, nonce=challenge["nonce"])),
            )
            return dict(
                action="sealed",
                nonce=challenge["nonce"],
                sender=ephemeral.public_key().to_hex(),
                ciphertext=ciphertext,
            )

        async def call(method, route, payload=None):
            if payload and any(payload.get(k) for k in ("importKey", "unlock", "uri")):
                payload = await sealed(payload)
            result = await api.request(method, url + route, json=payload)
            if result.is_error:
                raise RuntimeError(f"{EXT} {route}: {result.status_code}")
            return result.json()

        board = await call("GET", "/dashboard")
        assert "entries" in board
        assert wallet["id"] not in json.dumps(board)
        data = dict(
            action="create",
            title="Fixture",
            origin=base,
            description="Test",
            relay="wss://relay.example.com",
            peer="11" * 32,
        )
        import nostr_sdk as nip
        import time
        from contextlib import asynccontextmanager

        peer = nip.Keys.generate()
        data["peer"] = peer.public_key().to_hex()

        from websockets.exceptions import ConnectionClosedOK

        class Relay:
            close_code = None
            close_reason = ""

            def __init__(self):
                self.inbox = asyncio.Queue()
                self.sent = []

            async def recv(self):
                value = await self.inbox.get()
                if value is None:
                    raise ConnectionClosedOK(None, None)
                return value

            async def send(self, message):
                self.sent.append(json.loads(message))

            async def close(self, code=1000, reason=""):
                self.close_code = code
                self.close_reason = reason
                # A closed socket wakes its waiting reader and frees the host quota.
                await self.inbox.put(None)

        relay = Relay()
        backup = Relay()
        primary_url = "wss://relay.example.com/"
        backup_url = "wss://backup.example.com/"

        unavailable_url = "wss://unavailable.example.com/"

        @asynccontextmanager
        async def simulated(url, **kwargs):
            if url == unavailable_url:
                raise ConnectionRefusedError()
            assert url in (primary_url, backup_url)
            yield relay if url == primary_url else backup

        from lnbits.core.wasm_ext.api.outbound_websockets import outbound_websockets

        imported = nip.Keys.generate()
        unlock = nip.Keys.generate().secret_key().to_hex()
        private = imported.secret_key().to_hex()
        data.update(importKey=private, unlock=unlock, daily=2)
        assert (
            await api.post(
                url + "/manage", json=dict(data, importKey="dummy", unlock="dummy")
            )
        ).status_code == 400
        imported_body = await sealed(data)
        entry = await call("POST", "/manage", imported_body)
        assert (await api.post(url + "/manage", json=imported_body)).status_code == 400
        assert entry["signer"] == imported.public_key().to_hex()
        assert private not in json.dumps(entry) and unlock not in json.dumps(entry)
        assert "privateKey" not in entry and "wrapped" not in entry
        async with httpx.AsyncClient(base_url=base, trust_env=False) as guest:
            assert (await guest.get(url + "/dashboard")).status_code in (401, 403)
            assert (await guest.post(url + "/manage", json={})).status_code in (
                401,
                403,
            )
        assert entry["active"], entry
        with patch(
            "lnbits.core.wasm_ext.api.outbound_websockets.safe_websocket", simulated
        ):
            try:
                await call("POST", "/manage", dict(action="connect", id=entry["id"]))
                assert relay.sent[0][0] == "REQ"
                signer = nip.NostrSigner.keys(peer)
                target = nip.PublicKey.parse(entry["pubkey"])
                unsigned = {
                    "content": "test",
                    "tags": [],
                    "kind": 1,
                    "created_at": int(time.time()),
                }
                req = {
                    "id": "signature",
                    "method": "sign_event",
                    "params": [json.dumps(unsigned)],
                }
                payload = await signer.nip44_encrypt(target, json.dumps(req))
                kind = 24133
                event = (
                    nip.EventBuilder(nip.Kind(kind), payload)
                    .tags([nip.Tag.public_key(target)])
                    .sign_with_keys(peer)
                )
                frame = json.dumps(["EVENT", entry["id"], json.loads(event.as_json())])
                await relay.inbox.put(frame)
                for attempt in range(35):
                    await asyncio.sleep(0.1)
                    orders = (await call("GET", "/dashboard"))["orders"]
                    if orders:
                        break
                assert len(orders) == 1
                assert orders[0]["status"] == "awaiting approval"
                assert orders[0]["locked"]
                assert orders[0]["signer"] == entry["signer"]
                assert (await call("GET", "/dashboard?identity=" + entry["id"]))[
                    "orders"
                ] == orders
                assert (await call("GET", "/dashboard?identity=other"))["orders"] == []
                await call(
                    "POST",
                    "/manage",
                    dict(
                        action="approve",
                        id=entry["id"],
                        order=orders[0]["id"],
                        unlock=unlock,
                    ),
                )
                signed = json.loads(
                    await signer.nip44_decrypt(target, relay.sent[-1][1]["content"])
                )
                assert nip.Event.from_json(signed["result"]).verify()
                assert json.loads(signed["result"])["pubkey"] == entry["signer"]
                assert (
                    await api.post(
                        url + "/manage",
                        json=await sealed(
                            dict(
                                action="approve",
                                id=entry["id"],
                                order=orders[0]["id"],
                                unlock=unlock,
                            )
                        ),
                    )
                ).status_code == 400
                await relay.inbox.put(frame)
                await asyncio.sleep(0.3)
                assert len((await call("GET", "/dashboard"))["orders"]) == 1

                async def rpc(request):
                    before = len(relay.sent)
                    blob = await signer.nip44_encrypt(target, json.dumps(request))
                    event = (
                        nip.EventBuilder(nip.Kind(kind), blob)
                        .tags([nip.Tag.public_key(target)])
                        .sign_with_keys(peer)
                    )
                    await relay.inbox.put(
                        json.dumps(["EVENT", entry["id"], json.loads(event.as_json())])
                    )
                    async with asyncio.timeout(10):
                        while len(relay.sent) == before:
                            await asyncio.sleep(0.1)
                    return json.loads(
                        await signer.nip44_decrypt(target, relay.sent[-1][1]["content"])
                    )

                assert "error" in await rpc(req)
                assert "error" in await rpc(
                    dict(
                        req, id="forbidden", params=[json.dumps(dict(unsigned, kind=2))]
                    )
                )
                rotated = await call(
                    "POST", "/manage", dict(action="revoke", id=entry["id"])
                )
                assert (
                    entry["pubkey"] != rotated["pubkey"]
                    and entry["signer"] == rotated["signer"]
                )
                entry = rotated
                target = nip.PublicKey.parse(entry["pubkey"])
                invite = await call(
                    "POST", "/manage", dict(action="invite", id=entry["id"])
                )
                from urllib.parse import parse_qs, urlsplit

                secret = parse_qs(urlsplit(invite["bunker"]).query)["secret"][0]
                pairing = dict(
                    id="pair",
                    method="connect",
                    params=[entry["pubkey"], secret, "sign_event:1"],
                )
                assert (await rpc(pairing))["result"] == "ack"
                assert "error" in await rpc(pairing)
                assert (
                    await rpc(dict(id="pubkey", method="get_public_key", params=[]))
                )["result"] == entry["signer"]
                rotated = await call(
                    "POST", "/manage", dict(action="revoke", id=entry["id"])
                )
                assert (
                    entry["pubkey"] != rotated["pubkey"]
                    and entry["signer"] == rotated["signer"]
                )
                entry = rotated
                target = nip.PublicKey.parse(entry["pubkey"])
                uri = f"nostrconnect://{data['peer']}?secret=client-test&relay=wss%3A%2F%2Frelay.example.com&perms=sign_event:1"
                await call(
                    "POST", "/manage", dict(action="pair", id=entry["id"], uri=uri)
                )
                msg = json.loads(
                    await signer.nip44_decrypt(target, relay.sent[-1][1]["content"])
                )
                assert msg["result"] == "client-test"
                assert (
                    await api.post(
                        url + "/manage",
                        json=await sealed(dict(action="pair", id=entry["id"], uri=uri)),
                    )
                ).status_code == 400
                state = json.dumps(await call("GET", "/dashboard"))
                assert all(
                    x not in state
                    for x in [secret, private, unlock, "privateKey", "wrapped"]
                )
                from lnbits.core.crud.scheduler import get_scheduled_jobs_paginated
                from lnbits.core.wasm_ext.wasm.scheduler import dispatch_wasm_schedule

                user = (await api.get("/api/v1/auth")).raise_for_status().json()
                jobs = await get_scheduled_jobs_paginated(
                    "extension:" + EXT, user["id"]
                )
                assert len(jobs.data) == 1
                await relay.inbox.put(
                    json.dumps(["OK", relay.sent[-1][1]["id"], False, "rejected"])
                )
                await relay.inbox.put(
                    json.dumps(["CLOSED", entry["id"], "closed by fixture"])
                )
                for _ in range(50):
                    channel = (await call("GET", "/dashboard"))["entries"][0]
                    if channel.get("relayState") == "subscription closed":
                        break
                    await asyncio.sleep(0.1)
                assert channel["relayState"] == "subscription closed"
                assert channel["delivery"] == "rejected by relay"
                await dispatch_wasm_schedule(jobs.data[0])
                assert relay.sent[-1][0] == "REQ"
                await outbound_websockets.stop(EXT)
                old_count = len(relay.sent)
                relay.close_code = None
                await dispatch_wasm_schedule(jobs.data[0])
                assert len(relay.sent) > old_count and relay.sent[-1][0] == "REQ"
                await call("POST", "/manage", dict(action="disconnect", id=entry["id"]))
                assert not (
                    await get_scheduled_jobs_paginated("extension:" + EXT, user["id"])
                ).data
                original = entry
                relay = Relay()
                entry = await call(
                    "POST",
                    "/manage",
                    dict(
                        data,
                        title="Delegated",
                        auto=True,
                        permissions="sign_event:1,nip44_encrypt,nip44_decrypt,nip04_encrypt,nip04_decrypt",
                        daily=1,
                        importKey="",
                        unlock="",
                    ),
                )
                target = nip.PublicKey.parse(entry["pubkey"])
                await call("POST", "/manage", dict(action="connect", id=entry["id"]))
                signed = await rpc(dict(req, id="auto", params=[unsigned]))
                assert nip.Event.from_json(signed["result"]).verify()
                assert "error" in await rpc(dict(req, id="post-limit"))
                for kind_name in ["nip04", "nip44"]:
                    enc = await rpc(
                        dict(
                            id="encrypt" + kind_name,
                            method=kind_name + "_encrypt",
                            params=[data["peer"], "message"],
                        )
                    )
                    dec = await rpc(
                        dict(
                            id="decrypt" + kind_name,
                            method=kind_name + "_decrypt",
                            params=[data["peer"], enc["result"]],
                        )
                    )
                    assert dec["result"] == "message"
                    duplicate = await rpc(
                        dict(
                            id="decrypt" + kind_name,
                            method=kind_name + "_decrypt",
                            params=[data["peer"], enc["result"]],
                        )
                    )
                    assert duplicate["error"] == "Request already recorded"
                assert entry["signer"] != entry["pubkey"]
                assert json.loads(signed["result"])["pubkey"] == entry["signer"]
                identity = entry
                await call(
                    "POST", "/manage", dict(action="disconnect", id=identity["id"])
                )
                peer = nip.Keys.generate()
                signer = nip.NostrSigner.keys(peer)
                connection = dict(
                    action="client",
                    title="Second application",
                    peer=peer.public_key().to_hex(),
                    relay="wss://relay.example.com",
                    auto=True,
                    permissions="sign_event:2",
                    id=identity["id"],
                )
                assert (
                    await api.post(
                        url + "/manage", json=dict(connection, id=original["id"])
                    )
                ).status_code == 400
                entry = await call("POST", "/manage", connection)
                assert (
                    entry["pubkey"] != identity["pubkey"]
                    and entry["signer"] == identity["signer"]
                )
                assert entry["signerId"] == identity["id"]
                assert (
                    await api.post(
                        url + "/manage", json=dict(connection, id=entry["id"])
                    )
                ).status_code == 400
                target = nip.PublicKey.parse(entry["pubkey"])
                relay = Relay()
                await call("POST", "/manage", dict(action="connect", id=entry["id"]))
                assert "error" in await rpc(dict(req, id="denied"))
                second = await rpc(
                    dict(req, id="auto", params=[dict(unsigned, kind=2)])
                )
                assert nip.Event.from_json(second["result"]).verify()
                assert json.loads(second["result"])["pubkey"] == identity["signer"]
                state = json.dumps(await call("GET", "/dashboard"))
                assert all(
                    x not in state for x in ["signingKey", "privateKey", "wrapped"]
                )
                await call("POST", "/manage", dict(action="retire", id=identity["id"]))
                assert (
                    await api.post(
                        url + "/manage", json=dict(action="connect", id=entry["id"])
                    )
                ).status_code == 400
                print(
                    "Verified independent signing grants, distinct transport keys and parent retirement"
                )
                await call("POST", "/manage", dict(action="retire", id=entry["id"]))
                entry = original
                print(
                    "Verified simulated relay, encrypted requests and scheduled reconnection",
                    EXT,
                    flush=True,
                )
                entry = await call(
                    "POST",
                    "/manage",
                    dict(
                        data,
                        title="Interactive signing",
                        peer=peer.public_key().to_hex(),
                        importKey="",
                        unlock="",
                    ),
                )
                relay = Relay()
                target = nip.PublicKey.parse(entry["pubkey"])
                await call("POST", "/manage", dict(action="connect", id=entry["id"]))
                for width in [1440, 390]:
                    request = dict(
                        req,
                        id="approval-" + str(width),
                        params=[dict(unsigned, content="Review on " + str(width))],
                    )
                    blob = await signer.nip44_encrypt(target, json.dumps(request))
                    event = (
                        nip.EventBuilder(nip.Kind(kind), blob)
                        .tags([nip.Tag.public_key(target)])
                        .sign_with_keys(peer)
                    )
                    await relay.inbox.put(
                        json.dumps(["EVENT", entry["id"], json.loads(event.as_json())])
                    )
                async with asyncio.timeout(10):
                    while (
                        len(
                            (await call("GET", "/dashboard?identity=" + entry["id"]))[
                                "orders"
                            ]
                        )
                        < 2
                    ):
                        await asyncio.sleep(0.1)
                pending = (await call("GET", "/dashboard?identity=" + entry["id"]))[
                    "orders"
                ]
                assert all(x["status"] == "awaiting approval" for x in pending)
                assert (
                    await api.post(
                        url + "/manage",
                        json=dict(
                            action="erase", order=pending[0]["id"], id=entry["id"]
                        ),
                    )
                ).status_code == 400
                print("Verified owner routes and denied guest access", EXT, flush=True)
                browser = await asyncio.create_subprocess_exec(
                    "node",
                    "dev/browser.mjs",
                    cwd=ROOT,
                    env=dict(
                        os.environ,
                        BASE_URL=base,
                        ADMIN_TOKEN=token,
                        ENTRY_ID=entry["id"],
                    ),
                )
                if await browser.wait():
                    raise RuntimeError("Browser verification failed")
                responses = []
                for frame in relay.sent:
                    if frame[0] != "EVENT":
                        continue
                    response = json.loads(
                        await signer.nip44_decrypt(target, frame[1]["content"])
                    )
                    signed = nip.Event.from_json(response["result"])
                    assert (
                        signed.verify()
                        and json.loads(response["result"])["pubkey"] == entry["signer"]
                    )
                    responses.append(response["id"])
                assert responses == ["approval-1440", "approval-390"]
                cleared = (await call("GET", "/dashboard?identity=" + entry["id"]))[
                    "orders"
                ]
                assert len(cleared) == 2 and all(
                    o["status"] == "cleared" and "event" not in o for o in cleared
                )
                assert "error" in await rpc(request)
                print(
                    "Verified browser approvals, erasure and request replay after erasure"
                )
                # An explicit rejection stays rejected through a reconnect.
                await call(
                    "POST", "/manage", dict(action="policy", id=entry["id"], daily=0)
                )
                rejected_request = dict(req, id="please-reject")
                outgoing = asyncio.create_task(rpc(rejected_request))
                async with asyncio.timeout(10):
                    while settings.lnbits_running:
                        history = (
                            await call("GET", "/dashboard?identity=" + entry["id"])
                        )["orders"]
                        pending = [
                            o for o in history if o.get("request") == "please-reject"
                        ]
                        if pending:
                            break
                        await asyncio.sleep(0.05)
                rejection = dict(id=entry["id"], order=pending[0]["id"])
                await call("POST", "/manage", dict(rejection, action="reject"))
                assert (await outgoing)["error"] == "Rejected"
                assert (
                    await api.post(
                        url + "/manage", json=dict(rejection, action="approve")
                    )
                ).status_code == 400
                assert "error" in await rpc(rejected_request)

                # The independent nostr-tools BunkerSigner speaks over the same
                # simulated socket as the manual connection plus a backup.
                joint = await call(
                    "POST",
                    "/manage",
                    dict(
                        data,
                        title="Backup signer",
                        importKey="",
                        unlock="",
                        peer="",
                        relays=[primary_url, backup_url],
                        auto=True,
                    ),
                )
                key = joint["id"]
                await call("POST", "/manage", dict(action="connect", id=key))
                assert relay.sent[-1][1] == key and backup.sent[-1][1] == key
                sockets = [
                    conn
                    for conn in outbound_websockets.connections.values()
                    if conn.socket and conn.socket.close_code is None
                ]
                assert len(sockets) == 2
                library = (await call("GET", "/dashboard"))["relays"]
                primary = next(item for item in library if item["url"] == primary_url)
                assert primary["connections"] == 2
                assert (
                    await api.post(
                        url + "/manage", json=dict(action="forget", id=primary["id"])
                    )
                ).status_code == 400
                assert (
                    await api.post(
                        url + "/manage",
                        json=dict(action="relays", id=key, relays=[backup_url]),
                    )
                ).status_code == 400

                async def wait_for_state(check):
                    async with asyncio.timeout(12):
                        while settings.lnbits_running:
                            entries = (await call("GET", "/dashboard"))["entries"]
                            current = next(
                                item for item in entries if item["id"] == key
                            )
                            if check(current):
                                return current
                            await asyncio.sleep(0.1)

                for channel in (relay, backup):
                    await channel.inbox.put(json.dumps(["EOSE", key]))
                await wait_for_state(
                    lambda c: all(r["state"] == "subscribed" for r in c["health"])
                )
                invite = await call("POST", "/manage", dict(action="invite", id=key))
                assert parse_qs(urlsplit(invite["bunker"]).query)["relay"] == [
                    primary_url,
                    backup_url,
                ]
                client = await asyncio.create_subprocess_exec(
                    "node",
                    "dev/client.mjs",
                    cwd=ROOT,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                )

                async def feed(value):
                    client.stdin.write(json.dumps(value).encode() + b"\n")
                    await client.stdin.drain()

                try:
                    async with asyncio.timeout(60):
                        await feed(dict(invite, signer=joint["signer"]))
                        for i in range(6):
                            line = await client.stdout.readline()
                            assert line
                            packet = json.loads(line)
                            assert nip.Event.from_json(line.decode()).verify()
                            incoming = json.dumps(["EVENT", key, packet])
                            if i == 4:
                                # LNbits shuts down a socket on a binary frame.
                                await relay.inbox.put(b"disconnect")
                                failed = await wait_for_state(
                                    lambda c: c.get("preferred") == backup_url
                                )
                                assert failed["health"][0]["retryAt"] > 0
                                signing_frame = incoming
                            channels = [relay, backup] if i < 4 else [backup]
                            for channel in channels:
                                await channel.inbox.put(incoming)
                            expected = i + 1
                            while any(
                                len(
                                    [
                                        f
                                        for f in c.sent
                                        if f[0] == "EVENT"
                                        and f[1]["pubkey"] == joint["pubkey"]
                                    ]
                                )
                                < expected
                                for c in channels
                            ):
                                await asyncio.sleep(0.05)
                            returned = backup.sent[-1][1]
                            assert all(c.sent[-1][1] == returned for c in channels)
                            await feed(returned)
                        assert await client.stdout.readline() == b"verified\n"
                        assert await client.wait() == 0
                finally:
                    if client.returncode is None:
                        client.kill()
                        await client.wait()
                assert len([f for f in backup.sent if f[0] == "EVENT"]) == 6
                signed_orders = (await call("GET", "/dashboard?identity=" + key))[
                    "orders"
                ]
                assert (
                    len(signed_orders) == 1 and signed_orders[0]["status"] == "approved"
                )

                # Restore wiped host sockets. The persisted receipts still
                # reject a captured signing envelope from the previous host.
                await outbound_websockets.stop(EXT)
                relay, backup = Relay(), Relay()
                jobs = await get_scheduled_jobs_paginated(
                    "extension:" + EXT, user["id"]
                )
                job = next(
                    j for j in jobs.data if json.loads(j.payload_json)["id"] == key
                )
                await dispatch_wasm_schedule(job)
                assert not relay.sent and backup.sent[-1][0] == "REQ"
                await backup.inbox.put(signing_frame)
                await backup.inbox.put(json.dumps(["EOSE", key]))
                await wait_for_state(lambda c: c["health"][1]["state"] == "subscribed")
                assert not [f for f in backup.sent if f[0] == "EVENT"]
                await call("POST", "/manage", dict(action="revoke", id=key))
                await backup.inbox.put(signing_frame)
                await backup.inbox.put(json.dumps(["EOSE", key]))
                await wait_for_state(lambda c: c["health"][1]["state"] == "subscribed")
                assert (await call("GET", "/dashboard?identity=" + key))[
                    "orders"
                ] == signed_orders
                assert not [f for f in backup.sent if f[0] == "EVENT"]
                await call("POST", "/manage", dict(action="disconnect", id=key))
                await call("POST", "/manage", dict(action="connect", id=entry["id"]))
                await call(
                    "POST",
                    "/manage",
                    dict(action="policy", id=entry["id"], expires=int(time.time()) - 1),
                )
                assert (await rpc(dict(req, id="expired")))["error"] == "Policy expired"
                assert (
                    await api.post(
                        url + "/manage", json=dict(action="connect", id=entry["id"])
                    )
                ).status_code == 400
                # A failed open traps the WASM invocation. The persisted
                # schedule still tries the untried relay on the next tick.
                backup = Relay()
                await call(
                    "POST",
                    "/manage",
                    dict(action="relays", id=key, relays=[unavailable_url, backup_url]),
                )
                failed_open = await api.post(
                    url + "/manage", json=dict(action="connect", id=key)
                )
                assert failed_open.is_error
                failed = await wait_for_state(lambda c: c.get("connected"))
                assert failed["health"][0]["failures"] == 1
                assert failed["health"][0]["retryAt"] > int(time.time())
                jobs = await get_scheduled_jobs_paginated(
                    "extension:" + EXT, user["id"]
                )
                job = next(
                    j for j in jobs.data if json.loads(j.payload_json)["id"] == key
                )
                await dispatch_wasm_schedule(job)
                assert backup.sent[-1][:2] == ["REQ", key]
                await wait_for_state(lambda c: c.get("preferred") == backup_url)
                print(
                    "Verified independent NIP-46 client, shared relays, rejection, failover, restart, replay, revocation and expiry"
                )
            finally:
                await outbound_websockets.stop(EXT)


async def test_server(data):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        os.environ.update(
            HOST="127.0.0.1",
            PORT=str(port),
            LNBITS_BASEURL=base,
            LNBITS_BACKEND_WALLET_CLASS="FakeWallet",
            LNBITS_ADMIN_UI="true",
            # Drive the real scheduler callbacks explicitly, without wall-clock races.
            LNBITS_SCHEDULER_ENABLED="false",
            LNBITS_ALLOW_NEW_ACCOUNTS="true",
            LNBITS_DATA_FOLDER=data,
            LNBITS_DATABASE_URL="",
            LNBITS_EXTENSIONS_PATH=data,
            LNBITS_WASM_EXTENSIONS_PATH=f"{data}/wasm_extensions",
            LNBITS_EXTENSIONS_MANIFESTS=json.dumps(
                [ORIGINAL_MANIFEST] if ORIGINAL else []
            ),
            LNBITS_EXTENSIONS_DEFAULT_INSTALL="[]",
            LNBITS_WASM_EXTENSIONS_MANIFESTS=json.dumps([SOURCE]),
            AUTH_HTTPS_ONLY="false",
            DEBUG="false",
            LNBITS_ENABLE_LOG_TO_FILE="false",
        )
        os.chdir(CORE)
        sys.path.insert(0, str(CORE))
        from lnbits.app import create_app
        from lnbits.settings import settings

        assert Path(settings.lnbits_path).resolve() == CORE / "lnbits"
        assert settings.lnbits_backend_wallet_class == "FakeWallet"
        if not PUBLISHED:
            local_artifacts()
        from lnbits.core import tasks
        from lnbits.utils import exchange_rates

        async def test_price(currency):
            return 100000.0

        async def test_rates(currency):
            return [("fixture", 100000.0)]

        tasks.btc_price_from_aggregator = exchange_rates.btc_price_from_aggregator = (
            test_price
        )
        tasks.btc_rates = exchange_rates.btc_rates = test_rates
        server = uvicorn.Server(uvicorn.Config(create_app(), log_level="warning"))
        serving = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            async with asyncio.timeout(90):
                while not server.started:
                    if serving.done():
                        raise RuntimeError("Core failed to start")
                    await asyncio.sleep(0.05)
            await run_tests(base)
        finally:
            server.should_exit = True
            await asyncio.wait_for(serving, 15)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as data:
        asyncio.run(test_server(data))
