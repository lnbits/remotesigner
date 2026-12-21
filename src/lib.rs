use lnbits::extension::host as h;
use serde_json::{Value as V, json};
wit_bindgen::generate!({path:"wasm/remotesigner.wit",world:"remotesigner", generate_all});
type Res<T = V> = Result<T, &'static str>;

const E: &str = "entries";
const O: &str = "orders";
fn id() -> String {
    h::random_id(&h::RandomIdRequest { prefix: "r".into() }).id
}
fn now() -> u64 {
    h::now().timestamp
}
fn text<'a>(v: &'a V, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("").trim()
}
fn field<'a>(v: &'a V, k: &str) -> Res<&'a str> {
    let t = text(v, k);
    if t.is_empty() || t.len() > 2000 {
        return Err("Missing or invalid field");
    }
    Ok(t)
}
fn num(v: &V, k: &str) -> u64 {
    v[k].as_u64()
        .or_else(|| text(v, k).parse().ok())
        .unwrap_or_default()
}
#[cfg(test)]
fn bounded(v: &V, k: &str, max: u64) -> Res<u64> {
    let n = num(v, k);
    if n == 0 || n > max {
        Err("Amount out of range")
    } else {
        Ok(n)
    }
}
fn tx<T>(f: impl FnOnce(&str) -> Res<T>) -> Res<T> {
    let t = h::storage_start_transaction();
    match f(&t.tx_id) {
        Ok(x) if h::storage_commit_transaction(&t).ok => Ok(x),
        Ok(_) => Err("Commit uncertain"),
        Err(e) => {
            h::storage_rollback_transaction(&t);
            Err(e)
        }
    }
}
fn decode(row: &V) -> Res {
    serde_json::from_str(text(row, "data_json")).map_err(|_| "Invalid record")
}
fn get(table: &str, key: &str, t: Option<&str>) -> Res {
    if key.is_empty() || key.len() > 128 {
        return Err("Invalid ID");
    }
    let r = h::storage_get(&h::StorageGetRequest {
        table: table.into(),
        id: key.into(),
        tx_id: t.map(Into::into),
    });
    decode(&serde_json::from_str(&r.data_json.ok_or("Not found")?).map_err(|_| "Invalid row")?)
}
fn put(table: &str, v: &V, t: Option<&str>) -> Res<()> {
    let row = json!({"id":field(v,"id")?,"wallet":text(v,"wallet"),"parent":text(v,"parent"),"provider":text(v,"provider"),"data_json":v.to_string()});
    if !h::storage_set(&h::StorageSetRequest {
        table: table.into(),
        data_json: row.to_string(),
        tx_id: t.map(Into::into),
    })
    .ok
    {
        return Err("Storage failed");
    }
    Ok(())
}
fn change(table: &str, key: &str, f: impl FnOnce(&mut V) -> Res<()>) -> Res {
    tx(|t| {
        let mut v = get(table, key, Some(t))?;
        f(&mut v)?;
        put(table, &v, Some(t))?;
        Ok(v)
    })
}
fn rows(table: &str, filter: V, offset: u32) -> Res<Vec<V>> {
    let r = h::storage_get_paginated(&h::StoragePaginatedRequest {
        table: table.into(),
        filters_json: filter.to_string(),
        search: String::new(),
        search_fields: vec![],
        sort_by: "id".into(),
        descending: false,
        limit: 100,
        offset,
        tx_id: None,
    });
    let page: Vec<V> = serde_json::from_str(&r.rows_json).map_err(|_| "Invalid list")?;
    page.iter().map(decode).collect()
}
fn wallet_list() -> Vec<V> {
    vec![]
}
fn owner_view(mut v: V) -> V {
    for k in [
        "secret",
        "wrapped",
        "response",
        "socket",
        "schedule",
        "access",
        "clientSecret",
        "oauth",
        "k1",
        "k2",
        "privateKey",
        "password",
        "token",
        "otp",
        "challenge",
        "statusToken",
    ] {
        v.as_object_mut().unwrap().remove(k);
    }
    v
}
fn dashboard(v: V) -> Res {
    let offset = num(&v, "offset").min(1_000_000) as u32;
    let entries: Vec<_> = rows(E, json!({}), offset)?
        .into_iter()
        .map(owner_view)
        .collect();
    let orders: Vec<_> = rows(O, json!({}), offset)?
        .into_iter()
        .map(owner_view)
        .collect();
    Ok(json!({"entries":entries,"orders":orders,"wallets":wallet_list()}))
}
fn manage(v: V) -> Res {
    match text(&v, "action") {
        "create" => {
            let origin = field(&v, "origin")?;
            let url = url::Url::parse(origin).map_err(|_| "Invalid origin")?;
            if url.origin().ascii_serialization() != origin
                || !(url.scheme() == "https"
                    || url.scheme() == "http"
                        && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
            {
                return Err("Use the LNbits HTTPS origin");
            }
            let mut e = json!({"id":id(),"origin":origin,"title":field(&v,"title")?,"description":text(&v,"description"),"active":true,"created":now()});
            configure(&mut e, &v)?;
            put(E, &e, None)?;
            Ok(owner_view(e))
        }
        "edit" => Ok(owner_view(change(E, field(&v, "id")?, |e| {
            e["title"] = json!(field(&v, "title")?);
            e["description"] = json!(text(&v, "description"));

            Ok(())
        })?)),
        "disconnect" => disconnect(&get(E, field(&v, "id")?, None)?),
        "toggle" => {
            let e = change(E, field(&v, "id")?, |e| {
                if !e["privateKey"].is_string() {
                    return Err("Identity retired");
                }
                e["active"] = json!(e["active"] != true);
                Ok(())
            })?;
            if e["active"] == false {
                disconnect(&e)
            } else {
                Ok(owner_view(e))
            }
        }
        _ => admin(v),
    }
}
fn active(key: &str) -> Res {
    let e = get(E, key, None)?;
    if e["active"] != true {
        return Err("Disabled");
    }
    Ok(e)
}
#[cfg(test)]
fn public(e: &V) -> V {
    let mut out = json!({});
    for k in [
        "title",
        "description",
        "amount",
        "currency",
        "tags",
        "limit",
        "price",
        "remaining",
        "stage",
        "starts",
        "location",
        "pubkey",
        "publicTasks",
        "publicAssign",
        "publicDelete",
        "variable",
    ] {
        if !e[k].is_null() {
            out[k] = e[k].clone()
        }
    }
    out
}
struct Port;
fn run(raw: String, f: fn(V) -> Res, lnurl: bool) -> String {
    let result = serde_json::from_str(&raw)
        .map_err(|_| "Invalid JSON")
        .and_then(f);
    let (status, body) = match result {
        Ok(x) => (200, x),
        Err(reason) if lnurl => (200, json!({"status":"ERROR","reason":reason})),
        Err(reason) => (400, json!({"detail":reason})),
    };
    json!({"status":status,"headers":{"cache-control":"private, no-store"},"body":body}).to_string()
}
impl Guest for Port {
    fn manage(s: String) -> String {
        run(s, manage, false)
    }
    fn dashboard(s: String) -> String {
        run(s, dashboard, false)
    }
    fn maintain(s: String) -> String {
        run(s, maintain, false)
    }
    fn relay(s: String) -> String {
        run(s, relay, false)
    }
}
export!(Port);
#[test]
fn public_data_omits_keys() {
    let row = json!({"title":"shop","secret":"redact","k1":"redact","wallet":"redact","access":"redact","privateKey":"redact"});
    assert_eq!(public(&row), json!({"title":"shop"}));
}
#[test]
fn rejects_bad_amounts() {
    for x in [
        json!({"n":-1}),
        json!({"n":0}),
        json!({"n":"NaN"}),
        json!({"n":101}),
    ] {
        assert!(bounded(&x, "n", 100).is_err())
    }
    assert_eq!(bounded(&json!({"n":"100"}), "n", 100), Ok(100));
}

const KIND: u64 = 24133;
fn configure(e: &mut V, v: &V) -> Res<()> {
    identity(e, v)?;
    e["signer"] = e["pubkey"].clone();
    if let Some(private) = v["importKey"].as_str().filter(|s| !s.is_empty()) {
        let wrapping = field(v, "unlock")?;
        let key = nip::get_public_key(&nip::Secret {
            private_key: private.into(),
        })
        .public_key;
        let locker = nip::get_public_key(&nip::Secret {
            private_key: wrapping.into(),
        })
        .public_key;
        if key == locker {
            return Err("Use a separate wrapping key");
        }
        e["signer"] = json!(key);
        e["wrapped"] = json!(
            nip::nip44_encrypt(&nip::EncryptInput {
                private_key: wrapping.into(),
                public_key: locker,
                plaintext: private.into()
            })
            .ciphertext
        );
        e["locked"] = json!(true);
    }
    let peer = text(v, "peer");
    if !peer.is_empty() {
        if !valid_peer(peer) {
            return Err("Invalid client public key");
        }
        e["peer"] = json!(peer.to_lowercase());
    }
    e["generation"] = json!(id());
    policy(e, v)
}
fn valid_peer(peer: &str) -> bool {
    peer.len() == 64
        && peer.bytes().all(|b| b.is_ascii_hexdigit())
        && peer.bytes().any(|b| b != b'0')
}
fn policy(e: &mut V, v: &V) -> Res<()> {
    let permissions = v["permissions"]
        .as_str()
        .unwrap_or("get_public_key,sign_event:1");
    let list = permissions
        .split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>();
    if list.len() > 64
        || list.iter().any(|p| {
            !matches!(
                *p,
                "get_public_key"
                    | "sign_event"
                    | "nip04_encrypt"
                    | "nip04_decrypt"
                    | "nip44_encrypt"
                    | "nip44_decrypt"
            ) && p
                .strip_prefix("sign_event:")
                .is_none_or(|k| k.parse::<u16>().is_err())
        })
    {
        return Err("Invalid NIP-46 permission");
    }
    if e["locked"] == true && (v["auto"] == true || list.iter().any(|p| p.starts_with("nip"))) {
        return Err("Imported keys require manual signing");
    }
    if v["auto"] == true && list.contains(&"sign_event") {
        return Err("Specify allowed kinds for automatic signing");
    }
    e["permissions"] = json!(list);
    e["auto"] = json!(v["auto"] == true);
    for key in ["expires", "daily"] {
        let n = if v[key].is_null() {
            0
        } else {
            v[key].as_u64().ok_or("Expected a nonnegative integer")?
        };
        if key == "daily" && n > 1000 {
            return Err("Post limit too high");
        }
        e[key] = json!(n);
    }
    Ok(())
}
fn permits(e: &V, method: &str) -> bool {
    e["permissions"].as_array().is_some_and(|list| {
        list.iter()
            .any(|p| p == method || (method.starts_with("sign_event:") && p == "sign_event"))
    })
}
fn alive(e: &V, time: u64) -> bool {
    e["active"] == true && (num(e, "expires") == 0 || num(e, "expires") > time)
}
fn unsigned(e: &V, v: &V) -> Res {
    let raw = v["params"][0].as_str().ok_or("Missing event")?;
    if raw.len() > 32000 {
        return Err("Event too large");
    }
    let event: V = serde_json::from_str(raw).map_err(|_| "Invalid event")?;
    let kind = event["kind"]
        .as_u64()
        .filter(|k| *k <= 65535)
        .ok_or("Invalid kind")?;
    if !permits(e, &format!("sign_event:{kind}"))
        || !event["content"].is_string()
        || !event["created_at"].is_u64()
        || event.get("sig").is_some()
        || event.get("id").is_some()
        || event.get("pubkey").is_some_and(|key| key != &e["signer"])
        || !event["tags"].as_array().is_some_and(|tags| {
            tags.iter().all(|tag| {
                tag.as_array()
                    .is_some_and(|items| !items.is_empty() && items.iter().all(V::is_string))
            })
        })
    {
        return Err("Invalid or unauthorized event");
    }
    Ok(event)
}
fn incoming(e: &V, peer: &str, v: &V) -> Res {
    if e["peer"] != peer && (e["peer"].is_string() || v["method"] != "connect") {
        return Err("Unpaired client");
    }
    let request = field(v, "id")?;
    if request.len() > 80
        || !request
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
    {
        return Err("Invalid request ID");
    }
    match dispatch(e, peer, v, request) {
        Ok(Some(result)) => reply(e, peer, json!({"id":request,"result":result}))?,
        Ok(None) => return Ok(json!({"queued":true})),
        Err(reason) => reply(e, peer, json!({"id":request,"result":null,"error":reason}))?,
    }
    Ok(json!({"sent":true}))
}
fn dispatch(e: &V, peer: &str, v: &V, request: &str) -> Res<Option<String>> {
    if !alive(e, now()) {
        return Err("Policy expired");
    }
    let method = field(v, "method")?;
    let params = &v["params"];
    let result = match method {
        "connect" => {
            if params[0] != e["pubkey"]
                || params[2]
                    .as_str()
                    .unwrap_or("")
                    .split(',')
                    .map(str::trim)
                    .any(|p| !p.is_empty() && !permits(e, p))
            {
                return Err("Connection denied");
            }
            if e["peer"].is_null() {
                change(E, field(e, "id")?, |row| {
                    if !row["peer"].is_null()
                        || !row["secret"].is_string()
                        || row["secret"] != params[1]
                        || num(row, "until") <= now()
                    {
                        return Err("Invalid invitation");
                    }
                    row["peer"] = json!(peer);
                    row["secret"] = V::Null;
                    Ok(())
                })?;
            } else if params[1].as_str().is_some_and(|x| !x.is_empty()) {
                return Err("Invitation consumed");
            }
            "ack".into()
        }
        "ping" => "pong".into(),
        "switch_relays" => json!([e["relay"]]).to_string(),
        "get_public_key" if permits(e, method) => field(e, "signer")?.into(),
        "sign_event" => {
            let event = unsigned(e, v)?;
            let order_id = format!("{}-{request}", field(e, "generation")?);
            let order = tx(|t| {
                let mut row = get(E, field(e, "id")?, Some(t))?;
                if !alive(&row, now())
                    || row["peer"] != peer
                    || row["generation"] != e["generation"]
                {
                    return Err("Client changed");
                }
                if h::storage_get(&h::StorageGetRequest {
                    table: O.into(),
                    id: order_id.clone(),
                    tx_id: Some(t.into()),
                })
                .data_json
                .is_some()
                {
                    return Err("Request already recorded");
                }
                if event["kind"] == 1 && num(&row, "daily") > 0 {
                    let time = now();
                    let mut posts = row["posts"].as_array().cloned().unwrap_or_default();
                    posts.retain(|ts| time.saturating_sub(ts.as_u64().unwrap_or(0)) < 86400);
                    if posts.len() as u64 >= num(&row, "daily") {
                        return Err("Daily post limit reached");
                    }
                    posts.push(json!(time));
                    row["posts"] = json!(posts);
                    put(E, &row, Some(t))?;
                }
                let o = json!({"id":order_id,"parent":e["id"],"client":peer,"generation":e["generation"],"request":request,"created":now(),"event":event,"status":"awaiting approval"});
                put(O, &o, Some(t))?;
                Ok(o)
            })?;
            if e["auto"] == true {
                let response = decide(e, &order, true, &V::Null)?;
                return Ok(Some(field_unbounded(&response, "result")?.into()));
            }
            return Ok(None);
        }
        "nip04_encrypt" | "nip04_decrypt" | "nip44_encrypt" | "nip44_decrypt"
            if permits(e, method) && e["locked"] != true =>
        {
            let public_key = params[0]
                .as_str()
                .filter(|s| valid_peer(s))
                .ok_or("Invalid recipient")?
                .to_owned();
            let private_key = field(e, "privateKey")?.to_owned();
            let data = params[1].as_str().ok_or("Missing data")?.to_owned();
            if method.ends_with("_encrypt") {
                let input = nip::EncryptInput {
                    private_key,
                    public_key,
                    plaintext: data,
                };
                if method.starts_with("nip04") {
                    nip::nip04_encrypt(&input)
                } else {
                    nip::nip44_encrypt(&input)
                }
                .ciphertext
            } else {
                let input = nip::DecryptInput {
                    private_key,
                    public_key,
                    ciphertext: data,
                };
                if method.starts_with("nip04") {
                    nip::nip04_decrypt(&input)
                } else {
                    nip::nip44_decrypt(&input)
                }
                .plaintext
            }
        }
        _ => return Err("Operation denied"),
    };
    Ok(Some(result))
}
fn field_unbounded<'a>(v: &'a V, k: &str) -> Res<&'a str> {
    v[k].as_str().ok_or("Invalid response")
}
fn decide(e: &V, o: &V, approve: bool, v: &V) -> Res {
    if !alive(e, now())
        || o["parent"] != e["id"]
        || o["client"] != e["peer"]
        || o["generation"] != e["generation"]
        || o["status"] != "awaiting approval"
        || now().saturating_sub(num(o, "created")) > 300
    {
        return Err("Request expired or unavailable");
    }
    let response = if approve {
        if !permits(e, &format!("sign_event:{}", o["event"]["kind"])) {
            return Err("Policy changed");
        }
        let mut signer = e.clone();
        if e["locked"] == true {
            let wrapping = field(v, "unlock")?.to_owned();
            let public_key = nip::get_public_key(&nip::Secret {
                private_key: wrapping.clone(),
            })
            .public_key;
            let key = nip::nip44_decrypt(&nip::DecryptInput {
                private_key: wrapping,
                public_key,
                ciphertext: field(e, "wrapped")?.into(),
            })
            .plaintext;
            if nip::get_public_key(&nip::Secret {
                private_key: key.clone(),
            })
            .public_key
                != e["signer"]
            {
                return Err("Wrong key");
            }
            signer["privateKey"] = json!(key);
        }
        json!({"id":o["request"],"result":sign(&signer,o["event"].clone())?.to_string()})
    } else {
        json!({"id":o["request"],"result":null,"error":"Rejected"})
    };
    change(O, field(o, "id")?, |row| {
        if row != o {
            return Err("Request changed");
        }
        row["status"] = json!(if approve { "approved" } else { "rejected" });
        row["response"] = response.clone();
        Ok(())
    })?;
    Ok(response)
}
fn admin(v: V) -> Res {
    let key = field(&v, "id")?;
    let e = active(key)?;
    match field(&v, "action")? {
        "connect" => Ok(owner_view(connect(&e)?)),
        "policy" => Ok(owner_view(change(E, key, |row| policy(row, &v))?)),
        "invite" => {
            if !e["peer"].is_null() {
                return Err("Revoke the current client first");
            }
            let secret = id();
            change(E, key, |row| {
                row["secret"] = json!(secret);
                row["until"] = json!(now() + 600);
                Ok(())
            })?;
            let qs = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("relay", field(&e, "relay")?)
                .append_pair("secret", &secret)
                .finish();
            Ok(json!({"bunker":format!("bunker://{}?{qs}",field(&e,"pubkey")?)}))
        }
        "revoke" | "retire" => {
            let retired = v["action"] == "retire";
            let row = change(E, key, |row| {
                row["peer"] = V::Null;
                row["secret"] = V::Null;
                row["generation"] = json!(id());
                if retired {
                    row["privateKey"] = V::Null;
                    row["wrapped"] = V::Null;
                    row["active"] = json!(false);
                }
                Ok(())
            })?;
            if retired {
                disconnect(&row)
            } else {
                Ok(owner_view(row))
            }
        }
        action @ ("approve" | "reject" | "resend") => {
            let o = get(O, field(&v, "order")?, None)?;
            let response = if action == "resend" {
                if o["parent"] != e["id"]
                    || o["generation"] != e["generation"]
                    || o["client"] != e["peer"]
                    || !alive(&e, now())
                    || !o["response"].is_object()
                {
                    return Err("Unavailable response");
                }
                o["response"].clone()
            } else {
                decide(&e, &o, action == "approve", &v)?
            };
            reply(&e, field(&e, "peer")?, response)?;
            Ok(json!({"sent":true}))
        }
        _ => Err("Unknown request"),
    }
}
#[test]
fn kind_scopes_are_exact() {
    let mut e = json!({});
    policy(
        &mut e,
        &json!({"permissions":"get_public_key,sign_event:1"}),
    )
    .unwrap();
    assert!(permits(&e, "sign_event:1"));
    assert!(!permits(&e, "sign_event:10"));
    assert!(!permits(&e, "nip44_decrypt"));
    assert!(policy(&mut e, &json!({"auto":true,"permissions":"sign_event"})).is_err());
    assert!(!alive(&json!({"active":true,"expires":60}), 60));
}
#[test]
fn rejects_malformed_events_and_unsafe_automatic_unlock() {
    let mut e = json!({"locked":true,"permissions":["sign_event:1"]});
    assert!(policy(&mut e, &json!({"auto":true})).is_err());
    assert!(unsigned(&e, &json!({"params":["{}"]})).is_err());
    let event = json!({"content":"test","created_at":100,"kind":1,"tags":[],"sig":"forged"});
    assert!(unsigned(&e, &json!({"params":[event.to_string()]})).is_err());
}
#[test]
fn rejects_unpaired_signing() {
    assert!(
        incoming(
            &json!({"peer":"a"}),
            "b",
            &json!({"id":"1","method":"sign_event"})
        )
        .is_err()
    )
}

use lnbits::extension::nostr as nip;
fn identity(e: &mut V, v: &V) -> Res<()> {
    let url = url::Url::parse(field(v, "relay")?).map_err(|_| "Invalid relay")?;
    if url.scheme() != "wss"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.query().is_some()
        || url.host().is_none()
    {
        return Err("Use a public WSS relay");
    }
    let keys = nip::generate_keypair();
    e["relay"] = json!(url.as_str());
    e["privateKey"] = json!(keys.private_key);
    e["pubkey"] = json!(keys.public_key);
    Ok(())
}
fn sign(e: &V, event: V) -> Res {
    let result = nip::sign_event(&nip::SignedInput {
        private_key: field(e, "privateKey")?.into(),
        event_json: event.to_string(),
    });
    serde_json::from_str(&result.event_json).map_err(|_| "Invalid signature response")
}
fn send(e: &V, frame: V) -> Res<()> {
    let r = h::websocket_send(&h::Frame {
        connection_id: field(e, "socket")?.into(),
        text: frame.to_string(),
    });
    if r.sent {
        Ok(())
    } else {
        Err("Reconnect the relay")
    }
}

use lnbits::extension::scheduler;
fn maintain(v: V) -> Res {
    let e = get(E, field(&v["data"], "id")?, None)?;
    if e["active"] == true && e["schedule"] == v["scheduleId"] && e["schedule"].is_string() {
        subscribe(&e, false)?;
    }
    Ok(json!({"ok":true}))
}
fn disconnect(e: &V) -> Res {
    let saved = change(E, field(e, "id")?, |row| {
        row["schedule"] = V::Null;
        row["socket"] = V::Null;
        Ok(())
    })?;
    if let Some(job) = e["schedule"].as_str() {
        scheduler::delete_schedule(&scheduler::DeleteRequest {
            id: job.into(),
            scope: "user".into(),
        });
    }
    if let Some(socket) = e["socket"].as_str() {
        h::websocket_close(&h::Connection {
            connection_id: socket.into(),
        });
    }
    Ok(owner_view(saved))
}
fn connect(e: &V) -> Res {
    let key = field(e, "id")?;
    if e["schedule"].is_null() {
        let saved = scheduler::set_schedule(&scheduler::Settings {
            id: None,
            handler: "maintain".into(),
            cron_expression: "* * * * *".into(),
            timezone: "UTC".into(),
            enabled: true,
            scope: "user".into(),
            payload_json: json!({"id":key}).to_string(),
        });
        let job: V =
            serde_json::from_str(&saved.schedule_json).map_err(|_| "Invalid schedule response")?;
        change(E, key, |row| {
            row["schedule"] = json!(field(&job, "id")?);
            Ok(())
        })?;
    }
    subscribe(e, true)
}
fn subscribe(e: &V, force: bool) -> Res {
    let key = field(e, "id")?;
    let c = h::websocket_open(&h::OpenRequest {
        url: field(e, "relay")?.into(),
        name: Some(key.into()),
    });
    if !force && e["socket"] == c.connection_id {
        return Ok(e.clone());
    }
    let mut current = e.clone();
    current["socket"] = json!(c.connection_id);
    send(
        &current,
        json!(["REQ",key,{"kinds":[KIND],"#p":[e["pubkey"]],"since":now().saturating_sub(300)}]),
    )?;
    change(E, key, |entry| {
        entry["socket"] = current["socket"].clone();
        Ok(())
    })
}
fn reply(e: &V, peer: &str, data: V) -> Res<()> {
    let msg = nip::EncryptInput {
        private_key: field(e, "privateKey")?.into(),
        public_key: peer.into(),
        plaintext: data.to_string(),
    };
    let content = if KIND == 4 {
        nip::nip04_encrypt(&msg)
    } else {
        nip::nip44_encrypt(&msg)
    };
    let event = sign(
        e,
        json!({"created_at":now(),"kind":KIND,"content":content.ciphertext,"tags":[["p",peer]]}),
    )?;
    send(e, json!(["EVENT", event]))
}
fn relay(v: V) -> Res {
    if v["type"] == "closed" {
        let socket = field(&v, "connectionId")?;
        for entry in rows(E, json!({}), 0)? {
            if entry["socket"] == socket {
                change(E, field(&entry, "id")?, |row| {
                    row["socket"] = V::Null;
                    Ok(())
                })?;
                break;
            }
        }
        return Ok(json!({}));
    }
    if v["type"] != "message" {
        return Ok(json!({}));
    }
    let frame: V = serde_json::from_str(text(&v, "text")).map_err(|_| "Invalid message")?;
    if frame[0] != "EVENT" {
        return Ok(json!({}));
    }
    let e = active(frame[1].as_str().ok_or("Unknown subscription")?)?;
    let event = &frame[2];
    if field(&v, "connectionId")? != field(&e, "socket")?
        || event["kind"] != KIND
        || num(event, "created_at").abs_diff(now()) > 300
        || !event["tags"]
            .as_array()
            .is_some_and(|tags| tags.iter().any(|t| t[0] == "p" && t[1] == e["pubkey"]))
        || !nip::verify_event(&nip::Event {
            event_json: event.to_string(),
        })
        .valid
    {
        return Err("Untrusted message");
    }
    let peer = field(event, "pubkey")?;
    if KIND == 24133 && e["peer"].is_string() && e["peer"] != peer {
        return Err("Unpaired client");
    }
    let data = nip::DecryptInput {
        private_key: field(&e, "privateKey")?.into(),
        public_key: peer.into(),
        ciphertext: event["content"].as_str().ok_or("Invalid content")?.into(),
    };
    let value = if KIND == 4 || data.ciphertext.contains("?iv=") {
        nip::nip04_decrypt(&data)
    } else {
        nip::nip44_decrypt(&data)
    };
    let request: V = serde_json::from_str(&value.plaintext).map_err(|_| "Invalid request")?;
    let event_id = field(event, "id")?;
    tx(|t| {
        if h::storage_get(&h::StorageGetRequest {
            table: "inbox".into(),
            id: event_id.into(),
            tx_id: Some(t.into()),
        })
        .data_json
        .is_some()
        {
            return Err("Duplicate request");
        }
        put("inbox", &json!({"id":event_id,"parent":e["id"]}), Some(t))
    })?;
    incoming(&e, peer, &request)
}
