# B3 — Per-node scoped credentials for Realmdoor (implementation spec)

Base: design 1 ("smallest change to existing gateway auth"). Grafts: from design 2, the `--call` CLI acts as
the owner ask, no unconstrained shell capability can be issued, argv-exact capabilities are the default,
and a `?` guard that fails closed. From design 3, the `--stdio --as <cred_id>` peer identity (this closes
"bearer = root" over the SSH/router path), a hash-chained revocation log that reuses `verifyLines`, and
wider `sensitive` path rules.
Code read at: HEAD c871df5 plus the working tree on 2026-11-21; re-checked by the skeptic pass at HEAD a83abbb (deny-receipt coalescing landed in serve(), so serve() line numbers are about +5 from the ones below). Line numbers drift because other agents edit fabric/, lab/ and tests/.

## 0. Scores (design → coverage / risk / delta / testability, 1-5, higher = better; for risk, 5 = least risky)

| design | coverage | risk | delta | testability | note |
|---|---|---|---|---|---|
| 1 extend trusted_clients | 4 | 4 | 4 | 5 | Its claims check out against the code: the exact-URL allowlist 404s query strings (realmdoor.mjs:262), the nonce map is in memory only (:241), the bearer sets permitted=null (:250), routeNative runs before nativeExecute (:173), and the package.json test path is wrong (`tests/` vs `test/`). Gap: the bearer on loopback stays root, and `--stdio` (:285) proxies to loopback with the bearer. So the fabric router (fabric-router.mjs:123-131, `--stdio`) remains root over SSH, and `new4ctl` (transport.rs `call()`: `ssh host new4-gate --call …`, plus `fetch_receipts`: `ssh host cat receipts.jsonl`; used by mesh.rs:148) remains root over SSH through `--call`, not `--stdio`. |
| 2 capability tokens + PoP | 4 | 3 | 2 | 4 | Proof of possession is the strongest model. But it adds an issuer private key on the node, a token codec, a ledger and a revocation chain. It defers the peer path to the fabric owner, and its `?` rejection is a behaviour change in compat mode. |
| 3 threat-first ledger | 5 | 2 | 1 | 4 | It is the only design that fixes the peer/stdio root. But it adds an unauthenticated /v1/enroll write route, HMAC rewrites of receipt fields, and a deliberate bearer break. It edits lab/, which another agent owns, and it imports trusted_clients and creates files on the live node at its next restart, which conflicts with "the live gateway stays unchanged". |

Winner: design 1, with the grafts listed above.

## 1. Goal

Each node gets credentials that it issues itself. A credential is separate from principal, role, provider
and lease. It is bound to one audience (node_id) and one realm, it expires, and it can be rotated and revoked.
A revocation survives a restart. A shell effect (`new4_shell_exec`, `new4_process_start`) runs only with a
scoped capability or a single-use owner ask (ASKO). The bearer stops being root: it is accepted on loopback
only, and it gets no shell without an ASKO. URLs never carry tokens. Receipts and logs never carry secrets.
A scanner proves this over history, APKs, logs and fixtures.
The live gateway's behaviour does not change until the owner flips one flag.

## 2. Decision labels

PROPOSED = taken from the B3 security gates. SPECIFIED = chosen in this spec; maintainers can change it.

| id | decision | label |
|---|---|---|
| B3-1 | Credential (`cred_id`) is a separate record from principal, role, provider and lease. | PROPOSED |
| B3-2 | Every credential has audience = node_id, a realm, and an expiry, all checked on every request. | PROPOSED |
| B3-3 | Rotate and revoke exist. A revoked credential does not come back after a restart. | PROPOSED |
| B3-4 | No URL query tokens, no static secret in an APK, no secret in receipts or logs, no bearer = root. | PROPOSED |
| B3-5 | A shell effect needs a scoped capability or an ASKO. | PROPOSED |
| B3-6 | Tests: one positive (least privilege) plus the negatives revoked, expired, wrong-realm, forged, replayed, and revoked-after-restart; secret scan over history, APK, logs and fixtures; no real secrets in fixtures; live gateway unchanged. | PROPOSED |
| B3-7 | Credentials are ed25519 public keys stored on the node, extending today's signed-client path. No bearer-style capability tokens and no issuer private key on the node. | SPECIFIED |
| B3-8 | Signature v2 binds audience and realm, taken from the gateway's own config. | SPECIFIED |
| B3-9 | Restart replay is closed by a boot floor, not by a persisted nonce file: a stamp more than `FUTURE_SKEW_MS` (5 s) ahead of the gateway clock is refused, and so is `stamp < bootAt + FUTURE_SKEW_MS`. A bare `stamp < bootAt` is not enough, because the ±60 s window lets a request captured before the restart carry a stamp later than bootAt. | SPECIFIED |
| B3-10 | The revocation log is append-only and hash-chained with `verifyLines`, and it wins over credentials.json. Unreadable or broken means fail closed for signed clients. | SPECIFIED (chain from design 3) |
| B3-11 | `credentials_strict` and `bearer_scope` in node.json. Absent = legacy = today's behaviour. | SPECIFIED |
| B3-12 | In strict mode the bearer is loopback-only. It keeps every tool except the SHELL_EFFECTS, and those need an ASKO. (Input on an `input_enabled` surface and `new4_file_write` stay with the bearer; see the known limits.) The `--call` CLI writes the ASKO itself, because local filesystem access is the owner's proof. | SPECIFIED (from design 2) |
| B3-13 | Peer and router path: `new4-gate --stdio --as <cred_id>`, pinned with an authorized_keys `command=`. The gateway honours `X-New4-Act-As` only from loopback with a valid bearer, only for `kind:"peer"` records, and in BOTH modes: when the header is present it is never ignored, so an invalid, revoked or expired name gets 401 even in legacy mode. The effective scope is that credential's scope. | SPECIFIED (from design 3) |
| B3-14 | The shell capability is argv-exact (`shell.argv` for process_start) or an anchored regex for shell_exec, with metacharacters refused unless `allow_meta`. An unconstrained shell capability cannot be issued. | SPECIFIED (from designs 2 and 3) |
| B3-15 | Every authentication refusal (unknown, revoked, expired, not-yet-valid, wrong audience or realm, bad signature, replay, non-loopback bearer, bad Act-As) gets the same `401 {"error":"unauthorized"}`. A degraded credential store gets one fixed `503 {"error":"unavailable"}`. Post-authentication refusals keep their codes (403 `capability_denied`/`shell_denied`, 400 `query_not_allowed`). The reason goes only into the receipt. | SPECIFIED |
| B3-16 | `--init` writes strict:true for new installs. Lab rooms opt out with `install.sh --auth legacy` until the lab wiring for peer credentials lands. | SPECIFIED |
| B3-17 | Default TTL is 24 h and the maximum is 30 d. Strict mode requires `expires_at`. | SPECIFIED |

## 3. Exact file changes (paths relative to the repository root)

All of these files are in realmdoor/, install/, scan/, SECURITY.md and docs/, except the new acceptance scripts.
Land the `realmdoor.mjs` edits as one commit: it is a dense file and edits conflict easily.

1. **NEW `realmdoor/src/credentials.mjs`** (about 200 lines, same compact style). It needs `verifyLines`, `GateError` and `atomic`. `atomic` is not exported from realmdoor.mjs today, and realmdoor.mjs will import credentials.mjs, so importing back would be a cycle. Move `hash`, `json`, `verifyLines`, `GateError` and `atomic` into a new `realmdoor/src/chain.mjs` that both files import, and re-export them from realmdoor.mjs so gateway.test.mjs's import is unchanged. Exports:
   - `SHELL_EFFECTS = new Set(['new4_shell_exec','new4_process_start'])`
   - `loadStore(gate)`: reads `config/credentials.json`, `config/revoked.jsonl` and the legacy `trusted_clients`.
     - Caches on (mtimeMs,size) of both files and stats them on every request.
     - Runs `verifyLines()` on revoked.jsonl. If the chain breaks or the file will not parse, it returns `{degraded:true}`.
     - Strict mode with a missing credentials.json gives zero signed clients.
   - `resolveCred(store,credId,now,gw)` (not `resolve`: realmdoor.mjs uses `resolve` as a Promise callback name throughout) returns `{ok,cred}` or `{ok:false,reason}`. Possible reasons: `unknown`, `revoked`, `not_yet_valid`, `expired` (also refused when now >= expires_at), `wrong_audience`, `wrong_realm`, `no_expiry_in_strict`, `legacy_in_strict`, `store_degraded`.
   - `authorize(ctx,name,args,gw)` throws `GateError`. It checks, in order:
     1. `ctx.cred && !cred.tools.includes(name)` → 403 `capability_denied`.
     2. A name in SHELL_EFFECTS is allowed only by one of these:
        - (a) `cred.shell`. For shell_exec: one anchored `commands` regex matches the full command, and the command contains no `; | & \` $( ) < > newline` unless the record has `allow_meta:true`. For process_start: `argv` holds an exact `[executable,...args]`. Either way `timeout_ms <= max_timeout_ms`.
        - (b) A live ASKO (section 4) for (operation_id, effect_sha256, principal), consumed by `rename` to `.used`. `effect_sha256 = sha256(JSON.stringify({tool,node_id,command|[executable,...args],timeout_ms}))`, with the field order fixed. The ASKO's `node_id` and `realm` must equal this gateway's. Without node_id and timeout in the hash, an ASKO approved for a local command could run the same command on a forwarded peer.
        - (c) Legacy mode with an owner-local bearer, or legacy mode with a `legacy:true` trusted_clients record whose `tools` list names the tool. Both are today's behaviour. Without the second half, Day 0 would silently take shell away from existing signed clients.
        - Otherwise → 403 `shell_denied` with hint `owner ask required`.
     3. If `ctx.kind==='owner-local'`, strict mode, and the peer is not loopback → 401. (This is enforced in serve(); authorize re-checks it.)
   - `cli(argv)`: the cred and asko subcommands from section 5. Writes take the lockfile `config/credentials.lock` (created with flag 'wx'; stale after 30 s by mtime).
   - `redact(obj)`: drops keys matching `/^(authorization|x-new4-signature|x-new4-nonce|x-new4-act-as|private_key|token|secret|password)$/i` and any string containing `-----BEGIN` or the node token value. The Gateway does not hold the token today: serve() must set `gateway.secretValues=[token]` (kept in memory, never serialised) so that redact() can see it. Without that line the token-value half of redact is dead code.
   - `auditCtx(ctx)` returns `{cred_id,role,provider,auth:'cred'|'bearer'|'asko'|'act_as'|'legacy'}`.
2. **EDIT `realmdoor/src/realmdoor.mjs`**:
   - serve() (about :239-274):
     - `const bootAt=Date.now()`.
     - The first line in the handler: `if(req.url.includes('?')||req.url.includes('#'))return deny(400,'query_not_allowed')`. The deny receipt route stays `other`, so the query is never logged.
     - Replace the `trusted_clients[keyId]` lookup (:252) with `resolveCred(store, keyId, …)`.
     - Add `Number(stamp)<bootAt` to the 401 conditions (:254).
     - Read `X-New4-Sig-Ver`. v2 message = `[method,url,sha256(body),stamp,nonce,c.node_id,c.realm].join('\n')`. v1 is accepted only for `legacy:true` records, and never in strict mode.
     - Key the nonce as `cred_id:nonce`.
     - Remote address: take it from one exported helper, `peerAddress(req)` (= `req.socket.remoteAddress`), and export the request handler as `handler(gateway,token,opts)` so that serve() only wraps it. The unit test can then call the handler with a stub socket. A stub that the production path never reads would let `bearer_not_root` pass while the gate is broken.
     - Bearer branch: if strict mode, or `bearer_scope==='loopback'`, and the remote address is not in {127.0.0.1, ::1, ::ffff:127.0.0.1} → 401. In strict mode `X-New4-Act-As` with a valid bearer from loopback resolves the named credential. That credential must not be revoked or expired, and the call gets that credential's ctx (kind `act_as`). If the header is missing, the call gets owner-local ctx.
     - Build `ctx` and pass it as the 3rd/4th argument to `gateway.mcp(b,principal,ctx)` and `gateway.execute(name,args,principal,ctx)`.
     - `principal` becomes `cred:<cred_id>` for signed (non-legacy) and act_as calls. A `legacy:true` record keeps `principal=keyId` as today. Otherwise the Day 0 deploy changes receipts and the native fingerprints (native-commander.mjs:145 `digest({name,args,principal})`), and replays of pre-upgrade operation ids become `id_conflict`. Leases bind per credential through samePrincipal (:225).
     - The tools/list filter (:267) uses cred.tools.
     - deny() receipts gain `reason` and `cred_id`. The external body is unchanged. `cred_id` is written only when it resolves to a known record. An unknown `X-New4-Key` or `X-New4-Act-As` value is attacker-supplied header text and is recorded as `null`, because a misconfigured client may put a token there. The a83abbb coalescing key (`error|route|principal`) must also include `reason` and the known cred_id. Otherwise one `revoked` denial within 10 s of an `unknown` one is suppressed, and an attacker can hide the use of a revoked key behind a flood. Unit tests set `deny_window_ms:0`.
   - Gateway constructor: `this.store=null`. init() calls loadStore once and writes a receipt `{phase:'cred_store',strict,credentials:n,revocations:m,degraded}` (counts only).
   - execute(name,args,principal,ctx) at :172: right after `validate()`, add `if(ctx)await authorize(ctx,name,args,this)`. It runs BEFORE `routeNative()` and before `nativeExecute()`. A shell call is forwarded to an ssh peer by `executeNative→peer()` (native-commander.mjs:107), not by routeNative, which only routes calls that carry `args.uri`. So placing authorize() here covers both forwarding paths. Internal recursion passes no ctx and is not re-checked.
   - mcp(request,principal,ctx) at :226: passes ctx to execute.
   - receipt() at :170: `data=redact(data)` before hashing. Callers add `...auditCtx(ctx)`.
   - main(): `--cred …` and `--asko …` call `credentials.cli`.
     - `--stdio [--as CRED]` adds the `X-New4-Act-As` header to its loopback fetch (:285). It must also wrap every HTTP status other than 200/202, whose body is `{"error":…}` and not JSON-RPC, into `{"jsonrpc":"2.0","id":b.id,"error":{"code":-32001,"message":<error>}}`. Today such a body is written to stdout with no id, so the caller (native-commander `peer()` :56, the fabric router) finds no matching id and reports `peer_failed`, or waits for a timeout, instead of a clear refusal. This matters once 401s on the stdio path become normal.
     - `--call` in strict mode, for a SHELL_EFFECTS tool, writes the ASKO for (operation_id, command hash, 'owner-local') first, then sends the bearer. A second `--call` with the same op_id mints a fresh ASKO and then hits the existing receiptFile `replayed:true` path at native-commander.mjs:146.
   - initConfig() at :276-279: adds `credentials_strict:true,bearer_scope:'loopback'` unless the env var `NEW4_AUTH=legacy` is set.
3. **EDIT `realmdoor/src/native-commander.mjs`**:
   - Re-export SHELL_EFFECTS from credentials.mjs.
   - The shell_exec result receipt (:174) adds `command_sha256`.
   - The child env drops `NEW4_*` and anything named like `*TOKEN*|*SECRET*|*KEY*`, for both shell_exec (:153 `bounded(...)`) and process_start (:164 `spawn(..., env:process.env)`).
   - Extend the `sensitive` regex (:75, and realmdoor.mjs:38) with `revoked\.jsonl|(^|\/)asko(\/|$)|(^|\/)clients(\/|$)|\.key$`. `credentials.json` is already matched by `credential`.
   - No other auth logic moves into this file.
4. **EDIT `realmdoor/src/signed-client.mjs`**:
   - `signedHeaders(method,url,raw,key,keyId,{audience,realm}={})`: when both are given, sign v2 and add `X-New4-Sig-Ver: 2`.
   - Refuse a URL whose `search` or `hash` is not empty.
   - `call()` reads the sidecar `<keyfile>.json` (`{cred_id,audience,realm,base}`) when it exists, otherwise NEW4_CLIENT_ID, NEW4_AUDIENCE and NEW4_REALM.
5. **EDIT `install/install.sh`**:
   - Add `--auth strict|legacy` (default strict). It is passed as `NEW4_AUTH` to `--init` and only affects a new config; the "config: kept" branch is untouched.
   - `mkdir -m 700 -p $GATE/config $GATE/clients $GATE/state/realmdoor/asko`.
   - Print `next: new4-gate --cred issue ...`, never a secret.
   - The existing `src/*.mjs` copy loop picks up credentials.mjs and chain.mjs.
   - Use `install -d -m 700` for each of config/, clients/, state/, state/realmdoor/ and asko/. `mkdir -m 700 -p` sets the mode only on the last directory.
   - When the config is kept, print `auth: kept (<mode>)` so that `--auth strict` on an existing legacy node does not look applied.
   - `--call`/`--asko` create `state/realmdoor/asko` themselves (0700) if it is missing, because nodes upgraded by copying src/ never re-run install.sh.
6. **EDIT `realmdoor/package.json`**: the test script becomes `node --test test/`, which fixes the broken `tests/` path.
7. **NEW `realmdoor/test/credentials.test.mjs`** (node:test). Keys are generated with `generateKeyPairSync` into a `mkdtemp` directory. No network beyond a 127.0.0.1 ephemeral port. A socket stub provides non-loopback addresses.
8. **NEW `tests/acceptance/credentials.sh`** (container, `--network none`, clean-node.sh style).
9. **NEW `scan/secret-scan.sh`, `scan/allow.txt`, and `scan/secret-scan.test.sh`** (section 8).
10. **EDIT `SECURITY.md`**: credential lifecycle, file modes, strict flag, ASKO, act-as, and the known limits from section 10. The pre-commit line points to `scan/secret-scan.sh --staged`.
11a. **EDIT `MANIFEST.json`**: list realmdoor/src/credentials.mjs, realmdoor/src/chain.mjs, realmdoor/test/credentials.test.mjs, tests/acceptance/credentials.sh and scan/* (a83abbb "keep MANIFEST honest").
11. **EDIT `docs/DECISIONS.md`**: rows B3-1..B3-17 with the labels above. The T-rows are added only after the tests pass.
12. **Coordination, not edited by this brick**:
    - lab/room/entrypoint.sh: pass `--auth legacy` now. Later, issue a peer credential and pin `command="new4-gate --stdio --as <cred_id>",restrict` in authorized_keys.
    - fabric/ (router, `--stdio`): no change, because `--as` is applied on the room side by the forced command. But fabric-router.mjs:126 `transport:'local'` spawns `new4-gate --stdio` with no SSH, so no forced command applies. A local router stays owner-local (everything but shell) until the router config can pass `--as`.
    - new4ctl: a change IS needed before any key is pinned. new4ctl does not use `--stdio`: it runs `ssh host new4-gate --call …` and `ssh host cat …/receipts.jsonl` (transport.rs `call()`, `fetch_receipts`). In the lab, the house uses ONE key (`/etc/new4/ssh/id_ed25519`, nodes.toml) for both the router and new4ctl. Pinning that key to `command="new4-gate --stdio --as …"` turns every new4ctl call into a stdio session, which breaks `new4ctl mesh status`/`prove` in lab/up.sh, prove.sh, chaos.sh and realms.sh steps 1 and 4. Until new4ctl speaks stdio, give it a second, unpinned key, and record that key as an owner-root path (via `--call` and the auto-ASKO).

## 4. Formats (all under $GATE; files 0600, dirs 0700, written with the existing `atomic()`)

`config/credentials.json`, public material only:
```json
{"schema":"new4.credentials/1","node_id":"room1","realm":"alpha","credentials":{
 "c_k3j9x2m4q7w8e5r1t6y0":{
  "public_key":"<ed25519 SPKI PEM>","kind":"client|peer",
  "principal":"agent:claude-code","role":"operator","provider":"anthropic",
  "audience":"room1","realm":"alpha",
  "tools":["new4_node","new4_node_status","new4_shell_exec"],
  "shell":{"commands":["^echo new4-mark-[0-9a-f]{24}$"],"argv":[],"allow_meta":false,"max_timeout_ms":10000},
  "not_before":1795300000000,"expires_at":1795386400000,
  "issued_at":1795300000000,"issued_by":"owner-cli","rotated_from":null,"status":"active"}}}
```
- `cred_id` is `c_` followed by base32 of 12 random bytes. It is also the `X-New4-Key` value.
- role and provider are labels only and grant nothing.
- Legacy `trusted_clients[keyId]` entries are mapped in memory to `{legacy:true,audience:node_id,realm:c.realm,expires_at:null,tools:key.tools||[]}`. node.json is never rewritten.

`config/revoked.jsonl`: append-only, fsync after each line, chained like receipts (`seq`, `at`, `previous`, `hash`):
`{"seq":1,"at":"…","event":"revoke","cred_id":"c_…","reason":"rotate|revoke|compromise","previous":"000…","hash":"…"}`
- Revocation wins over credentials.json, so restoring an older backup cannot resurrect a credential.
- There is no unrevoke.

`state/realmdoor/asko/<operation_id>.json`:
`{"op":"…","principal":"owner-local|cred:c_…","tool":"new4_shell_exec|new4_process_start","effect_sha256":"<sha256 of {tool,node_id,command|argv,timeout_ms}, section 3 item 1>","node_id":"…","realm":"…","expires_at":<now+120s max>}`
- It is written only by the local CLI and never over HTTP.
- It is consumed by `rename` to `.used`, which is atomic, so two requests cannot both win.
- `new4_file_write` cannot reach it, because state/ is outside `file_roots` and the `sensitive` regex covers it.

`kind:"peer"` records carry NO key material (`public_key:null`). They are usable only through Act-As, and the signed HTTP path refuses them. A peer key file on the node would be a secret that serves no purpose: anyone who can read clients/ could use it over the network on a Tailscale bind.

`clients/<cred_id>.key` (0600, created with 'wx'; `kind:"client"` only) and `clients/<cred_id>.key.json` sidecar `{cred_id,audience,realm,base}`. These are written on the machine that runs `--cred issue`. By default that is the node, for its own local clients and peers.

node.json additions: `"credentials_strict":true|false`, `"bearer_scope":"loopback"|"legacy"`. Absent = legacy.

HTTP headers:
- `X-New4-Key`, `X-New4-Time`, `X-New4-Nonce`, `X-New4-Signature`: as today.
- `X-New4-Sig-Ver: 2`: new.
- `X-New4-Act-As`: loopback + bearer only.
- Signed v2 bytes: `METHOD\nURL\nsha256(body)\nstamp\nnonce\naudience\nrealm`.

Receipt additions: `cred_id`, `role`, `provider`, `auth`, `command_sha256`, plus `reason` on denials. Receipts never contain headers, nonce, signature, PEM, bearer or raw command.

## 5. Commands (wrapper `new4-gate` forwards "$@" to realmdoor.mjs)

```
new4-gate --cred issue --principal P --role R --provider V --kind client|peer --tools t1,t2 \
          [--shell-cmd REGEX]... [--shell-argv JSON]... [--allow-meta] [--max-timeout-ms N] \
          [--ttl 24h (max 30d)] [--out KEYFILE] [--public-key FILE]
   # generates the ed25519 pair unless --public-key is given (the phone or remote client keeps its own key)
   # prints {ok,cred_id,expires_at,key_file}; never the PEM
   # refuses: '*' tools, new4_shell_exec or new4_process_start without --shell-cmd/--shell-argv, an --out under a .git ancestor or an assets/ dir
new4-gate --cred rotate <cred_id> [--grace 300] [--public-key FILE]
   # same principal/role/provider/tools/shell; cannot widen; old expires_at = now+grace; --grace 0 revokes now
new4-gate --cred revoke <cred_id> [--reason R]
   # appends to revoked.jsonl; prints {ok,revoked:true}
new4-gate --cred list [--json]
   # cred_id, principal, role, kind, audience, realm, expiry, status; legacy rows marked "LEGACY no-expiry"
new4-gate --cred verify
   # chain check of revoked.jsonl, parse check of credentials.json
new4-gate --asko approve --op OPID --principal cred:C|owner-local (--command 'cmd' | --argv JSON) [--ttl 120]
new4-gate --stdio [--as <cred_id>]
new4-gate --call <tool> '<json>'
   # in strict mode, writes the ASKO itself for shell effects
scan/secret-scan.sh [--history] [--tree] [--staged] [--apk FILE.apk]... [--logs FILE_OR_DIR]... [--fixtures]
```

## 6. Migration from today's bearer token

1. **Day 0, live gateway.** Deploying the code changes no behaviour, because node.json has no flags (legacy):
   - The bearer works from any peer, as today.
   - trusted_clients still verifies v1.
   - No credentials.json is needed.
   - The legacy-mode differences are additive and owner-safe:
     - (a) A `?` or `#` in the URL gets 400 instead of 404. The route was already refused.
     - (b) A stamp older than the process start gets 401, which costs one retry.
     - (c) New receipt fields.
   - Do not restart or reinstall the live node as part of this brick. The owner runs the deployment.
2. **New installs.** `--init` writes strict mode with a loopback bearer:
   - `--call` and `new4-health.sh` keep working through the auto-ASKO.
   - Lab rooms pass `--auth legacy` until step 4.
3. **Owner opt-in per node** (each step can be undone by editing one flag):
   - (a) `--cred issue` a replacement for each trusted_clients key, with an explicit TTL. Hand over the key file and its sidecar.
   - (b) Switch the clients to v2 signatures.
   - (c) Set `bearer_scope:"loopback"`. First check that every tunnel or bridge terminates on 127.0.0.1. The Realmdoor tunnel to the ChatGPT gateway must be proven loopback by the owner before this flip.
   - (d) Issue `peer` credentials for routers. Pin the ROUTER key in authorized_keys with `command="new4-gate --stdio --as <id>",restrict`. Act-As is honoured in legacy mode too (B3-13), so a pinned key gets its credential's scope at once, not only after (e). Do not pin the key new4ctl uses (section 3 item 12).
   - (e) Remove trusted_clients and set `credentials_strict:true`.
4. **Lab.** When the lab owner wires the peer credentials, drop `--auth legacy`:
   - Room peer credential: `--shell-cmd '^echo new4-mark-[0-9a-f]{24}$'` plus the read tools.
   - The house ROUTER key is pinned to `--as`, and new4ctl gets its own unpinned key (section 3 item 12).
   - The room peer credential must also list the write tools that realms.sh steps 6 and 7 use to provoke refusals: `new4_process_stop`, `new4_release`, `new4_input`, plus `new4_capture`, `new4_resolve`, `new4_file_metadata`, `new4_file_read` and `new4_node`. Otherwise those steps get `capability_denied` and stop testing `id_conflict` and `lease_denied`.
   - Keep at least one acceptance run in legacy mode (for example clean-node.sh with `--auth legacy`) until every live node is strict, because live nodes run legacy.
5. **Cleanup** one release later: remove the v1 signature path once `--cred list` shows no legacy rows.

## 7. Tests, each mapped to a gate

The gates are numbered:
- G1: distinct credential
- G2: audience, realm and expiry
- G3: rotate and revoke
- G4a: no query tokens
- G4b: no static secret in an APK
- G4c: no leak into receipts or logs
- G4d: no bearer = root
- G5: shell needs a capability or an ASKO
- G6: least privilege
- G7: negatives
- G8: secret scan, fixtures, live gateway unchanged

### Positive

| test | gate |
|---|---|
| `least_privilege_positive`: a credential with tools [new4_node_status] calls it over signed v2 /v1/call and gets 200. The receipt has cred_id, role, provider and auth:'cred'. tools/list shows only that tool. | G6 G1 |
| `tool_outside_scope_refused`: the same credential gets 403 capability_denied on new4_file_read and new4_shell_exec. | G6 |
| `shell_scoped_regex`: `^echo new4-mark-[0-9a-f]{24}$` allows the marker command and refuses `echo x; id`, `echo $(id)`, a different marker length, and timeout_ms > max. | G5 G6 |
| `process_start_argv_exact`: an argv capability allows exactly `["/usr/bin/true"]` and refuses any extra argument. | G5 |
| `shell_with_asko_once`: with no capability, an ASKO for (op, hash, principal) runs once. A second consume is refused. An ASKO for another command, another principal or another op, or an expired one, is refused. 10 parallel consumes give exactly one winner. | G5 |
| `call_cli_auto_asko`: in strict mode `--call new4_shell_exec` works on loopback. A repeated op_id returns `replayed:true` with one result receipt (the clean-node.sh step 5 invariant). | G5 G4d |
| `stdio_act_as_peer`: `--stdio --as <peer>` runs the allowed echo. The same stdio without `--as` gets shell_denied. With `--as` naming a revoked, expired, other-realm or `kind:client` credential, the gateway answers HTTP 401, and stdio relays it as a JSON-RPC error `-32001 unauthorized` carrying the request's id (not a bare `{"error"}` line). The same holds in legacy mode. Act-As cannot raise scope above the credential's. | G4d G5 |
| `rotate_overlap_and_cutoff`: with grace 2 s both credentials work, then only the new one. With grace 0 the old one fails at once. Rotation cannot widen tools. | G3 |
| `rotate_keeps_lease_isolation`: a lease taken by the old cred_id is lease_denied for the new one. | G1 G3 |
| gateway.test.mjs (existing, unmodified) passes in legacy mode with no ctx. | G8 |

### Negative

| test | gate |
|---|---|
| `revoked_refused_no_restart`: after `--cred revoke`, the next request gets 401 with a body byte-identical to an unknown key. The receipt has reason=revoked. | G3 G7 |
| `revoked_stays_revoked_after_restart`: revoke, close the server, build a new Gateway + serve on the same root, and the credential is refused. Restoring an older credentials.json with the credential active still gets it refused. | G3 G7 |
| `revocation_log_tampered_fails_closed`: flip one byte in, delete a middle line of, or delete the LAST line of revoked.jsonl → signed calls get 503 `{"error":"unavailable"}`, and the receipt has reason=store_degraded. The loopback bearer can still read. | G3 G7 |
| `expired_refused`: an expires_at in the past is refused, now === expires_at is refused, a future not_before is refused. Strict mode refuses a credential with no expires_at. | G2 G7 |
| `wrong_realm_refused`: a credential with realm beta on an alpha node is refused. A v2 signature made with realm beta is refused. | G2 G7 |
| `wrong_audience_and_cross_node_replay`: a credential with audience room2 is refused on room1. A captured valid request to node A is replayed byte-for-byte to node B, where B holds a record with the same cred_id and public key but `audience:B` (so only the v2 signature binding can refuse it), and it gets 401. If B's record kept audience A, the record check alone would refuse the replay, and the test would pass even with v2 binding broken. | G2 G7 |
| `forged_refused`: wrong key, bit-flipped signature, tampered body, tampered path, unknown cred_id, and v1 from a non-legacy credential in strict mode each get 401. | G7 |
| `replayed_refused`: a repeated nonce, a stamp older than 60 s, a stamp more than 5 s in the future, a request signed before bootAt and resent after a restart within 60 s, and a request signed 4 s ahead of the clock just before a restart and resent just after it each get 401. | G7 |
| `no_query_tokens`: `/v1/call?token=x`, `/mcp?access_token=x`, `/v1/call#k` get 400, and the receipt route is `other` with no query text. signed-client throws on a URL with a search part. | G4a |
| `bearer_not_root`: in strict mode the bearer from a non-loopback stub (through the exported `handler`/`peerAddress` seam) gets 401. The loopback bearer gets shell_denied for shell_exec with no ASKO, and new4_node works. In legacy mode the bearer behaves exactly as today (a regression pin). | G4d G8 |
| `authorize_before_routing`: a config with a `native_nodes` ssh peer and a stub `ssh` executable first on PATH that touches a marker file. An unauthorised shell_exec with `node_id`=peer leaves no marker. (`bounded` is an ESM export and cannot be spied on. A shell call reaches the peer through native-commander.mjs:107 `executeNative→peer()`, not through routeNative, which only routes `args.uri`. authorize() sits in execute() before both.) | G5 |
| `unconstrained_shell_not_issuable`: `--cred issue --tools new4_shell_exec` with no --shell-cmd, or `--tools '*'`, is refused. | G5 |
| `private_key_never_printed`: issue output has no PEM. The key file is 0600. A second issue to the same --out fails ('wx'). An --out under a .git directory is refused. | G4b G4c |
| `receipts_and_logs_redacted`: a session using a sentinel bearer, nonce, signature, a PEM and the command `true SENTINEL_SECRET_xyz`. The command must not print the sentinel: state/native/<op>.json keeps stdout by design for `replayed:true`, so `echo` would false-fail the grep. That replay store is listed as a known limit. then a grep of receipts.jsonl, revoked.jsonl, state/ and the captured stderr, finds none of them. command_sha256 is present. redact() strips an injected `authorization` key. | G4c |
| `store_fail_closed`: a corrupt credentials.json in strict mode gives 503 `{"error":"unavailable"}` for signed calls (reason=store_degraded in the receipt), never an admit. | G7 |
| `concurrent_issue_revoke`: 20 parallel runs lose no record and no tombstone (lockfile). | G3 |

### Acceptance

| test | gate |
|---|---|
| `tests/acceptance/credentials.sh` (container, no network): install strict, issue a least-privilege credential, status OK, shell refused, revoke, `kill -9` + restart, still 401. Rotate windows. A forged, an expired and a wrong-realm key file are all refused. `--cred verify` passes. The existing token-not-in-logs check (clean-node.sh:44) is extended to every file under clients/. Afterwards, outside the container, run clean-node.sh unchanged (strict default) and lab.sh/realms.sh with `--auth legacy`. realms.sh needs the compose lab and cannot run inside a `--network none` container. The token check matches by value with `grep -F -f -` (the token on stdin, as realms.sh:98 does), never `grep "$(cat node.token)"`, which puts the token in argv. Coordination for the tests/ owner: clean-node.sh step 5 ends with `|| true` and counts result receipts, so it would also pass if the second call were refused by the ASKO layer. Add `echo "$B" | grep -q '"replayed": true'`. | G3 G6 G7 G8 |
| realms.sh step 5b (lab owner adds it): a beta credential is refused by alpha even with the same public key installed. | G2 |

### Secret scan

| test | gate |
|---|---|
| `scan/secret-scan.test.sh`: plant canaries in a temp git repo (committed then deleted → history), in a zip named `.apk` with `res/values/token.xml` and a `resources.arsc` string, in a log, and in a fixture. The scanner fails on each and prints only `file:line type first4`. It exits 0 on a clean repo. | G8 G4b |
| `fixtures_have_no_static_keys`: any `BEGIN .*PRIVATE KEY` or `c_…` key file under realmdoor/test, tests/, lab/ (excluding git-ignored lab/.runtime) fails the scan. A tracked file under lab/.runtime fails. | G8 |

## 8. Sweep findings this brick must fix

Must fix in B3 (product repo):
- **SECURITY.md:11 pre-commit grep** (low) is replaced by `scan/secret-scan.sh`. The patterns are:
  - PEM `BEGIN [A-Z ]*PRIVATE KEY`
  - `Bearer [A-Za-z0-9._-]{20,}`
  - `[?&](t|token|access_token|api_key|key|secret)=`
  - 40+ char base64url/hex next to token/key/secret
  - `--apk` mode: every string-pool entry in resources.arsc and classes*.dex of 20+ chars of base64url/hex with Shannon entropy ≥ 3.5 bits/char is type `bearer-like`, and so is any value whose resource name matches token|key|secret|password. The real n4dash token is 28 chars, below the 40-char rule, and its APK has no res/values/token.xml entry: aapt compiles it into resources.arsc's UTF-8 pool, where `strings -n 8` finds it.
  - `ghp_`, `github_pat_`, `AKIA`
  - the live node.token and client key contents, matched by value and never printed. They are fed through `grep -F -f -` or a file descriptor, never through argv (/proc/<pid>/cmdline)
  - canaries in scan/secret-scan.test.sh are built at run time (for example `openssl genpkey` into mktemp, or a token split into pieces), never as literals in a tracked file. Otherwise `--tree` and `fixtures_have_no_static_keys` fail on the scanner's own test. allow.txt entries are `path:line:sha256(match)`, not globs, so an allow entry cannot hide a different secret on that path.
  - privacy patterns: the owner hostname list, the owner first name, `/home/<user>`, 100.64/10 and 192.168/16 outside allowed paths

  Targets: `git log -p --all`, the tree, `--staged`, any `--apk` (unzip, then `strings` over resources.arsc and classes*.dex), logs, state/, fixtures. Output: file:line, type and first 4 characters only.
- **realmdoor.mjs token handling** (low, "add a test that receipts/stdout never contain the token"): covered by `receipts_and_logs_redacted`.
- **lab/.runtime host keys** (low): the scanner fails if anything under lab/.runtime is tracked or included in a release tarball. (The keys were partly echoed by an earlier scan. Regenerating them is the lab owner's call and is not part of this brick.)
- **Query tokens as a class** (medium, from N4Remote `?t=`): the gateway refuses any query string, and the scanner flags `?t=`/`?token=` patterns.
- **Static APK token as a class** (high, new4-dash): the product mechanism is now a per-device generated key plus a TTL plus revoke (`--cred issue --public-key` from the device). The scanner's `--apk` mode detects a baked-in token. Owner-run acceptance: `scan/secret-scan.sh --apk "$LEGACY_APK"` must report `resources.arsc` with type `bearer-like`. Keep the legacy APK and scan output in the owner workspace.

Flagged but NOT fixed here (outside the product repo, or not a credential fix). Each needs its own owner-run brick:
- new4-dash / n4remote: rotate the legacy token, remove the embedded resource, drop `?t=`, add TLS or restrict cleartext, move hosts to runtime config, replace the raw-token handshake in N4Cast with a challenge. Keep the owner app artifacts in the owner workspace.
- Review owner hostnames, names and home directories in history, MANIFEST.json origins, pingpong/, and fabric/profiles/owner-mesh/ before preparing a release snapshot.

## 9. Rollback

- Per node: remove `credentials_strict` and `bearer_scope` from node.json (or set them false/"legacy") and restart → today's behaviour. credentials.json, revoked.jsonl and asko/ can stay; legacy mode ignores them.
- New install that went strict by mistake: `install.sh --auth legacy` on a fresh config, or flip the flags.
- Code rollback: revert the single B3 commit. trusted_clients was never rewritten, so old code reads the old node.json unchanged. The new receipt fields are additive, so `verifyLines` and health/verify-receipts.mjs still verify the chains.
- Do not delete revoked.jsonl as a rollback step. A revoked key stays revoked; reissue a new credential instead.

## 10. Out of scope, and known limits

Out of scope for this brick:
- Changing, restarting or reinstalling the live gateway, or flipping its flags. That is the owner's step.
- Editing lab/ or fabric/: only the coordination notes in section 3 item 12.
- The Android client, Keystore enrollment UI, an `/v1/enroll` endpoint, or key attestation.
- Pushing revocations across nodes: revocation is per node; revoke on each node.
- Proof-of-possession capability tokens and an issuer key (design 2), and HMAC'd receipt fingerprints and output digests (design 3). Both are possible later bricks.
- Signed (not just chained) receipts.
- An approve/ask UI beyond the CLI.
- History rewrite and owner-app fixes (section 8).

Known limits, recorded in SECURITY.md:
- ASKO and the bearer are local trust: whoever runs as the gateway user can self-approve.
- The regex form of shell capability is a guard, not a sandbox (`find -exec`, `awk system()`). argv-exact is the recommended form.
- The boot floor costs one retry across a restart.
- Rewriting the whole revoked.jsonl by an attacker with disk access is not detected, and `verifyLines` alone does not detect truncation of the tail either. Mitigation, in scope: `--cred revoke` also sets `status:"revoked"` in credentials.json and records `revocations_head:{seq,hash}` there. loadStore is degraded when revoked.jsonl is shorter than that head or does not contain it. (Restoring both files from one old backup still resurrects a key. Known limit.)
- Loopback is not the owner: SSH `-L` forwards and tunnel daemons (cloudflared, the ChatGPT tunnel) arrive from 127.0.0.1. `bearer_scope:"loopback"` protects only against a bearer sent over the network, not against a bearer leaked to a tunnel.
- Shell-equivalent effects outside SHELL_EFFECTS: `new4_input` type+enter on an `input_enabled` surface with a terminal, and `new4_file_write` into a file_root that covers dotfiles or autostart (the sensitive regex does not list .bashrc, .profile or .local/bin). Keep input_enabled off and file_roots narrow on strict nodes.
- state/native/<op>.json keeps the full stdout/stderr of every write operation for `replayed:true`. A command that prints a secret leaves it there (pre-existing, not new in B3). The scanner's `--logs` target includes state/native.
- The credentials.lock stale-steal (30 s by mtime) can race when two writers steal at once. Steal by `rename` to a unique name and re-check, and test the stale path.
- Legacy trusted_clients have no expiry until they are migrated. B3 counts as met only on strict nodes.

## Skeptic review

Pass date: 2026-11-21, against HEAD a83abbb plus the working tree (read-only). `[fixed]` = the spec text above was corrected in place. `[open]` = it needs an owner or another brick. The pre-review copy is at B3-SPEC.md.pre-skeptic.

### (a) The named functions, files and fields exist as described

1. [fixed] The base commit is stale. HEAD is a83abbb, which added deny-receipt coalescing (`denyWindow`, `deny_window_ms`, `suppressed_since_last`) and `safeOpId`. serve() lines are about +5 from the ones cited. The names hold: verifyLines, routeNative, samePrincipal, the tools/list filter, receipt(), initConfig, `--stdio`, `--call`, receiptFile `replayed:true` (nc:146), shell_exec receipt (nc:174), `bounded` (nc:153) and the sensitive regexes (nc:75, rd:39).
2. [fixed] The claim that new4ctl reaches the node through `--stdio` is wrong. new4ctl runs `ssh host new4-gate --call …` and `ssh host cat receipts.jsonl` (crates/new4ctl/src/transport.rs `call()`, `fetch_receipts`). Only the fabric router uses `--stdio`.
3. [fixed] The claim that shell forwarding is prevented by running authorize() "before routeNative" has the wrong reason. routeNative only routes calls that carry `args.uri`. Shell calls reach a peer through native-commander.mjs:107 (`executeNative→peer()`). The placement in execute() is still correct, because it precedes both paths.
4. [fixed] credentials.mjs needs `atomic`, which is not exported, and importing from realmdoor.mjs would create an ESM cycle. Correction: a shared `chain.mjs` module, re-exported from realmdoor.mjs.
5. [fixed] Naming the export `resolve` collides in readability with the Promise `resolve` used all over realmdoor.mjs. Renamed to `resolveCred`.
6. [fixed] redact() is said to strip "the node token value", but the Gateway never sees the token (only serve() and main() do). Correction: serve() sets `gateway.secretValues`.
7. [fixed] SECURITY.md pre-commit grep is at line 11, not 12. MANIFEST.json lists realmdoor files and must list the new ones.
8. [fixed] The APK claim `res/values/token.xml` is wrong. n4dash.apk has only `resources.arsc` and `classes.dex`; the value is compiled into the arsc UTF-8 string pool (`strings -n 8` finds it, and `-e l` does not).
9. Confirmed: package.json still says `tests/gateway.test.mjs` (wrong). `node --test test/` runs the directory, checked on node 26.

### (b) The clean-node and lab acceptance tests stay meaningful

10. [fixed] Pinning "the house SSH key" to `--stdio --as` breaks the lab. A single key (`/etc/new4/ssh/id_ed25519`) serves both the router and new4ctl. A forced stdio command replaces every `new4-gate --call` and `cat`, so `new4ctl mesh status`/`prove` fail in up.sh, prove.sh, chaos.sh and realms.sh steps 1 and 4. Correction: new4ctl keeps a separate, unpinned key until it speaks stdio. "fabric/ and new4ctl: no change is needed" was false.
11. [fixed] The room peer credential described as "read tools" would turn realms.sh steps 6 and 7 (`new4_process_stop` id_conflict, `new4_release`/`new4_input` lease_denied) into `capability_denied`. Those steps would then stop testing what they claim. The required tool list is now spelled out.
12. [fixed] credentials.sh (container, `--network none`) cannot "then run realms.sh": realms.sh needs the compose lab. They now run separately, realms.sh with `--auth legacy`.
13. [open, tests/ owner] clean-node.sh step 5 does `B=$(… ) || true` and only counts result receipts. Under strict mode, a second call refused by the ASKO layer would also pass, so the step would no longer prove replay protection. A one-line `replayed: true` assertion was recommended to the tests/ owner.
14. [fixed] Live nodes run legacy, and the lab's legacy opt-out ends at migration step 4. A legacy-mode acceptance run must stay until every live node is strict.
15. [fixed] Day 0 is not behaviour-neutral as written:
    - (i) authorize() rule 2 would take shell away from existing `trusted_clients` that list `new4_shell_exec`. Rule 2c now covers legacy records in legacy mode.
    - (ii) Changing `principal` to `cred:<id>` for legacy records changes receipts and the native fingerprint `digest({name,args,principal})`, so pre-upgrade operation ids become `id_conflict`. Legacy records keep `principal=keyId`.
16. [fixed] The `--stdio` relay writes non-200 bodies (`{"error":"unauthorized"}`, no JSON-RPC id) straight to stdout. Once 401 and 403 become normal on the peer path, native-commander `peer()` and the router would report `peer_failed` or time out instead of a clear refusal. Correction: relay them as JSON-RPC errors carrying the request's id.
17. [fixed] The a83abbb deny coalescing keys on `error|route|principal`. Every authentication refusal is `unauthorized` with principal null, so a `revoked` denial is suppressed within 10 s of any other 401. The spec's own test `revoked_refused_no_restart` ("receipt has reason=revoked") would then be flaky. The key now includes reason and the known cred_id.

### (c) No gate is claimed covered without a test that would fail if the gate broke

18. [fixed] `wrong_audience_and_cross_node_replay`: when B's record keeps audience A, the record check alone refuses the replay, so the test passes even if the v2 signature does not bind the audience (B3-8). B's record must say audience B.
19. [fixed] B3-9 boot floor: `stamp < bootAt` does not close restart replay. With ±60 s skew allowed, a request captured before the restart can carry a future stamp later than bootAt. The floor is now `bootAt + 5 s`, future stamps are refused, and a test covers it.
20. [fixed] `revocation_log_tampered_fails_closed` tested only a byte flip and a middle-line deletion. Deleting the last line passes `verifyLines` and un-revokes the newest revocation. A `revocations_head` in credentials.json was added, and the known-limit text ("only partial edits are detected") was false.
21. [fixed] `bearer_not_root` uses "a socket stub", but serve() builds its server internally and gives no seam. A stub that production never reads makes a test that cannot fail. An exported `handler`/`peerAddress` seam is now required.
22. [fixed] `authorize_before_routing` "never calls bounded('ssh')": an ESM export cannot be spied on. The test now uses a stub `ssh` on PATH that drops a marker file.
23. [fixed] `receipts_and_logs_redacted` with `echo SENTINEL…` would fail against a correct implementation, because state/native/<op>.json stores stdout by design. The test now uses `true SENTINEL…`, and the replay store is listed as a known limit.
24. [fixed] G4b (APK): no listed pattern matches the real 28-char token. The 40+ char rule misses it, and there is no `Bearer` prefix in the arsc. An entropy rule and a resource-name rule for `--apk` were added. The canary should be about 28 chars.
25. [fixed] The scanner's own canaries, if committed as literals, make `--tree` and `fixtures_have_no_static_keys` fail on the repo itself. And a glob allow.txt can mask real secrets. Canaries are now generated at run time, and allow entries are `path:line:sha256`.
26. [fixed] B3-13: in legacy mode Act-As was silently ignored. After migration step 3(d), a pinned `--as` key would be full owner-local, and a revoked peer credential would keep working until step 3(e). Act-As is now honoured, or refused, in both modes, and a test covers it.
27. [fixed] B3-15 ("every refusal is the same 401") contradicted the spec's own 503 store_degraded, 403 capability_denied/shell_denied and 400 query_not_allowed. B3-15 is now scoped to authentication refusals, with one fixed 503 body.
28. [open] G8 "live gateway unchanged" has no test that could fail. gateway.test.mjs (now edited by another agent, so not "unmodified") has no v1 trusted_clients case, and the live workstation gateway lives at another prefix (`~/.local/share/new4/gateway`, MANIFEST.json). Recommended: add `legacy_v1_trusted_client_unchanged`: v1 signature accepted, principal=keyId, its tool list including shell honoured, bearer from a non-loopback stub accepted. G8 then rests on that plus the process rule "no step touches the live prefix".
29. [open] The credentials.lock stale-steal path (30 s by mtime) has a classic double-steal race, and `concurrent_issue_revoke` does not exercise it. It is now listed in the known limits.

### (d) No new secret path (argv, env, receipts, logs)

30. [fixed] deny() receipts gaining `cred_id` would write the attacker-supplied `X-New4-Key` and `X-New4-Act-As` header text into receipts. Today deny receipts never contain header text, and a misconfigured client could put a token in that header. Now only a cred_id that resolves to a known record is written; otherwise null.
31. [fixed] The token-in-logs check in credentials.sh, "extending clean-node.sh:44", inherits `grep "$(cat node.token)"`, which puts the token in grep's argv (/proc/<pid>/cmdline). The scanner's "match live node.token by value" had the same risk. Both now use `grep -F -f -` with the value on stdin, as realms.sh:98 does.
32. [fixed] `--cred issue --kind peer` would generate a private key into clients/ on the node, but Act-As needs no key. The result would be a secret with no purpose, usable over the network on a Tailscale bind. Peer records now carry no key material, and the signed path refuses them.
33. [fixed] The child env scrub covered only shell_exec. process_start (nc:164) also passes `process.env`.
34. [fixed] The ASKO effect hash covered only the command. The same approval could run on another node through forwarding, or with a different timeout. It now binds tool, node_id, command or argv, and timeout_ms.
35. [open] `--cred issue` without `--public-key` generates a client private key on the node and "hands over the key file". That transport is a secret path the spec does not govern. Recommended: make `--public-key` the default for `kind:client` once the phone or remote enrollment exists. Until then, print a one-line warning and remind the owner to delete clients/<id>.key after handover.
36. [open, pre-existing] `--call '<json>'` and `--asko approve --command 'cmd'` put the command in argv (ps, shell history). Today this is not a secret path. A command that embeds a secret would leak there. Recommended: `--command-file -`, which reads the command from stdin.
37. [fixed, known limits] Further limits added:
    - "Loopback ≠ owner": tunnels and `ssh -L` forwards arrive from 127.0.0.1.
    - Input on an `input_enabled` surface, and `new4_file_write` into dotfiles or autostart, are shell-equivalent without passing SHELL_EFFECTS.
    - state/native replay records keep stdout.

No secret values were printed during this pass. The n4dash token was checked only by length (28) and by a hit count in resources.arsc. Its value and first characters were not output.
