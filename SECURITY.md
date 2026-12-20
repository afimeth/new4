# Security and secret handling

- The node token is generated on the node by `realmdoor --init` and stays in `config/node.token`
  (mode 600). It is never printed, logged or sent. The acceptance test checks this.
- The gateway binds to `127.0.0.1` by default. Reaching it from another device is the job of a
  transport you control (for example SSH over a private network), not of an open port.
- Excluded from the repo by `.gitignore` and by review: node configs, tokens, keys, tunnel profiles,
  runtime state, receipts from real nodes, captures, databases.
- Receipts are hash-chained, not signed. Tampering inside the chain is detectable; a node that
  rewrites its whole chain is not. This is a known limit, not a hidden one.
- Before every commit: `scan/secret-scan.sh --staged` must be clean. It flags private keys, bearer
  strings, query tokens (a `t`, `token`, `access_token`, `key` or `secret` query parameter), long key/secret values, `ghp_`/`github_pat_`/`AKIA`, and
  addresses in `100.64.0.0/10` or `192.168.0.0/16` and `/home/<user>` paths outside `fabric/` (see
  MANIFEST note on the owner edition). Owner hostnames and names go in an untracked file passed with
  `--privacy FILE`. Other targets: `--tree`, `--history`, `--fixtures`, `--logs FILE_OR_DIR`, `--apk FILE.apk`,
  `--values-from GATE_ROOT` (live token and client keys, matched by value, never through argv).
  Output is `file:line type first4` only. `scan/allow.txt` entries are exact `path:line:sha256(match)`.

## Credentials (B3)

- A credential (`cred_id`, `c_` + 20 base32 chars) is its own record in `config/credentials.json`
  (public material only), separate from principal, role, provider and lease. It is bound to one
  audience (this `node_id`) and one realm, it has `not_before` and `expires_at` (default TTL 24 h,
  maximum 30 d), and it lists the exact tools it may call. Role and provider are labels; they grant nothing.
- Lifecycle, all local CLI on the node (local filesystem access is the owner's proof):
  `new4-gate --cred issue|rotate|revoke|list|verify`. `issue` prints the cred id and key file path,
  never a key. Client keys are ed25519; without `--public-key` the private half goes to
  `clients/<cred_id>.key` (0600, created exclusively) with a `.json` sidecar; hand both over and
  delete them from the node. `--out` under a git work tree or an `assets/` directory is refused.
  `kind:"peer"` records carry no key at all and work only through `--stdio --as`.
- Rotation keeps the exact scope (it cannot widen); the old credential expires after `--grace`
  seconds (`--grace 0` revokes it at once). Revocation appends to `config/revoked.jsonl`, an
  append-only, fsync'd, hash-chained log that wins over credentials.json, so restoring an older
  credentials.json cannot resurrect a key. There is no unrevoke. credentials.json records
  `revocations_head`; a broken, truncated or unreadable log fails closed (`503 unavailable`).
- Signature v2 (`X-New4-Sig-Ver: 2`) signs `METHOD, path, sha256(body), stamp, nonce, audience,
  realm`, with audience and realm taken from the gateway's own config, so a request captured for
  one node does not verify on another. Stamps older than 60 s, more than 5 s in the future, or
  below process start + 5 s (boot floor: no replay across a restart) are refused; nonces are
  single-use. v1 is accepted only for legacy `trusted_clients` and never in strict mode.
- URLs never carry tokens: any `?` or `#` in a request URL gets `400 query_not_allowed`, and the
  query text is never logged.
- Every authentication refusal is the same `401 {"error":"unauthorized"}`; the reason is written
  only to the receipt. Receipts and logs never hold headers, nonces, signatures, PEM, the bearer or
  a raw shell command (`command_sha256` instead); `redact()` runs on every receipt.
- Strict mode (`credentials_strict: true`, `bearer_scope: "loopback"`, the default for new installs;
  `install.sh --auth legacy` opts out): the bearer is accepted only from loopback and has every
  tool except `new4_shell_exec` and `new4_process_start`. Those need a scoped capability (an
  argv-exact `--shell-argv`, or an anchored `--shell-cmd` regex with shell metacharacters refused)
  or a single-use owner ask (ASKO) in `state/realmdoor/asko/`, bound to operation id, principal,
  node, realm, tool, command or argv and timeout, valid at most 120 s. `--call` writes that ask
  itself. An unconstrained shell capability (`*`, a catch-all regex, a shell or interpreter as
  argv[0]) cannot be issued. authorize() runs in execute() for every call before any routing or
  forwarding. Child processes get no `NEW4_*` variable and nothing named like a token, secret or key.
- Peers and routers: `new4-gate --stdio --as <cred_id>`, pinned with an authorized_keys
  `command="…",restrict`; the gateway honours `X-New4-Act-As` only from loopback with the bearer,
  only for `kind:"peer"` records, in both modes, and the call gets that record's scope. Refusals
  on the stdio path come back as JSON-RPC errors (`-32001`) carrying the request id. Router
  transport keys stay separate from the key new4ctl uses (new4ctl still speaks `--call`).
- Legacy mode (node.json without the flags, as every live node is today) behaves as before:
  bearer from any peer, v1 `trusted_clients` with their tool lists, owner-local shell.

Known limits:
- ASKO and the bearer are local trust: whoever runs as the gateway user can self-approve.
- The regex form of a shell capability is a guard, not a sandbox (`find -exec`, `awk system()`);
  prefer argv-exact.
- The boot floor costs a signed client one retry (about 5 s) across a gateway restart.
- An attacker with disk access who rewrites both revoked.jsonl and credentials.json from one old
  backup resurrects a key; partial edits and a truncated tail are detected.
- Loopback is not the owner: SSH `-L` forwards and tunnel daemons arrive from 127.0.0.1;
  `bearer_scope: "loopback"` protects only against a bearer sent over the network.
- Shell-equivalent effects outside the two shell tools remain: `new4_input` type+enter on an
  `input_enabled` surface, and `new4_file_write` into a file root that covers dotfiles or autostart.
  Keep input disabled and file roots narrow on strict nodes.
- `state/native/<op>.json` keeps the full stdout/stderr of each write operation for replay; a
  command that prints a secret leaves it there. The scanner's `--logs` covers state/.
- The credentials.lock stale steal (30 s) re-checks the inode it took, but two writers stealing in
  the same instant can still race.
- `--asko approve --command` and `--call` put the command in argv (ps, shell history).
- Legacy `trusted_clients` have no expiry until migrated; B3 counts as met only on strict nodes.
