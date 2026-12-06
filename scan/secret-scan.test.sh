#!/bin/sh
# Tests for scan/secret-scan.sh. Every canary is built at run time (openssl/node into mktemp); none is a
# literal in a tracked file, so --tree and --fixtures on this repo do not trip over this test.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SCAN="$HERE/secret-scan.sh"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
FAIL=0
pass() { printf 'PASS  %s\n' "$*"; }
no() { printf 'FAIL  %s\n' "$*"; FAIL=1; }
rand() { node -e 'process.stdout.write(require("crypto").randomBytes(+process.argv[1]).toString("base64url"))' "$1"; }
pem() { if command -v openssl >/dev/null 2>&1; then openssl genpkey -algorithm ed25519 2>/dev/null; else node -e 'process.stdout.write(require("crypto").generateKeyPairSync("ed25519").privateKey.export({type:"pkcs8",format:"pem"}))'; fi; }
newrepo() { mkdir -p "$1"; git -C "$1" init -q; git -C "$1" config user.email t@example.invalid; git -C "$1" config user.name t; git -C "$1" config commit.gpgsign false; }
# expect_hit LABEL TYPE SECRET -- scanner args: exit 1, TYPE reported, the full secret never printed
expect_hit() {
  L=$1; TY=$2; S=$3; shift 4
  OUT=$("$SCAN" --allow /dev/null "$@" 2>/dev/null) && RC=0 || RC=$?
  if [ "$RC" = 1 ] && printf '%s\n' "$OUT" | grep -q " $TY " && ! printf '%s\n' "$OUT" | grep -q -F -e "$S"; then pass "$L: $TY reported with first4 only"
  else no "$L (exit $RC): $(printf '%s\n' "$OUT" | cut -d' ' -f1,2 | head -3)"; fi
  printf '%s\n' "$OUT" | awk '{ if (length($3) > 6) bad=1 } END { exit bad }' || no "$L: a printed field is longer than first4"
}

# 1. clean repo: exit 0 on every git mode
newrepo "$T/clean"; printf 'hello\n' > "$T/clean/README"; mkdir -p "$T/clean/tests"; printf 'ok\n' > "$T/clean/tests/a.txt"
git -C "$T/clean" add -A; git -C "$T/clean" commit -qm init
"$SCAN" --allow /dev/null --repo "$T/clean" --tree --history --staged --fixtures >/dev/null 2>&1 && pass "clean repo: exit 0" || no "clean repo was flagged"

# 2. history: a key committed and then deleted is still found
newrepo "$T/hist"; K=$(pem); printf '%s\n' "$K" > "$T/hist/leak.pem"; git -C "$T/hist" add -A; git -C "$T/hist" commit -qm add
git -C "$T/hist" rm -q leak.pem; git -C "$T/hist" commit -qm remove
"$SCAN" --allow /dev/null --repo "$T/hist" --tree >/dev/null 2>&1 && pass "history repo: tree is clean after the delete" || no "tree should be clean"
BODY=$(printf '%s\n' "$K" | sed -n 2p)
expect_hit "history" pem-private-key "$BODY" -- --repo "$T/hist" --history

# 3. staged: a bearer about to be committed
newrepo "$T/stage"; B=$(rand 24); printf 'curl -H "Authorization: Bearer %s"\n' "$B" > "$T/stage/x.sh"; git -C "$T/stage" add x.sh
expect_hit "staged" bearer "$B" -- --repo "$T/stage" --staged
Q=$(rand 9); printf 'http://h:1/x%st=%s\n' '?' "$Q" > "$T/stage/u.txt"; git -C "$T/stage" add u.txt
expect_hit "query token" query-token "$Q" -- --repo "$T/stage" --staged

# 4. APK: res/values/token.xml and a ~28-char token inside resources.arsc
A=$(rand 21); R=$(rand 21)
mkdir -p "$T/apk/res/values"
printf '<resources><string name="api_token">%s</string></resources>\n' "$A" > "$T/apk/res/values/token.xml"
node -e 'const b=Buffer.concat([Buffer.from([2,0,12,0,0,0,0,0]),Buffer.from("app_name\0"+process.argv[1]+"\0","utf8"),Buffer.alloc(4)]);require("fs").writeFileSync(process.argv[2],b)' "$R" "$T/apk/resources.arsc"
printf 'dex\n\0\0\0' > "$T/apk/classes.dex"
(cd "$T/apk" && node -e '
const fs=require("fs"),z=require("zlib");const files=["res/values/token.xml","resources.arsc","classes.dex"];let local=[],central=[],off=0;
for(const n of files){const d=fs.readFileSync(n),c=z.deflateRawSync(d),nb=Buffer.from(n);const crc=z.crc32?z.crc32(d):0;
 const h=Buffer.alloc(30);h.writeUInt32LE(0x04034b50,0);h.writeUInt16LE(20,4);h.writeUInt16LE(8,8);h.writeUInt32LE(crc,14);h.writeUInt32LE(c.length,18);h.writeUInt32LE(d.length,22);h.writeUInt16LE(nb.length,26);
 const ch=Buffer.alloc(46);ch.writeUInt32LE(0x02014b50,0);ch.writeUInt16LE(20,4);ch.writeUInt16LE(20,6);ch.writeUInt16LE(8,10);ch.writeUInt32LE(crc,16);ch.writeUInt32LE(c.length,20);ch.writeUInt32LE(d.length,24);ch.writeUInt16LE(nb.length,28);ch.writeUInt32LE(off,42);
 local.push(h,nb,c);central.push(ch,nb);off+=30+nb.length+c.length}
const cd=Buffer.concat(central),e=Buffer.alloc(22);e.writeUInt32LE(0x06054b50,0);e.writeUInt16LE(files.length,8);e.writeUInt16LE(files.length,10);e.writeUInt32LE(cd.length,12);e.writeUInt32LE(off,16);
fs.writeFileSync("../app.apk",Buffer.concat([...local,cd,e]))')
expect_hit "apk res/values/token.xml" bearer-like "$A" -- --apk "$T/app.apk"
OUT=$("$SCAN" --allow /dev/null --apk "$T/app.apk" 2>/dev/null || true)
printf '%s\n' "$OUT" | grep -q '!resources.arsc:.* bearer-like ' && ! printf '%s\n' "$OUT" | grep -q -F -e "$R" && pass "apk resources.arsc: 28-char token found by entropy, first4 only" || no "apk arsc token not found"

# 5. logs and live values: a log line holding the node token is found by value (the token travels by file, not argv)
mkdir -p "$T/gate/config" "$T/logs"; V=$(rand 32); printf '%s\n' "$V" > "$T/gate/config/node.token"
printf 'started ok\nheader was %s\n' "$V" > "$T/logs/gate.log"
expect_hit "logs live value" live-value "$V" -- --logs "$T/logs" --values-from "$T/gate"
# explicit file inputs must be scanned, and missing paths must fail.
expect_hit "single log file live value" live-value "$V" -- --logs "$T/logs/gate.log" --values-from "$T/gate"
RC=0; "$SCAN" --logs "$T/logs/missing.log" >/dev/null 2>&1 || RC=$?
[ "$RC" = 2 ] && pass "missing log path: exit 2" || no "missing log path: expected exit 2, got $RC"
rm -f "$T/logs/gate.log"; printf 'started ok\n' > "$T/logs/gate.log"
"$SCAN" --allow /dev/null --logs "$T/logs" --values-from "$T/gate" >/dev/null 2>&1 && pass "clean log: exit 0" || no "clean log flagged"

# 6. fixtures_have_no_static_keys: a key under tests/ and a tracked file under lab/.runtime fail
newrepo "$T/fix"; mkdir -p "$T/fix/tests" "$T/fix/lab/.runtime"; F=$(pem); printf '%s\n' "$F" > "$T/fix/tests/fixture.txt"
git -C "$T/fix" add -A; git -C "$T/fix" commit -qm f
expect_hit "fixture key" fixture-private-key "$(printf '%s\n' "$F" | sed -n 2p)" -- --repo "$T/fix" --fixtures
newrepo "$T/rt"; mkdir -p "$T/rt/lab/.runtime"; printf 'x\n' > "$T/rt/lab/.runtime/host_key"; git -C "$T/rt" add -A; git -C "$T/rt" commit -qm rt
expect_hit "tracked lab/.runtime" tracked-runtime "zzzz-never" -- --repo "$T/rt" --fixtures
newrepo "$T/ck"; mkdir -p "$T/ck/tests"; printf 'x\n' > "$T/ck/tests/c_abcdefghijklmnopqrst.key"; git -C "$T/ck" add -A; git -C "$T/ck" commit -qm ck
expect_hit "credential key file" credential-key-file "zzzz-never" -- --repo "$T/ck" --fixtures

# 7. allow.txt entries are exact path:line:sha256, so an allow entry does not hide a second secret on that path
newrepo "$T/al"; B1=$(rand 24); B2=$(rand 24); printf 'Bearer %s\nBearer %s\n' "$B1" "$B2" > "$T/al/a.txt"; git -C "$T/al" add -A
H=$(printf 'Bearer %s' "$B1" | sha256sum | cut -c1-64); printf 'a.txt:1:%s\n' "$H" > "$T/allow"
OUT=$("$SCAN" --allow "$T/allow" --repo "$T/al" --tree 2>/dev/null || true)
[ "$(printf '%s\n' "$OUT" | grep -c ' bearer ')" = 1 ] && printf '%s\n' "$OUT" | grep -q '^a.txt:2 ' && pass "allow entry hides exactly one finding" || no "allow.txt: $OUT"
# the same exact allow entry applies to staged scans.
OUT=$("$SCAN" --allow "$T/allow" --repo "$T/al" --staged 2>/dev/null || true)
[ "$(printf '%s\n' "$OUT" | grep -c ' bearer ')" = 1 ] && printf '%s\n' "$OUT" | grep -q '^staged:a.txt:2 ' && pass "staged allow entry hides exactly one finding" || no "staged allow.txt: $OUT"

[ "$FAIL" = 0 ] && echo "SECRET SCAN TESTS PASS" || echo "SECRET SCAN TESTS FAIL"
exit $FAIL
