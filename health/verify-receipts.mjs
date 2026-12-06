#!/usr/bin/env node
// Verify a Realmdoor receipt chain: every row's hash matches its content and links to the row before it.
// Usage: node verify-receipts.mjs <receipts.jsonl>     Prints one JSON line; exit 0 only if the chain is intact.
import fs from 'node:fs';
import crypto from 'node:crypto';
const file = process.argv[2];
if (!file) { console.error('usage: verify-receipts.mjs <receipts.jsonl>'); process.exit(2); }
const sha = x => crypto.createHash('sha256').update(x).digest('hex');
const rows = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
let prev = '0'.repeat(64), seq = 0, bad = null;
const boots = new Set();
for (const row of rows) {
  const { hash, ...entry } = row;
  if (entry.seq !== seq + 1) { bad = { seq: entry.seq, reason: 'sequence gap' }; break; }
  if (entry.previous !== prev) { bad = { seq: entry.seq, reason: 'previous hash does not link' }; break; }
  if (sha(JSON.stringify(entry)) !== hash) { bad = { seq: entry.seq, reason: 'row hash mismatch' }; break; }
  prev = hash; seq = entry.seq; boots.add(entry.boot_id);
}
const out = { ok: !bad, rows: rows.length, boots: boots.size, head: prev, ...(bad ? { broken_at: bad } : {}) };
console.log(JSON.stringify(out));
process.exit(bad ? 1 : 0);
