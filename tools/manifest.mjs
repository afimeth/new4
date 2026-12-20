#!/usr/bin/env node
// Keep MANIFEST.json honest.
//   node tools/manifest.mjs check    exit 1 if any imported file's repo_sha256 or identical flag is stale, or a listed file is missing
//   node tools/manifest.mjs refresh  recompute repo_sha256 and identical (= repo_sha256 === origin_sha256); notes and origins are kept
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const file = path.join(root, 'MANIFEST.json');
const m = JSON.parse(fs.readFileSync(file, 'utf8'));
const sha = (p) => crypto.createHash('sha256').update(fs.readFileSync(path.join(root, p))).digest('hex');
const mode = process.argv[2];
const problems = [];
for (const e of m.imported || []) {
  if (!fs.existsSync(path.join(root, e.path))) { problems.push(`missing: ${e.path}`); continue; }
  const now = sha(e.path), same = now === e.origin_sha256;
  if (mode === 'refresh') { e.repo_sha256 = now; e.identical = same; }
  else {
    if (e.repo_sha256 !== now) problems.push(`stale repo_sha256: ${e.path}`);
    if (e.identical !== same) problems.push(`wrong identical flag: ${e.path} (is ${same})`);
  }
}
if (mode === 'refresh') { fs.writeFileSync(file, JSON.stringify(m, null, 2) + '\n'); console.log(`refreshed ${m.imported.length} imported entries`); }
else if (mode === 'check') { for (const p of problems) console.log('FAIL', p); console.log(problems.length ? `RESULT FAIL (${problems.length})` : 'RESULT PASS'); process.exitCode = problems.length ? 1 : 0; }
else { console.error('usage: manifest.mjs check|refresh'); process.exitCode = 2; }
