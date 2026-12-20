// MANIFEST.json must describe the files as they are. Run: node --test tools/
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
test('MANIFEST imported entries are current', () => {
  const out = execFileSync(process.execPath, [fileURLToPath(new URL('./manifest.mjs', import.meta.url)), 'check'], { encoding: 'utf8' });
  assert.match(out, /RESULT PASS/);
});
