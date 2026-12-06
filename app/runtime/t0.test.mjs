import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  closeSync, linkSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, symlinkSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { matches, schema } from '../contract/schema-validation.mjs';
import { digestJson } from './t0.mjs';

const cli = fileURLToPath(new URL('./t0.mjs', import.meta.url));
const offProfile = fileURLToPath(new URL('./fixtures/probe-off.json', import.meta.url));
const operationId = 'operation-test-probe';

function testDir(t) {
  const dir = mkdtempSync(fileURLToPath(new URL('./.t0-test-', import.meta.url)));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function probe(data, { args = [], captureParent = dirname(data) } = {}) {
  const capture = mkdtempSync(join(captureParent, '.capture-'));
  const outputFile = join(capture, 'stdout');
  const errorFile = join(capture, 'stderr');
  try {
    const stdout = openSync(outputFile, 'wx');
    const stderr = openSync(errorFile, 'wx');
    let run;
    try {
      run = spawnSync(process.execPath, [cli, 'probe', '--data', data, ...args], {
        stdio: ['ignore', stdout, stderr], timeout: 10_000,
      });
    } finally {
      closeSync(stdout);
      closeSync(stderr);
    }
    assert.ifError(run.error);
    return { status: run.status, stdout: readFileSync(outputFile, 'utf8'), stderr: readFileSync(errorFile, 'utf8') };
  } finally {
    rmSync(capture, { recursive: true, force: true });
  }
}

function receiptFile(data) {
  const files = readdirSync(data);
  assert.equal(files.length, 1);
  assert.match(files[0], /^probe-[a-f0-9]{64}\.jsonl$/);
  return join(data, files[0]);
}

function readReceipts(file) {
  const lines = readFileSync(file, 'utf8').split('\n');
  assert.equal(lines.pop(), '');
  const receipts = lines.map((line) => JSON.parse(line));
  assert.deepEqual(receipts.map(({ phase }) => phase), ['intent', 'result']);
  for (const receipt of receipts) {
    assert.ok(matches(schema.$defs.T0ProbeReceipt, receipt));
    assert.ok(matches(schema, receipt));
  }
  return receipts;
}

test('real T0 output, manifest and receipts validate against schema.json', (t) => {
  const data = join(testDir(t), 'data');
  const run = probe(data);
  assert.equal(run.status, 0, run.stderr);
  const output = JSON.parse(run.stdout);
  assert.ok(matches(schema, output));
  assert.ok(matches(schema.$defs.T0ProbeOutput, output));
  assert.ok(matches(schema.$defs.EnvironmentManifest, output.manifest));

  const { body, schema_version, digest } = output.manifest;
  assert.equal(body.actual.probe.os, process.platform);
  assert.equal(body.actual.probe.arch, process.arch);
  assert.ok(body.actual.probe.cpu_count > 0);
  assert.ok(body.actual.probe.total_ram_bytes >= body.actual.probe.free_ram_bytes);
  assert.ok(body.actual.probe.free_disk_bytes >= 0 && body.actual.probe.free_disk_bytes !== null);
  assert.equal(body.actual.tiers.T1.state, 'UNASSESSED');
  assert.equal(digest, digestJson({ schema_version, body }));
  assert.equal(output.work.output_digest, digest);

  const [intent, result] = readReceipts(receiptFile(data));
  assert.equal(intent.work_id, output.work.work_id);
  assert.equal(intent.operation_id, output.work.operation_id);
  assert.equal(result.work_id, output.work.work_id);
  assert.equal(result.operation_id, output.work.operation_id);
  assert.ok(intent.at <= body.observed_at && body.observed_at <= result.at);
  assert.deepEqual(body.receipt_ids, [intent.receipt_id, result.receipt_id]);
  assert.deepEqual(result.output, output);
});

test('SHA-256 is deterministic for equal input regardless of nested property order', () => {
  const canonical = '{"a":[{"x":1,"y":2},3],"z":0}';
  const expected = createHash('sha256').update(canonical).digest('hex');
  assert.equal(digestJson({ z: 0, a: [{ y: 2, x: 1 }, 3] }), expected);
  assert.equal(digestJson({ a: [{ x: 1, y: 2 }, 3], z: 0 }), expected);
  assert.notEqual(digestJson({ a: [3, { x: 1, y: 2 }], z: 0 }), expected);
});

test('the probe writes its receipts under the data directory and leaves neighboring files untouched', (t) => {
  const dir = testDir(t);
  const data = join(dir, 'data');
  const sentinel = join(dir, 'outside.txt');
  mkdirSync(data);
  writeFileSync(sentinel, 'untouched');

  const run = probe(data);
  assert.equal(run.status, 0, run.stderr);
  assert.equal(readFileSync(sentinel, 'utf8'), 'untouched');
  assert.deepEqual(readdirSync(dir).sort(), ['data', 'outside.txt']);
  readReceipts(receiptFile(data));
});

test('redirected data and receipt paths cannot receive out-of-directory writes', { skip: process.platform === 'win32' }, (t) => {
  const dir = testDir(t);
  const outside = join(dir, 'outside');
  const data = join(dir, 'data');
  const redirected = join(dir, 'redirected');
  const sentinel = join(outside, 'sentinel');
  mkdirSync(outside);
  mkdirSync(data);
  writeFileSync(sentinel, 'untouched');
  symlinkSync(outside, redirected);
  const receiptLink = join(data, `probe-${digestJson(operationId)}.jsonl`);
  symlinkSync(sentinel, receiptLink);

  assert.equal(probe(redirected).status, 1);
  assert.equal(probe(join(redirected, 'new'), { captureParent: dir }).status, 1);
  assert.equal(probe(data, { args: ['--operation-id', operationId] }).status, 1);
  unlinkSync(receiptLink);
  linkSync(sentinel, receiptLink);
  assert.equal(probe(data, { args: ['--operation-id', operationId] }).status, 1);
  assert.deepEqual(readdirSync(outside), ['sentinel']);
  assert.equal(readFileSync(sentinel, 'utf8'), 'untouched');
});

test('an OFF feature profile records a hard denial without a probe manifest', (t) => {
  const data = join(testDir(t), 'data');
  const args = ['--profile', offProfile, '--operation-id', operationId];
  const run = probe(data, { args });
  assert.equal(run.status, 3, run.stderr);
  const output = JSON.parse(run.stdout);
  assert.ok(matches(schema, output));
  assert.equal(output.work.status, 'denied');
  assert.equal(output.work.reason, 'feature_off');
  assert.equal(output.work.output_digest, null);
  assert.equal(output.manifest, null);
  const [, result] = readReceipts(receiptFile(data));
  assert.deepEqual(result.output, output);
  const retry = probe(data, { args });
  assert.equal(retry.status, 3, retry.stderr);
  assert.equal(retry.stdout, run.stdout);
  readReceipts(receiptFile(data));
});

test('restarting with the same operation ID replays the output without appending a receipt', (t) => {
  const data = join(testDir(t), 'data');
  const args = ['--operation-id', operationId];
  const first = probe(data, { args });
  assert.equal(first.status, 0, first.stderr);
  const file = receiptFile(data);
  const before = readFileSync(file, 'utf8');
  const second = probe(data, { args });
  assert.equal(second.status, 0, second.stderr);
  assert.equal(second.stdout, first.stdout);

  const changed = probe(data, { args: [...args, '--profile', offProfile] });
  assert.equal(changed.status, 1);
  assert.equal(changed.stdout, '');
  assert.match(changed.stderr, /conflict/);
  assert.equal(receiptFile(data), file);
  assert.equal(readFileSync(file, 'utf8'), before);
  readReceipts(file);
});

test('an intent without a complete result fails closed on retry', (t) => {
  const data = join(testDir(t), 'data');
  const args = ['--operation-id', operationId];
  const first = probe(data, { args });
  assert.equal(first.status, 0, first.stderr);
  const file = receiptFile(data);
  const partial = `${readFileSync(file, 'utf8').split('\n')[0]}\n`;
  writeFileSync(file, partial);

  const retry = probe(data, { args });
  assert.equal(retry.status, 1);
  assert.match(retry.stderr, /outcome_unknown/);
  assert.equal(readFileSync(file, 'utf8'), partial);
});
