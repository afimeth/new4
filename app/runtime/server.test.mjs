import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { Agent, request as httpRequest } from 'node:http';
import { syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import { join } from 'node:path';
import { duplexPair } from 'node:stream';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { matches, schema } from '../contract/schema-validation.mjs';
import { createLocalServer, listenLocal, loopback } from './server.mjs';

const supportedPrompt = 'Check what this computer can safely do';
const operationId = 'test-operation-0001';

function dataDirectory(t) {
  const data = mkdtempSync(fileURLToPath(new URL('./.web-test-', import.meta.url)));
  t.after(() => rmSync(data, { recursive: true, force: true }));
  return data;
}

function virtualConnection(server, port) {
  const [client, peer] = duplexPair();
  for (const socket of [client, peer]) {
    Object.assign(socket, {
      localAddress: loopback, remoteAddress: loopback, localPort: port,
      setTimeout() { return this; },
      setNoDelay() { return this; },
      setKeepAlive() { return this; },
      destroySoon() { this.end(); },
    });
  }
  server.emit('connection', peer);
  return client;
}

async function fixture(t, data = dataDirectory(t), { requireTcp = false } = {}) {
  const { server, bootstrapProof } = createLocalServer({ data });
  let address;
  try {
    address = await listenLocal(server, 0);
  } catch (error) {
    if (error.code !== 'EPERM' && error.code !== 'EACCES') throw error;
    if (requireTcp) {
      t.skip(`IPv4 loopback bind is blocked by this environment (${error.code}).`);
      return null;
    }
  }
  if (address) {
    assert.equal(address.address, loopback);
    assert.equal(address.family, 'IPv4');
    assert.ok(address.port > 0);
  }
  const port = address?.port ?? 43171;
  const authority = `${loopback}:${port}`;
  const origin = `http://${authority}`;
  const agent = new Agent({ keepAlive: false });
  if (!address) agent.createConnection = () => virtualConnection(server, port);
  async function close() {
    agent.destroy();
    if (!server.listening) return;
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
  }
  t.after(close);

  let cookie;
  let csrf;
  function call(path, { method = 'GET', raw, body, headers = {} } = {}) {
    const content = raw ?? (body === undefined ? undefined : JSON.stringify(body));
    const defaults = {
      Host: authority,
      'Sec-Fetch-Site': 'same-origin',
      'X-New4-Client': 'v1',
      ...(cookie && { Cookie: cookie }),
      ...(method === 'POST' && { Origin: origin }),
      ...(method === 'POST' && csrf && { 'X-New4-CSRF': csrf }),
      ...(content !== undefined && {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(content),
      }),
    };
    const entries = { ...defaults, ...headers };
    for (const name of Object.keys(entries)) {
      if (entries[name] === undefined) delete entries[name];
    }
    return new Promise((resolve, reject) => {
      const request = httpRequest({ agent, host: loopback, port, path, method, headers: entries }, (response) => {
        let content = '';
        response.setEncoding('utf8');
        response.on('data', (chunk) => { content += chunk; });
        response.on('error', reject);
        response.on('end', () => {
          const json = response.headers['content-type']?.startsWith('application/json');
          try {
            resolve({ status: response.statusCode, headers: response.headers, body: json ? JSON.parse(content) : content });
          } catch (error) {
            reject(error);
          }
        });
      });
      request.on('error', reject);
      request.end(content);
    });
  }

  async function bootstrap() {
    const response = await call('/v1/session', { method: 'POST', body: { bootstrap_proof: bootstrapProof } });
    assert.equal(response.status, 200);
    assert.ok(matches(schema.$defs.SessionResponse, response.body));
    const [setCookie] = response.headers['set-cookie'];
    assert.match(setCookie, /; Path=\/; HttpOnly; SameSite=Strict;/);
    assert.doesNotMatch(setCookie, /(?:; |^)(?:Secure|Domain)[;=]?/i);
    cookie = setCookie.split(';')[0];
    csrf = response.body.csrf_token;
    assert.ok(!setCookie.includes(csrf));
    return response.body;
  }

  const submit = (prompt = supportedPrompt, id = operationId, options) =>
    call('/v1/work', { method: 'POST', body: { operation_id: id, prompt }, ...options });

  return { data, origin, bootstrapProof, call, bootstrap, submit, close };
}

function countProbes(t) {
  const actual = os.cpus;
  const mocked = t.mock.method(os, 'cpus', () => actual());
  syncBuiltinESMExports();
  t.after(() => {
    mocked.mock.restore();
    syncBuiltinESMExports();
  });
  return () => mocked.mock.callCount();
}

async function terminal(client, work) {
  const path = `/v1/work/${work.work_id}`;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (!['queued', 'running'].includes(work.status)) return work;
    await delay(10);
    const response = await client.call(path);
    assert.equal(response.status, 200);
    assert.ok(matches(schema.$defs.WorkStatus, response.body));
    work = response.body;
  }
  assert.fail('Work did not reach a terminal status.');
}

function assertError(response, status, code) {
  assert.equal(response.status, status, JSON.stringify(response.body));
  assert.equal(response.body.code, code);
  assert.equal(response.headers['cache-control'], 'no-store');
  assert.equal(response.headers['access-control-allow-origin'], undefined);
  assert.ok(matches(schema.$defs.ApiError, response.body));
}

test('binds to an ephemeral IPv4 loopback port and serves HTTP there when permitted', async (t) => {
  const client = await fixture(t, undefined, { requireTcp: true });
  if (!client) return;
  const response = await client.call('/');
  assert.equal(response.status, 200);
  await client.bootstrap();
  const submitted = await client.submit(undefined, undefined, {
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
  assert.equal(submitted.status, 202);
  assert.equal((await terminal(client, submitted.body)).status, 'completed');
});

test('serves only local assets with a strict CSP and no caching', async (t) => {
  const client = await fixture(t);
  const html = await client.call('/', { headers: { 'Sec-Fetch-Site': undefined, 'X-New4-Client': undefined } });
  assert.equal(html.status, 200);
  assert.equal(html.headers['cache-control'], 'no-store');
  assert.match(html.headers['content-security-policy'], /default-src 'none'.*script-src 'self'.*frame-ancestors 'none'/);
  assert.match(html.body, /<script type="module" src="\/app.js"><\/script>/);
  assert.equal((await client.call('/app.css')).status, 200);
  assert.equal((await client.call('/app.js')).status, 200);
  assertError(await client.call('/runtime/server.mjs'), 404, 'not_found');
});

test('session, local node, queued work, completed result and two correlated receipts', async (t) => {
  const probeCount = countProbes(t);
  const client = await fixture(t);
  assertError(await client.call('/v1/session'), 401, 'unauthenticated');
  const session = await client.bootstrap();
  const currentSession = await client.call('/v1/session');
  assert.equal(currentSession.status, 200);
  assert.deepEqual(currentSession.body, session);
  const nodes = await client.call('/v1/nodes');
  assert.equal(nodes.status, 200);
  assert.ok(matches(schema.$defs.NodeDiscoveryResponse, nodes.body));
  assert.equal(nodes.body.nodes.length, 1);
  const [local] = nodes.body.nodes;
  assert.equal(local.source, 'local');
  assert.equal(local.reachable, 'reachable');

  const submitted = await client.submit(undefined, undefined, {
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
  assert.equal(submitted.status, 202);
  assert.equal(submitted.body.status, 'queued');
  assert.ok(matches(schema.$defs.WorkStatus, submitted.body));
  const completed = await terminal(client, submitted.body);
  assert.equal(completed.status, 'completed');
  assert.equal(completed.start_operation_id, operationId);
  assert.equal(completed.jobs[0].status, 'completed');
  assert.equal(completed.result.digest, createHash('sha256').update(completed.result.content).digest('hex'));
  assert.equal(probeCount(), 1);

  const result = await client.call(`/v1/work/${completed.work_id}/receipts`);
  assert.equal(result.status, 200);
  assert.ok(matches(schema.$defs.ReceiptListResponse, result.body));
  const { receipts, next_cursor: cursor } = result.body;
  assert.equal(cursor, null);
  assert.deepEqual(receipts.map((row) => row.phase), ['authorization', 'result']);
  assert.deepEqual(receipts.map((row) => row.receipt_id), completed.receipt_ids);
  for (const row of receipts) {
    assert.equal(row.node_id, local.node_id);
    assert.equal(row.work_id, completed.work_id);
    assert.equal(row.operation_id, completed.jobs[0].operation_id);
    assert.equal(row.job_id, completed.jobs[0].job_id);
  }
  assert.ok(receipts[0].at <= completed.result.accepted_at);
  assert.ok(completed.result.accepted_at <= receipts[1].at);
});

test('rejects missing CSRF, wrong Origin, wrong Host and cross-site requests before work exists', async (t) => {
  const client = await fixture(t);
  await client.bootstrap();
  for (const headers of [
    { 'X-New4-CSRF': undefined },
    { 'X-New4-CSRF': 'wrong' },
    { Origin: 'http://localhost:4321' },
    { Origin: undefined },
    { Origin: 'null' },
    { Origin: [client.origin, client.origin] },
    { Host: 'localhost:4321', 'X-Forwarded-Host': new URL(client.origin).host },
    { 'Sec-Fetch-Site': 'cross-site' },
    { 'Sec-Fetch-Site': undefined },
    { 'X-New4-Client': 'v2' },
  ]) {
    assertError(await client.submit(undefined, undefined, { headers }), 403, 'forbidden');
  }
  assertError(await client.call('/', { headers: { Host: 'localhost:4321' } }), 403, 'forbidden');
  assertError(await client.call('/v1/nodes', { headers: { Origin: 'http://localhost:4321' } }), 403, 'forbidden');
  assertError(await client.call('/v1/work', { method: 'OPTIONS', headers: { 'Sec-Fetch-Site': 'cross-site' } }), 403, 'forbidden');
  assert.deepEqual(readdirSync(client.data), []);
});

test('GET listing and status routes never start work', async (t) => {
  const probeCount = countProbes(t);
  const client = await fixture(t);
  await client.bootstrap();
  assert.equal((await client.call('/v1/nodes')).status, 200);
  assertError(await client.call('/v1/work'), 404, 'not_found');
  assertError(await client.call('/v1/work?prompt=Check'), 400, 'invalid_request');
  assertError(await client.call(`/v1/work/work-${'f'.repeat(64)}`), 404, 'not_found');
  assertError(await client.call(`/v1/work/work-${'f'.repeat(64)}/receipts`), 404, 'not_found');
  assert.deepEqual(readdirSync(client.data), []);
  assert.equal(probeCount(), 0);
});

test('an unsupported prompt is denied with one receipt and no probe', async (t) => {
  const probeCount = countProbes(t);
  const client = await fixture(t);
  await client.bootstrap();
  const unsupportedPrompt = supportedPrompt + ' and run another task';
  const denied = await client.submit(unsupportedPrompt);
  assert.equal(denied.status, 202);
  assert.equal(denied.body.status, 'denied');
  assert.ok(matches(schema.$defs.WorkStatus, denied.body));
  assert.equal(denied.body.result, null);
  assert.deepEqual(denied.body.jobs, []);

  const workUrl = `/v1/work/${denied.body.work_id}`;
  assert.deepEqual((await client.call(workUrl)).body, denied.body);
  const evidence = await client.call(`${workUrl}/receipts`);
  assert.equal(evidence.status, 200);
  assert.deepEqual(evidence.body.receipts.map((row) => row.phase), ['denied']);
  assert.deepEqual(evidence.body.receipts.map((row) => row.receipt_id), denied.body.receipt_ids);
  assert.equal(probeCount(), 0);
  const files = readdirSync(client.data);
  assert.equal(files.length, 1);
  assert.doesNotMatch(readFileSync(join(client.data, files[0]), 'utf8'), /and run another task/);
});

test('rejects unknown keys, duplicate escaped keys, oversized bodies and non-JSON posts', async (t) => {
  const client = await fixture(t);
  await client.bootstrap();
  const body = { operation_id: operationId, prompt: supportedPrompt, extra: true };
  assertError(await client.submit(undefined, undefined, { body }), 400, 'invalid_request');
  const raw = String.raw`{"operation_id":"test-operation-0001","prompt":"first","pr\u006fmpt":"second"}`;
  assertError(await client.submit(undefined, undefined, { raw }), 400, 'invalid_request');
  assertError(await client.submit(undefined, undefined, { raw: ' '.repeat(33 * 1024) }), 413, 'invalid_request');
  assertError(await client.submit(undefined, undefined, {
    raw: ' '.repeat(33 * 1024),
    headers: { 'Content-Length': undefined, 'Transfer-Encoding': 'chunked' },
  }), 413, 'invalid_request');
  assertError(await client.submit(undefined, undefined, { headers: { 'Content-Type': 'text/plain' } }), 415, 'invalid_request');
  assert.deepEqual(readdirSync(client.data), []);
});

test('the launcher proof is consumed by only one of two concurrent bootstrap requests', async (t) => {
  const client = await fixture(t);
  const bootstrap = () => client.call('/v1/session', {
    method: 'POST',
    body: { bootstrap_proof: client.bootstrapProof },
  });
  const results = await Promise.all([bootstrap(), bootstrap()]);
  assert.deepEqual(results.map((result) => result.status).sort(), [200, 401]);
  assert.equal(results.find((result) => result.status === 401).headers['set-cookie'], undefined);
  assertError(await bootstrap(), 401, 'unauthenticated');
});

test('the same operation ID is idempotent concurrently and after a server restart', async (t) => {
  const probeCount = countProbes(t);
  const client = await fixture(t);
  await client.bootstrap();
  const [first, duplicate] = await Promise.all([client.submit(), client.submit()]);
  assert.equal(first.status, 202);
  assert.equal(duplicate.status, 202);
  assert.equal(first.body.work_id, duplicate.body.work_id);
  const completed = await terminal(client, first.body);
  assert.equal(completed.status, 'completed');
  const [file] = readdirSync(client.data);
  const journal = join(client.data, file);
  const original = readFileSync(journal, 'utf8');

  await client.close();
  const reopened = await fixture(t, client.data);
  await reopened.bootstrap();
  assert.deepEqual((await reopened.submit()).body, completed);
  const changed = await reopened.submit(supportedPrompt + ' ');
  assertError(changed, 409, 'conflict');
  assert.deepEqual(readdirSync(client.data), [file]);
  assert.equal(readFileSync(journal, 'utf8'), original);
  assert.equal(probeCount(), 1);
});

test('an incomplete journal reports an interrupted check and never re-dispatches', async (t) => {
  const probeCount = countProbes(t);
  const client = await fixture(t);
  await client.bootstrap();
  const first = await client.submit();
  const completed = await terminal(client, first.body);
  const [file] = readdirSync(client.data);
  const journal = join(client.data, file);
  const [initial] = readFileSync(journal, 'utf8').split('\n');
  const incomplete = `${initial}\n{"partia`;
  writeFileSync(journal, incomplete);

  await client.close();
  const reopened = await fixture(t, client.data);
  await reopened.bootstrap();
  const status = await reopened.call(`/v1/work/${completed.work_id}`);
  assert.equal(status.status, 200);
  assert.equal(status.body.status, 'interrupted');
  assert.ok(matches(schema.$defs.WorkStatus, status.body));
  assertError(await reopened.submit(), 409, 'outcome_unknown');
  assert.equal(readFileSync(journal, 'utf8'), incomplete);
  assert.equal(probeCount(), 1);
});
