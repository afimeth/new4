import { randomBytes, timingSafeEqual } from 'node:crypto';
import { mkdtempSync, readFileSync, realpathSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { matches, schema } from '../contract/schema-validation.mjs';
import { prepareDataDir } from './t0.mjs';
import { ApiProblem, createWorkStore, nodeId } from './web-work.mjs';

export const loopback = '127.0.0.1';
const maxBodyBytes = 32 * 1024;
const sessionMs = 8 * 60 * 60 * 1000;
const cookieName = 'new4_session';
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const webRoot = new URL('../web/', import.meta.url);
const assets = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/index.html', ['index.html', 'text/html; charset=utf-8']],
  ['/app.css', ['app.css', 'text/css; charset=utf-8']],
  ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
]);

const randomToken = () => randomBytes(32).toString('base64url');
const badRequest = (message) => new ApiProblem(400, 'invalid_request', message);
const forbidden = () => new ApiProblem(403, 'forbidden', 'This request is not allowed.');
const notFound = () => new ApiProblem(404, 'not_found', 'This page or work could not be found.');

function equalToken(received, expected) {
  if (typeof received !== 'string' || received.length !== expected.length) return false;
  const actual = Buffer.from(received);
  const wanted = Buffer.from(expected);
  return actual.length === wanted.length && timingSafeEqual(actual, wanted);
}

function header(request, name) {
  const values = request.headersDistinct[name];
  if (values && values.length !== 1) throw forbidden();
  return values?.[0];
}

function json(response, status, payload) {
  response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  response.end(JSON.stringify(payload));
}

async function readJson(request, definition) {
  const contentType = header(request, 'content-type') ?? '';
  const jsonType = /^application\/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?$/i;
  if (!jsonType.test(contentType) || header(request, 'content-encoding')) {
    throw new ApiProblem(415, 'invalid_request', 'Send an application/json request.');
  }
  const oversized = () => new ApiProblem(413, 'invalid_request', 'This request is too large.');
  if (Number(header(request, 'content-length')) > maxBodyBytes) throw oversized();
  const chunks = [];
  let size = 0;
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > maxBodyBytes) throw oversized();
    chunks.push(chunk);
  }

  let source;
  let body;
  try {
    source = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
    body = JSON.parse(source);
  } catch {
    throw badRequest('Send a valid JSON object.');
  }
  if (!matches(schema.$defs[definition], body)) throw badRequest('This request has missing or invalid fields.');
  // These schemas accept flat objects with string values. The validated JSON
  // string tokens followed by a colon are the original (possibly escaped) keys.
  const keys = new Set();
  for (const [, token, colon] of source.matchAll(/("(?:[^"\\]|\\.)*")[ \t\r\n]*(:)?/gs)) {
    if (!colon) continue;
    const key = JSON.parse(token);
    if (keys.has(key)) throw badRequest('Each JSON field may appear only once.');
    keys.add(key);
  }
  return body;
}

function cookieToken(request) {
  const values = request.headers.cookie?.split(';').map((part) => part.trim())
    .filter((part) => part.startsWith(`${cookieName}=`)) ?? [];
  return values.length === 1 ? values[0].slice(cookieName.length + 1) : undefined;
}

export function createLocalServer({ data }) {
  const work = createWorkStore(prepareDataDir(data));
  const bootstrapProof = randomToken();
  const proofExpires = Date.now() + 5 * 60 * 1000;
  let proofUsed = false;
  let session;

  const handle = async (request, response) => {
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('Content-Security-Policy', csp);
    response.setHeader('X-Content-Type-Options', 'nosniff');
    response.setHeader('Referrer-Policy', 'no-referrer');

    try {
      const host = `${loopback}:${request.socket.localPort}`;
      if (request.socket.remoteAddress !== loopback || request.socket.localAddress !== loopback
        || header(request, 'host') !== host) throw forbidden();

      const { method, url } = request;
      if (url.includes('?') || header(request, 'expect')) throw badRequest('This request is not supported.');
      if (method === 'GET' && (header(request, 'transfer-encoding')
        || Number(header(request, 'content-length')) > 0)) throw badRequest('GET requests cannot include a body.');

      const asset = method === 'GET' && assets.get(url);
      if (asset) {
        const [file, contentType] = asset;
        const content = readFileSync(new URL(file, webRoot));
        response.writeHead(200, { 'Content-Type': contentType });
        response.end(content);
        return;
      }
      if (!url.startsWith('/v1/')) throw notFound();

      const origin = `http://${host}`;
      const suppliedOrigin = header(request, 'origin');
      if (header(request, 'sec-fetch-site') !== 'same-origin' || header(request, 'x-new4-client') !== 'v1'
        || (suppliedOrigin !== undefined && suppliedOrigin !== origin)
        || (method === 'POST' && suppliedOrigin !== origin)) throw forbidden();
      if (method !== 'GET' && method !== 'POST') throw notFound();

      if (url === '/v1/session' && method === 'POST') {
        const { bootstrap_proof: proof } = await readJson(request, 'SessionBootstrapRequest');
        const now = Date.now();
        if (proofUsed || now >= proofExpires || !equalToken(proof, bootstrapProof)) {
          throw new ApiProblem(401, 'unauthenticated', 'Use a fresh code from the launcher.');
        }
        proofUsed = true;
        session = {
          token: randomToken(),
          expires: now + sessionMs,
          payload: { realm_id: 'local', role: 'owner', csrf_token: randomToken(), expires_at: new Date(now + sessionMs).toISOString() },
        };
        // This server accepts only literal IPv4 loopback over HTTP. HTTPS uses
        // the contract's Secure, __Host- prefixed cookie.
        response.setHeader('Set-Cookie', `${cookieName}=${session.token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${sessionMs / 1000}`);
        return json(response, 200, session.payload);
      }

      if (!session || Date.now() >= session.expires || !equalToken(cookieToken(request), session.token)) {
        throw new ApiProblem(401, 'unauthenticated', 'Connect using the code from the launcher.');
      }
      if (method === 'POST' && !equalToken(header(request, 'x-new4-csrf'), session.payload.csrf_token)) throw forbidden();

      if (method === 'POST' && url === '/v1/work') {
        const body = await readJson(request, 'WorkStartRequest');
        if (Date.now() >= session.expires) {
          throw new ApiProblem(401, 'unauthenticated', 'The local session expired.');
        }
        return json(response, 202, work.start(body));
      }
      if (method === 'GET' && url === '/v1/session') return json(response, 200, session.payload);
      if (method === 'GET' && url === '/v1/nodes') {
        const observed = Date.now();
        const platform = { win32: 'windows', darwin: 'macos', linux: 'linux', android: 'android' }[process.platform] ?? 'other';
        return json(response, 200, {
          nodes: [{
            node_id: nodeId, source: 'local', platform, discoverable: 'discoverable', reachable: 'reachable',
            observation: {
              observed_at: new Date(observed).toISOString(),
              fresh_until: new Date(observed + 30_000).toISOString(),
              observed_age_ms: 0,
            },
          }],
        });
      }
      const workRoute = /^\/v1\/work\/(work-[a-f0-9]{64})(\/receipts)?$/.exec(url);
      if (method === 'GET' && workRoute) {
        const [, id, list] = workRoute;
        const record = work.get(id);
        if (!record) throw notFound();
        return json(response, 200, list
          ? { work_id: id, receipts: record.receipts, next_cursor: null }
          : record.status);
      }
      throw notFound();
    } catch (error) {
      if (response.destroyed) return;
      if (response.headersSent) {
        response.destroy();
        return;
      }
      const issue = error instanceof ApiProblem ? error : new ApiProblem(503, 'unavailable', 'The local app is unavailable.');
      response.setHeader('Connection', 'close');
      json(response, issue.status, { code: issue.code, message: issue.message, work_id: null, operation_id: null });
    }
  };

  const server = createServer({ requestTimeout: 15_000, headersTimeout: 10_000 }, handle);
  server.on('checkContinue', handle);
  server.on('checkExpectation', handle);
  return { server, bootstrapProof };
}

export function listenLocal(server, port) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, loopback, () => {
      server.off('error', reject);
      resolve(server.address());
    });
  });
}

async function launch([portText, ...options]) {
  if (!/^\d{1,5}$/.test(portText ?? '') || Number(portText) > 65535
    || (options.length && (options.length !== 2 || options[0] !== '--data' || !options[1]))) {
    throw new Error('Usage: node app/runtime/server.mjs <port> [--data <directory>]');
  }
  const data = options[1] ?? mkdtempSync(join(realpathSync(tmpdir()), 'new4-web-'));
  const { server, bootstrapProof } = createLocalServer({ data });
  const address = await listenLocal(server, Number(portText));
  process.stdout.write(`Open http://${loopback}:${address.port}/\nBootstrap proof: ${bootstrapProof}\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    await launch(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
  }
}
