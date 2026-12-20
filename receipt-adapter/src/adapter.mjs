// receipt-adapter  — verifies Realmdoor hash-chained receipts and appends them to Alexandria time.db.
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { verifyLines, atomic } from '../../realmdoor/src/chain.mjs';
import { redact } from '../../realmdoor/src/credentials.mjs';
import { initDir, openDb, appendEvent, iso } from '../../alexandria/src/index.mjs';

export class AdapterError extends Error {
  constructor(code, message, detail = null) {
    super(message);
    this.name = 'AdapterError';
    this.code = code;
    this.detail = detail;
  }
}

const REALM_RE = /^[A-Za-z0-9._-]{1,64}$/;

export function receiptEventId(row, realm = 'default') {
  return `rcpt:${realm}:${row.node_id}:${row.boot_id}:${row.seq}:${String(row.hash || '').slice(0, 16)}`;
}

/** Map one verified Realmdoor receipt row into an Alexandria time.db IMPORT event (PROPOSED). */
export function receiptToEvent(row, { realm = 'default', prevEventId = null } = {}) {
  const fields = {
    phase: row.phase ?? null,
    operation: row.operation ?? null,
    ok: row.ok ?? null,
    error: row.error ?? null,
    reason: row.reason ?? null,
    principal: row.principal ?? null,
    cred_id: row.cred_id ?? null,
    role: row.role ?? null,
    provider: row.provider ?? null,
    auth: row.auth ?? null,
    operation_id: row.operation_id ?? null,
    uri: row.uri ?? null,
    node_target: row.node_target ?? null,
    command_sha256: row.command_sha256 ?? null,
    verification: row.verification ?? null,
    duration_ms: row.duration_ms ?? null,
    suppressed_since_last: row.suppressed_since_last ?? null,
  };
  const compact = Object.fromEntries(Object.entries(fields).filter(([, v]) => v !== null && v !== undefined));
  const value = redact(compact);
  const at = iso(row.at);
  return {
    event_id: receiptEventId(row, realm),
    kind: 'IMPORT',
    source_id: `realmdoor:${realm}:${row.node_id}`,
    surface_ref: row.uri || `new4://${realm}/${row.node_id}/gateway`,
    session_ref: `boot:${row.boot_id}`,
    workflow_epoch: `boot:${row.boot_id}`,
    correlation_id: row.operation_id || row.hash,
    event_time_utc: at,
    observed_at: at,
    causal_parents: prevEventId ? [prevEventId] : [],
    verification_state: 'VERIFIED',
    provenance: [{
      type: 'realmdoor_receipt',
      seq: row.seq,
      hash: row.hash,
      previous: row.previous,
      boot_id: row.boot_id,
      cred_id: row.cred_id ?? null,
      auth: row.auth ?? null,
    }],
    value,
  };
}

/** Verify a Realmdoor receipts.jsonl log fail-closed, then append verified rows to Alexandria time.db. */
export async function ingestReceiptLog({ logPath, alexandriaDir, realm = 'default', statePath = null, now } = {}) {
  if (!logPath || !alexandriaDir) throw new AdapterError('USAGE', 'logPath and alexandriaDir are required');
  if (!REALM_RE.test(String(realm))) throw new AdapterError('BAD_REALM', `invalid realm: ${realm}`);

  let raw;
  try {
    raw = await fsp.readFile(logPath, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') throw new AdapterError('LOG_MISSING', `receipt log not found: ${logPath}`);
    throw e;
  }

  // Drop an incomplete trailing line without a newline so concurrent appends are never misparsed as broken.
  const parts = raw.split('\n');
  if (!raw.endsWith('\n')) parts.pop();
  const lines = parts.filter(Boolean);

  let cursor = null;
  if (statePath && fs.existsSync(statePath)) {
    try {
      cursor = JSON.parse(await fsp.readFile(statePath, 'utf8'));
    } catch {
      throw new AdapterError('CURSOR_CORRUPT', 'cursor file is unreadable or malformed');
    }
    if (!cursor || !Number.isInteger(cursor.last_seq) || cursor.last_seq < 0 || typeof cursor.last_hash !== 'string') {
      throw new AdapterError('CURSOR_CORRUPT', 'cursor file has invalid fields');
    }
  }

  if (!lines.length) {
    if (cursor && cursor.last_seq > 0) {
      throw new AdapterError('CURSOR_MISMATCH', 'receipt log is empty while cursor expects prior rows');
    }
    initDir(alexandriaDir);
    return { ok: true, realm, verified_rows: 0, ingested: 0, duplicates: 0, skipped: 0, last_seq: 0, last_hash: null };
  }

  const broken = verifyLines(lines);
  if (broken) {
    throw new AdapterError('CHAIN_INVALID', `receipt chain invalid at row ${broken.row}: ${broken.reason}`, broken);
  }

  const rows = lines.map(JSON.parse);
  let startIndex = 0;
  if (cursor && cursor.last_seq > 0) {
    const anchor = rows[cursor.last_seq - 1];
    if (!anchor || anchor.seq !== cursor.last_seq || anchor.hash !== cursor.last_hash) {
      throw new AdapterError('CURSOR_MISMATCH', 'receipt log diverged from saved cursor; refusing incremental ingest');
    }
    startIndex = cursor.last_seq;
  }

  initDir(alexandriaDir);
  const db = openDb(alexandriaDir, 'time');
  let ingested = 0;
  let duplicates = 0;
  try {
    if (startIndex > 0) {
      const prevId = receiptEventId(rows[startIndex - 1], realm);
      const exists = db.prepare('SELECT 1 FROM events WHERE event_id = ?').get(prevId);
      if (!exists) startIndex = 0;
    }
    const opts = now ? { now: iso(now) } : undefined;
    for (let i = startIndex; i < rows.length; i++) {
      const prevEventId = i > 0 ? receiptEventId(rows[i - 1], realm) : null;
      const ev = receiptToEvent(rows[i], { realm, prevEventId });
      const res = appendEvent(db, ev, opts);
      if (res.duplicate) duplicates++;
      else ingested++;
    }
  } finally {
    db.close();
  }

  const last = rows.at(-1);
  if (statePath) {
    await fsp.mkdir(path.dirname(statePath), { recursive: true, mode: 0o700 });
    await atomic(statePath, {
      schema: 'new4.receipt_adapter.cursor/1',
      realm,
      last_seq: last.seq,
      last_hash: last.hash,
      last_event_id: receiptEventId(last, realm),
      updated_at: new Date().toISOString(),
    });
  }

  return {
    ok: true,
    realm,
    verified_rows: rows.length,
    ingested,
    duplicates,
    skipped: startIndex,
    last_seq: last.seq,
    last_hash: last.hash,
  };
}
