// Shared plumbing: file creation (0600), WAL, migrations, timestamps, error mapping.
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const DB_FILES = { time: 'time.db', heartbeat: 'heartbeat.db', consciousness: 'consciousness.db' };
export const KINDS = Object.keys(DB_FILES);
const MIGRATIONS_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'migrations');

export class AlexandriaError extends Error {
  constructor(code, message) { super(message); this.name = 'AlexandriaError'; this.code = code; }
}

/** Any input -> canonical UTC ISO string with milliseconds ("2026-11-21T10:00:00.000Z"). */
export function iso(x) {
  const d = x instanceof Date ? x : new Date(x);
  if (Number.isNaN(d.getTime())) throw new AlexandriaError('BAD_TIMESTAMP', `not a timestamp: ${x}`);
  return d.toISOString();
}
export const nowIso = () => new Date().toISOString();

export function stable(v) {
  if (Array.isArray(v)) return `[${v.map(stable).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => `${JSON.stringify(k)}:${stable(v[k])}`).join(',')}}`;
  return JSON.stringify(v === undefined ? null : v);
}

/** Re-throw SQLite trigger/constraint failures as AlexandriaError with the trigger's code. */
export function wrap(fn) {
  try { return fn(); } catch (e) {
    if (e instanceof AlexandriaError) throw e;
    const m = /ALEXANDRIA_[A-Z_]+/.exec(e?.message ?? '');
    if (m) throw new AlexandriaError(m[0].replace('ALEXANDRIA_', ''), e.message);
    if (/constraint/i.test(e?.message ?? '')) throw new AlexandriaError('CONSTRAINT', e.message);
    throw e;
  }
}

export function dbPath(dir, kind) {
  if (!DB_FILES[kind]) throw new AlexandriaError('BAD_KIND', `unknown db kind ${kind}`);
  return path.join(dir, DB_FILES[kind]);
}

function lockDownFiles(file) {
  for (const f of [file, `${file}-wal`, `${file}-shm`]) { try { fs.chmodSync(f, 0o600); } catch { /* absent */ } }
}

export function openDb(dir, kind, { create = false } = {}) {
  const file = dbPath(dir, kind);
  if (!fs.existsSync(file)) {
    if (!create) throw new AlexandriaError('NOT_INITIALISED', `${file} missing; run: alexandria init ${dir}`);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    try { fs.closeSync(fs.openSync(file, 'wx', 0o600)); } catch (e) { if (e.code !== 'EEXIST') throw e; }
  }
  const db = new DatabaseSync(file);
  db.exec('PRAGMA busy_timeout = 10000');
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA foreign_keys = ON');
  lockDownFiles(file);
  db.kind = kind; db.file = file;
  return db;
}

export function schemaVersion(db) {
  const t = db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='metadata'").get();
  if (!t) return 0;
  const r = db.prepare("SELECT value FROM metadata WHERE key='schema_version'").get();
  return r ? Number(r.value) : 0;
}

export function listMigrations(kind) {
  const dir = path.join(MIGRATIONS_DIR, kind);
  return fs.readdirSync(dir).filter((f) => /^\d{3}_.+\.sql$/.test(f)).sort()
    .map((f) => ({ n: Number(f.slice(0, 3)), file: path.join(dir, f), name: f }));
}

/** Apply pending numbered migrations, each in its own IMMEDIATE transaction. Idempotent. */
export function migrate(db) {
  const from = schemaVersion(db);
  const applied = [];
  for (const m of listMigrations(db.kind)) {
    db.exec('BEGIN IMMEDIATE');
    try {
      if (m.n <= schemaVersion(db)) { db.exec('COMMIT'); continue; } // another process won the race
      db.exec(fs.readFileSync(m.file, 'utf8'));
      const up = db.prepare('INSERT INTO metadata(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value');
      up.run('schema_version', String(m.n));
      up.run('db_name', DB_FILES[db.kind]);
      db.exec('COMMIT');
      applied.push(m.name);
    } catch (e) { try { db.exec('ROLLBACK'); } catch { /* already */ } throw e; }
  }
  lockDownFiles(db.file);
  return { db: DB_FILES[db.kind], from, to: schemaVersion(db), applied };
}

export function initDir(dir) {
  const out = [];
  for (const kind of KINDS) { const db = openDb(dir, kind, { create: true }); out.push(migrate(db)); db.close(); }
  try { fs.chmodSync(dir, 0o700); } catch { /* not ours */ }
  return out;
}
export function migrateDir(dir) {
  const out = [];
  for (const kind of KINDS) { const db = openDb(dir, kind); out.push(migrate(db)); db.close(); }
  return out;
}

export function tx(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { try { db.exec('ROLLBACK'); } catch { /* */ } throw e; }
}
