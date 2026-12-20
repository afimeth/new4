import { createHash, randomUUID } from 'node:crypto';
import {
  appendFileSync, closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync,
  openSync, readFileSync, realpathSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { probeCapabilities } from './capability-probe.mjs';

export const probeScope = 'Read OS, architecture, CPU count, memory, data disk capacity and Linux virtualization indicators.';
const defaultProfile = { revision: 1, features: { capability_probe: 'ON' } };
const featureIds = new Set(['capability_probe', 't1_vm', 't2_cloud', 'phone_approvals', 'local_models']);

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value === null || typeof value !== 'object') return JSON.stringify(value);

  const entries = Object.keys(value).sort().map((key) =>
    `${JSON.stringify(key)}:${canonicalJson(value[key])}`);
  return `{${entries.join(',')}}`;
}

export function digestJson(value) {
  return createHash('sha256').update(canonicalJson(value), 'utf8').digest('hex');
}

function loadProfile(profilePath) {
  if (!profilePath) return defaultProfile;

  const profile = JSON.parse(readFileSync(profilePath, 'utf8'));
  const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
  if (!isObject(profile) || Object.keys(profile).length !== 2
    || !Number.isSafeInteger(profile.revision) || profile.revision < 1 || !isObject(profile.features)
    || Object.entries(profile.features).some(([key, state]) => !featureIds.has(key) || !['ON', 'OFF'].includes(state))) {
    throw new Error('Invalid feature profile.');
  }
  return profile;
}

export function syncDirectory(path) {
  if (process.platform === 'win32') return;
  const fd = openSync(path, constants.O_RDONLY | constants.O_DIRECTORY);
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

export function prepareDataDir(input) {
  const dataDir = resolve(input);
  const parent = dirname(dataDir);
  if (realpathSync(parent) !== parent) throw new Error('Use a data directory with a canonical parent path.');

  try {
    mkdirSync(dataDir, { mode: 0o700 });
    syncDirectory(parent);
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  if (!lstatSync(dataDir).isDirectory()) throw new Error('Data path must be a regular directory.');
  return dataDir;
}

export function appendReceipt(fd, receipt) {
  appendFileSync(fd, `${JSON.stringify(receipt)}\n`, 'utf8');
  fsyncSync(fd);
}

export function readJournal(path) {
  const entry = lstatSync(path);
  if (!entry.isFile() || entry.nlink !== 1) throw new Error('Receipt path must be a regular file without additional links.');
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.nlink !== 1) throw new Error('Receipt path must be a regular file without additional links.');
    return readFileSync(fd, 'utf8');
  } finally {
    closeSync(fd);
  }
}

function readRecordedResult(path, operationId, profileDigest, probeAllowed) {
  const lines = readJournal(path).split('\n');
  let intent;
  let result;
  try {
    if (lines.length === 3 && lines[2] === '') {
      intent = JSON.parse(lines[0]);
      result = JSON.parse(lines[1]);
    }
  } catch {
    // A partial or corrupt journal cannot be safely replayed.
  }
  const output = result?.output;
  if (intent?.phase !== 'intent' || result?.phase !== 'result' || !output?.work
    || intent.operation_id !== operationId || result.operation_id !== operationId
    || output.work.operation_id !== operationId || output.work.work_id !== result.work_id
    || result.work_id !== intent.work_id || output.work.intent_receipt_id !== intent.receipt_id
    || output.work.result_receipt_id !== result.receipt_id) {
    throw new Error('outcome_unknown: the prior probe receipt is incomplete or invalid.');
  }
  if (intent.profile_digest !== profileDigest) throw new Error('conflict: operation ID is bound to a different profile.');

  const manifest = output.manifest;
  const status = output.work.status;
  if (status === 'completed') {
    if (probeAllowed && manifest?.schema_version === 1 && manifest.body
      && manifest.digest === digestJson({ schema_version: manifest.schema_version, body: manifest.body })
      && manifest.digest === output.work.output_digest) return output;
  } else if (status === (probeAllowed ? 'failed' : 'denied') && manifest === null && output.work.output_digest === null) {
    return output;
  }
  throw new Error('outcome_unknown: the prior probe output is invalid.');
}

function createManifest(dataDir, profile, receiptIds) {
  const probe = probeCapabilities(dataDir);
  const body = {
    observed_at: new Date().toISOString(),
    consent_scope: { kind: 'local_cli', scope: probeScope, grant_id: null },
    desired: profile,
    actual: {
      probe,
      tiers: {
        T0: { state: 'READY', backend: 'host', reason: null, evidence_receipt_id: receiptIds[1] },
        T1: { state: 'UNASSESSED', backend: null, reason: 'VM backend was not verified.', evidence_receipt_id: null },
        T2: { state: 'UNASSESSED', backend: null, reason: 'Pro backend was not assessed.', evidence_receipt_id: null },
      },
      local_models: [],
    },
    package_provenance: [],
    model_resource_budget: null,
    receipt_ids: receiptIds,
    drift_version: 0,
  };
  return { body, schema_version: 1, digest: digestJson({ schema_version: 1, body }) };
}

function runProbe({ data, operationId, profilePath }) {
  if (!/^[A-Za-z0-9._-]{8,100}$/.test(operationId)) throw new Error('Invalid operation ID.');
  const profile = loadProfile(profilePath);
  const profileDigest = digestJson(profile);
  const probeAllowed = profile.features.capability_probe === 'ON';
  const dataDir = prepareDataDir(data);
  const path = join(dataDir, `probe-${digestJson(operationId)}.jsonl`);
  let fd;
  try {
    fd = openSync(path, 'ax', 0o600);
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
    return readRecordedResult(path, operationId, profileDigest, probeAllowed);
  }

  try {
    const workId = `work-${randomUUID()}`;
    const intentId = `receipt-${randomUUID()}`;
    const resultId = `receipt-${randomUUID()}`;
    const receipt = { work_id: workId, operation_id: operationId };
    appendReceipt(fd, {
      ...receipt, phase: 'intent', receipt_id: intentId, at: new Date().toISOString(),
      scope: probeScope, profile_digest: profileDigest,
    });
    syncDirectory(dataDir);

    let manifest = null;
    let status = 'denied';
    let reason = 'feature_off';
    if (probeAllowed) {
      try {
        manifest = createManifest(dataDir, profile, [intentId, resultId]);
        status = 'completed';
        reason = null;
      } catch {
        status = 'failed';
        reason = 'probe_failed';
      }
    }

    const output = {
      work: {
        ...receipt,
        status, reason, output_digest: manifest?.digest ?? null,
        intent_receipt_id: intentId, result_receipt_id: resultId,
      },
      manifest,
    };
    appendReceipt(fd, { ...receipt, phase: 'result', receipt_id: resultId, at: new Date().toISOString(), output });
    return output;
  } finally {
    closeSync(fd);
  }
}

function cli([command, ...args]) {
  const options = new Map();
  const usage = 'Usage: node app/runtime/t0.mjs probe --data <dir> [--operation-id <id>] [--profile <file>]';
  if (command !== 'probe' || args.length % 2 !== 0) throw new Error(usage);
  for (let index = 0; index < args.length; index += 2) {
    const [flag, value] = args.slice(index, index + 2);
    if (!['--data', '--operation-id', '--profile'].includes(flag) || !value || value.startsWith('--') || options.has(flag)) {
      throw new Error(usage);
    }
    options.set(flag, value);
  }
  if (!options.has('--data')) throw new Error(usage);

  const output = runProbe({
    data: options.get('--data'),
    operationId: options.get('--operation-id') ?? randomUUID(),
    profilePath: options.get('--profile'),
  });
  process.stdout.write(`${JSON.stringify(output)}\n`);
  process.exitCode = { completed: 0, denied: 3, failed: 1 }[output.work.status];
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    cli(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
  }
}
