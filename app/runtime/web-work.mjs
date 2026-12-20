import { createHash, randomUUID } from 'node:crypto';
import { closeSync, openSync } from 'node:fs';
import { join } from 'node:path';
import { probeCapabilities } from './capability-probe.mjs';
import { appendReceipt, digestJson, probeScope, readJournal, syncDirectory } from './t0.mjs';

export const nodeId = 'local-computer';
const capabilityId = 'capability_probe';
const quickstart = 'Check what this computer can safely do';
const unsupported = {
  code: 'forbidden',
  message: 'This app can only check what this computer can safely do.',
};
const unknownOutcome = {
  code: 'outcome_unknown',
  message: 'The previous check did not save a complete result.',
};

export class ApiProblem extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function receipt(status, phase, job, receiptId = `receipt-${randomUUID()}`) {
  return {
    receipt_id: receiptId,
    work_id: status.work_id,
    operation_id: job?.operation_id ?? status.start_operation_id,
    job_id: job?.job_id ?? null,
    node_id: nodeId,
    at: status.updated_at,
    phase,
    verification: 'unverified',
  };
}

function bytes(value) {
  return value === null ? 'Unknown' : `${(value / 2 ** 30).toFixed(1)} GiB`;
}

function resultDigest(content) {
  return createHash('sha256').update(content, 'utf8').digest('hex');
}

function checkComputer(dataDir) {
  const probe = probeCapabilities(dataDir);
  const indicator = (value) => ({ PRESENT: 'present', ABSENT: 'absent', UNKNOWN: 'unknown' })[value];
  const content = [
    'This computer completed a read-only system check.',
    `System: ${probe.os} (${probe.arch})`,
    `Logical processors: ${probe.cpu_count ?? 'Unknown'}`,
    `Memory: ${bytes(probe.free_ram_bytes)} free of ${bytes(probe.total_ram_bytes)}`,
    `Free space on the storage volume: ${bytes(probe.free_disk_bytes)}`,
    `Virtual machine indicators: Intel flag ${indicator(probe.virtualization.vmx)}, AMD flag ${indicator(probe.virtualization.svm)}, Linux device ${indicator(probe.virtualization.dev_kvm)}.`,
  ].join('\n');
  return {
    artifact_id: `artifact-${randomUUID()}`,
    media_type: 'text/plain',
    content,
    digest: resultDigest(content),
    accepted_at: new Date().toISOString(),
  };
}

function initialRecord(workId, operationId, prompt, fingerprint) {
  const allowed = prompt.trim() === quickstart;
  const job = allowed ? {
    job_id: `job-${randomUUID()}`,
    operation_id: randomUUID(),
    node_id: nodeId,
    capability_id: capabilityId,
    agent_id: null,
    provider_id: null,
    status: 'queued',
  } : null;
  const status = {
    work_id: workId,
    start_operation_id: operationId,
    last_operation_id: operationId,
    status: allowed ? 'queued' : 'denied',
    updated_at: new Date().toISOString(),
    plan: allowed ? {
      checkpoint_id: `checkpoint-${randomUUID()}`,
      node_id: nodeId,
      capability_id: capabilityId,
      provider_id: null,
      summary: probeScope,
      effect_boundary: 'read_only',
    } : null,
    resume_checkpoint_id: null,
    jobs: job ? [job] : [],
    actions: [],
    receipt_ids: [],
    result: null,
    problem: allowed ? null : unsupported,
  };
  const decision = receipt(status, allowed ? 'authorization' : 'denied', job);
  status.receipt_ids.push(decision.receipt_id);
  return { fingerprint, status, receipts: [decision] };
}

function withStatus(record, state) {
  return {
    ...record,
    status: {
      ...record.status,
      status: state,
      updated_at: new Date().toISOString(),
      jobs: record.status.jobs.map((job) => ({ ...job, status: state })),
    },
  };
}

function interrupted(record) {
  const next = withStatus(record, 'interrupted');
  next.status.updated_at = record.status.updated_at;
  next.status.problem = unknownOutcome;
  return next;
}

function readRecord(path, workId) {
  let lines;
  try {
    lines = readJournal(path).split('\n');
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }

  let first;
  try {
    first = JSON.parse(lines[0]);
    if (first.status.work_id !== workId || !['queued', 'denied'].includes(first.status.status)
      || first.receipts.length !== 1 || first.receipts[0].receipt_id !== first.status.receipt_ids[0]) {
      throw new Error('Invalid journal.');
    }
  } catch {
    throw new ApiProblem(409, unknownOutcome.code, unknownOutcome.message);
  }
  if (first.status.status === 'denied' && lines.length === 2 && lines[1] === '') return first;

  try {
    if (first.status.status === 'queued' && lines.length === 3 && lines[2] === '') {
      const last = JSON.parse(lines[1]);
      const { status, receipts } = last;
      if (last.fingerprint === first.fingerprint && status.work_id === workId
        && status.start_operation_id === first.status.start_operation_id
        && status.receipt_ids.length === 2 && receipts.length === 2
        && receipts[0].receipt_id === first.receipts[0].receipt_id
        && receipts.every((row, index) => row.work_id === workId && row.receipt_id === status.receipt_ids[index])
        && ((status.status === 'completed' && receipts[1].phase === 'result'
          && status.result.digest === resultDigest(status.result.content))
          || (status.status === 'failed' && receipts[1].phase === 'unknown' && status.result === null))) {
        return last;
      }
    }
  } catch {
    // A partial terminal write leaves the original authorization as evidence.
  }
  return interrupted(first);
}

export function createWorkStore(dataDir) {
  const active = new Map();
  const pathFor = (workId) => join(dataDir, `web-${workId.slice('work-'.length)}.jsonl`);
  const get = (id) => active.get(id) ?? readRecord(pathFor(id), id);

  function run(record, fd) {
    const running = withStatus(record, 'running');
    const workId = running.status.work_id;
    active.set(workId, running);
    setImmediate(() => {
      let finished;
      try {
        const result = checkComputer(dataDir);
        finished = withStatus(running, 'completed');
        finished.status.result = result;
      } catch {
        finished = withStatus(running, 'failed');
        finished.status.problem = { code: 'unavailable', message: 'The computer check could not finish.' };
      }
      const phase = finished.status.status === 'completed' ? 'result' : 'unknown';
      const outcome = receipt(finished.status, phase, finished.status.jobs[0]);
      finished.receipts = [...running.receipts, outcome];
      finished.status.receipt_ids = [...running.status.receipt_ids, outcome.receipt_id];
      try {
        appendReceipt(fd, finished);
        active.delete(workId);
      } catch {
        active.set(workId, interrupted(record));
      } finally {
        closeSync(fd);
      }
    });
  }

  function start({ operation_id: operationId, prompt }) {
    const workId = `work-${digestJson(['local-owner', operationId])}`;
    const fingerprint = digestJson(['POST', '/v1/work', prompt]);
    let fd;
    try {
      fd = openSync(pathFor(workId), 'ax', 0o600);
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      const prior = get(workId);
      if (!prior || prior.status.status === 'interrupted') {
        throw new ApiProblem(409, unknownOutcome.code, unknownOutcome.message);
      }
      if (prior.fingerprint !== fingerprint) {
        throw new ApiProblem(409, 'conflict', 'This request ID is already in use.');
      }
      return prior.status;
    }

    let queued = false;
    try {
      const record = initialRecord(workId, operationId, prompt, fingerprint);
      appendReceipt(fd, record);
      syncDirectory(dataDir);
      if (record.status.status === 'queued') {
        active.set(workId, record);
        setImmediate(run, record, fd);
        queued = true;
      }
      return record.status;
    } finally {
      if (!queued) closeSync(fd);
    }
  }

  return { get, start };
}
