// PROPOSED — TESTED covers generic JSON shape fixtures.
// NOT_TESTED — Browser security, broker decisions, work recovery, and release acceptance.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { assertSupported, matches, schema } from './schema-validation.mjs';

const time = '2030-01-01T10:00:00.000Z';
const deadline = '2030-01-01T10:01:00Z';
const observation = { observed_at: time, fresh_until: deadline, observed_age_ms: 100 };
const unobserved = { observed_at: null, fresh_until: null, observed_age_ms: null };
const node = {
  node_id: 'node-local',
  source: 'local',
  platform: 'linux',
  discoverable: 'discoverable',
  reachable: 'reachable',
  observation,
};
const capability = {
  capability_id: 'cap-local-info',
  kind: 'tool',
  discoverable: 'discoverable',
  reachable: 'reachable',
  healthy: 'healthy',
  permitted: 'permitted',
  used: 'used',
  installed: 'installed',
  authenticated: 'not_applicable',
  quota: 'not_applicable',
  observation,
};
const provider = {
  ...capability,
  capability_id: 'cap-provider',
  kind: 'provider',
  reachable: 'unreachable',
  healthy: 'unknown',
  permitted: 'not_authorized',
  used: 'unused',
  installed: 'not_installed',
  authenticated: 'unauthenticated',
  quota: 'unavailable',
};
const health = { node_id: node.node_id, work_id: 'work-example', capabilities: [capability, provider] };
const capabilityWithoutPermission = { ...capability };
delete capabilityWithoutPermission.permitted;

const start = { operation_id: 'op-start-01', prompt: 'Summarize which local capabilities are available.' };
const stop = { operation_id: 'op-stop-01' };
const resume = { operation_id: 'op-resume-01', checkpoint_id: 'checkpoint-plan' };
const problem = { code: 'outcome_unknown', message: 'The runtime is reconciling the prior attempt.' };
const job = {
  job_id: 'job-example',
  operation_id: 'op-read-01',
  node_id: node.node_id,
  capability_id: capability.capability_id,
  agent_id: null,
  provider_id: null,
  status: 'completed',
};

const content = 'Local capability summary. The bounded inventory probe completed.';
const result = {
  artifact_id: 'artifact-example',
  media_type: 'text/plain',
  content,
  digest: createHash('sha256').update(content, 'utf8').digest('hex'),
  accepted_at: time,
};
const completed = {
  work_id: health.work_id,
  start_operation_id: start.operation_id,
  last_operation_id: resume.operation_id,
  status: 'completed',
  updated_at: time,
  plan: {
    checkpoint_id: resume.checkpoint_id,
    node_id: node.node_id,
    capability_id: capability.capability_id,
    provider_id: null,
    summary: start.prompt,
    effect_boundary: 'read_only',
  },
  resume_checkpoint_id: null,
  jobs: [job],
  actions: [],
  receipt_ids: ['receipt-intent', 'receipt-authorization', 'receipt-read'],
  result,
  problem: null,
};
const planReady = {
  ...completed,
  last_operation_id: start.operation_id,
  status: 'plan_ready',
  resume_checkpoint_id: resume.checkpoint_id,
  jobs: [],
  receipt_ids: ['receipt-intent'],
  result: null,
};
const interrupted = {
  ...completed, status: 'interrupted', jobs: [{ ...job, status: 'interrupted' }], result: null, problem,
};

const authorization = {
  receipt_id: 'receipt-authorization',
  work_id: completed.work_id,
  operation_id: job.operation_id,
  job_id: job.job_id,
  node_id: node.node_id,
  at: time,
  phase: 'authorization',
  verification: 'chain_verified',
};
const read = { ...authorization, receipt_id: 'receipt-read', phase: 'read' };
const intent = {
  ...authorization,
  receipt_id: 'receipt-intent',
  operation_id: start.operation_id,
  job_id: null,
  node_id: null,
  phase: 'intent',
  verification: 'unverified',
};
const receipts = { work_id: completed.work_id, receipts: [intent, authorization, read], next_cursor: null };
const detail = {
  receipt: read,
  source: { kind: 'realmdoor', boot_id: 'boot-example', sequence: 3, hash: 'a'.repeat(64) },
  decision: 'allowed',
  scope: 'Read the local capability inventory.',
  capability_id: capability.capability_id,
  agent_id: null,
  provider_id: null,
  valid_until: deadline,
  previous_receipt_id: authorization.receipt_id,
  checkpoint_id: null,
  result_digest: result.digest,
};

const proposal = {
  operation_id: 'op-action-01',
  action: { kind: 'release_work_lease', node_id: node.node_id, lease_ref: 'lease-ref-example' },
};
const checkpoint = { checkpoint_id: 'checkpoint-owner', effect_digest: 'b'.repeat(64), expires_at: deadline };
const pending = {
  work_id: completed.work_id,
  operation_id: proposal.operation_id,
  action: proposal.action,
  state: 'waiting_for_approval',
  checkpoint,
  receipt_id: 'receipt-pending',
};
const decision = {
  operation_id: 'op-decision-01',
  effect_operation_id: proposal.operation_id,
  effect_digest: checkpoint.effect_digest,
  decision: 'approve',
};
const apiError = { ...problem, work_id: completed.work_id, operation_id: job.operation_id };
const session = { realm_id: 'realm-example', role: 'owner', csrf_token: 'x'.repeat(32), expires_at: deadline };

const profile = { revision: 1, features: { capability_probe: 'ON', t1_vm: 'OFF' } };
const profileDiff = {
  from_revision: 1,
  to_revision: 2,
  changes: [{ feature_id: 't1_vm', before: 'OFF', after: 'ON' }],
};
const probe = {
  os: 'linux', arch: 'x64', cpu_count: 4, total_ram_bytes: 16_000_000_000,
  free_ram_bytes: 8_000_000_000, free_disk_bytes: 20_000_000_000,
  virtualization: { vmx: 'PRESENT', svm: 'ABSENT', dev_kvm: 'ABSENT' },
};
const tiers = {
  T0: { state: 'READY', backend: 'host', reason: null, evidence_receipt_id: 'receipt-local' },
  T1: { state: 'UNAVAILABLE', backend: 'kvm_libvirt', reason: 'KVM is unavailable.', evidence_receipt_id: null },
  T2: { state: 'UNASSESSED', backend: null, reason: 'Pro is outside V0.', evidence_receipt_id: null },
};
const topology = {
  node_id: node.node_id, tiers, requested_tier: 'T1', selected_tier: 'T0', fallback_reason: tiers.T1.reason,
};
const model = {
  adapter: 'llama.cpp', model_id: 'model-example', state: 'NEEDS_DOWNLOAD', observed_at: time,
  reason: 'The selected model is compatible and missing locally.', resource_budget: null, measurement: null,
};
const modelTested = {
  ...model, state: 'TESTED', reason: null,
  measurement: { startup_ms: 200, sample_tokens: 10, sample_ms: 500, receipt_id: 'receipt-model-test' },
};
const manifest = {
  schema_version: 1,
  body: {
    observed_at: time, consent_scope: { kind: 'owner_grant', scope: 'Read local capability inventory.', grant_id: 'grant-scan' },
    desired: profile, actual: { probe, tiers, local_models: [model] },
    package_provenance: [], model_resource_budget: null, receipt_ids: ['receipt-local'], drift_version: 0,
  },
  digest: 'c'.repeat(64),
};
const installPlan = {
  install_id: 'install-example', base_manifest_digest: manifest.digest, plan_digest: 'd'.repeat(64),
  profile_diff: profileDiff, changes: [], model_resource_budget: null, requested_privileges: [],
  reboot_possible: false, rollback: 'Remove only the workspace created by this plan.', t0_fallback: 'Keep the local probe available.',
};
const installProgress = {
  install_id: installPlan.install_id, work_id: completed.work_id, operation_id: 'op-install-01',
  stage: 'VERIFY', status: 'COMPLETED', manifest_digest: manifest.digest, plan_digest: installPlan.plan_digest,
  approval_receipt_id: 'receipt-install-approval', receipt_ids: ['receipt-install-approval', 'receipt-verified'], problem: null,
};
const phone = {
  principal_id: 'principal-phone', realm_id: session.realm_id, kind: 'paired_phone',
  state: 'PAIRED', paired_at: time, key_id: 'key-phone',
};
const phoneChallenge = {
  challenge_id: 'challenge-phone', principal_id: phone.principal_id, work_id: completed.work_id,
  operation_id: proposal.operation_id, effect_digest: checkpoint.effect_digest, scope: 'Release the work lease.',
  realm_id: phone.realm_id, node_id: node.node_id, expires_at: deadline, nonce: 'n'.repeat(32),
};
const phoneDecision = { decision_operation_id: 'op-decision-02', challenge: phoneChallenge, decision: 'deny' };
const t0Work = {
  work_id: 'work-probe', operation_id: 'op-probe-01', status: 'completed', reason: null, output_digest: manifest.digest,
  intent_receipt_id: 'receipt-probe-intent', result_receipt_id: 'receipt-probe-result',
};
const t0Output = { work: t0Work, manifest };
const t0Receipt = {
  receipt_id: t0Work.result_receipt_id, work_id: t0Work.work_id,
  operation_id: t0Work.operation_id, at: time, phase: 'result', output: t0Output,
};

const positive = [
  ['bootstrap', 'SessionBootstrapRequest', { bootstrap_proof: 'y'.repeat(32) }],
  ['owner role session', 'SessionResponse', session],
  ['local discovery', 'NodeDiscoveryResponse', { nodes: [node] }],
  ['empty discovery', 'NodeDiscoveryResponse', { nodes: [] }],
  ['independent capability states', 'CapabilityHealthResponse', health],
  ['unknown health without a work scope', 'CapabilityHealthResponse', {
    ...health, work_id: null, capabilities: [{
      ...provider,
      discoverable: 'unknown',
      reachable: 'unknown',
      permitted: 'unknown',
      used: 'unknown',
      installed: 'unknown',
      authenticated: 'unknown',
      quota: 'unknown',
      observation: unobserved,
    }],
  }],
  ['work start', 'WorkStartRequest', start],
  ['work stop', 'WorkStopRequest', stop],
  ['work resume', 'WorkResumeRequest', resume],
  ['queued work', 'WorkStatus', { ...planReady, status: 'queued', plan: null, resume_checkpoint_id: null }],
  ['plan ready', 'WorkStatus', planReady],
  ['work interrupted', 'WorkStatus', interrupted],
  ['work waiting for approval', 'WorkStatus', {
    ...planReady, status: 'waiting_for_approval', resume_checkpoint_id: null, actions: [pending],
  }],
  ['completed work with an artifact and evidence references', 'WorkStatus', completed],
  ['receipt chronology', 'ReceiptListResponse', receipts],
  ['broker receipt detail', 'ReceiptDetail', detail],
  ['app intent with separate provenance', 'ReceiptDetail', {
    ...detail, receipt: intent, source: { kind: 'app_runtime', event_id: 'event-example' },
    decision: 'not_applicable', valid_until: null, previous_receipt_id: null, result_digest: null,
  }],
  ['scoped action proposal', 'PermissionActionRequest', proposal],
  ['owner checkpoint pending', 'PermissionActionStatus', pending],
  ['hard policy denial', 'PermissionActionStatus', { ...pending, state: 'denied', checkpoint: null }],
  ['owner decision request', 'AskOwnerDecisionRequest', decision],
  ['recorded approval', 'PermissionActionStatus', { ...pending, state: 'approved' }],
  ['typed error', 'ApiError', apiError],
  ['consented capability request', 'CapabilityProbeRequest', {
    operation_id: 'op-probe-01', node_id: node.node_id, consent_grant_id: manifest.body.consent_scope.grant_id,
  }],
  ['T1 unavailable with T0 fallback', 'ExecutionTopology', topology],
  ['T2 failure with a verified T1 fallback', 'ExecutionTopology', {
    ...topology, requested_tier: 'T2', selected_tier: 'T1', fallback_reason: 'The Pro workspace failed to launch.',
    tiers: {
      ...tiers,
      T1: { ...tiers.T1, state: 'READY', reason: null, evidence_receipt_id: 'receipt-vm' },
      T2: { ...tiers.T2, state: 'FAILED', reason: 'The Pro workspace failed to launch.' },
    },
  }],
  ['no usable backend', 'ExecutionTopology', {
    ...topology, tiers: { ...tiers, T0: { ...tiers.T0, state: 'FAILED', reason: 'Local probe failed.', evidence_receipt_id: null } },
    selected_tier: null,
  }],
  ['versioned feature profile', 'FeatureProfile', profile],
  ['opt-in diff', 'FeatureProfileDiff', profileDiff],
  ['compatible model missing local files', 'LocalModelAdapter', model],
  ...['NOT_AVAILABLE', 'INCOMPATIBLE', 'READY'].map((state) => [
    `local model state ${state}`, 'LocalModelAdapter', { ...model, state },
  ]),
  ['locally measured model', 'LocalModelAdapter', modelTested],
  ['desired/actual environment manifest', 'EnvironmentManifest', manifest],
  ['installer plan', 'InstallerPlan', installPlan],
  ['installer verify after approval', 'InstallerProgress', installProgress],
  ['installer discover before any plan', 'InstallerProgress', {
    ...installProgress, stage: 'DISCOVER', status: 'RUNNING', plan_digest: null, manifest_digest: null,
    approval_receipt_id: null, receipt_ids: [],
  }],
  ['installer planning', 'InstallerProgress', {
    ...installProgress, stage: 'PLAN', status: 'RUNNING', plan_digest: null, approval_receipt_id: null,
  }],
  ['installer approval denied', 'InstallerProgress', {
    ...installProgress, stage: 'APPROVE', status: 'DENIED', approval_receipt_id: null,
    problem: { code: 'forbidden', message: 'The owner declined the change.' },
  }],
  ['installer applies an approved plan', 'InstallerProgress', { ...installProgress, stage: 'APPLY', status: 'RUNNING' }],
  ['separate phone principal', 'PhonePrincipal', phone],
  ['phone challenge', 'PhoneApprovalChallenge', phoneChallenge],
  ['phone denial against an exact challenge', 'PhoneApprovalDecision', phoneDecision],
  ['T0 result', 'T0ProbeOutput', t0Output],
  ['T0 denial without an artifact', 'T0ProbeOutput', {
    work: { ...t0Work, status: 'denied', reason: 'feature_off', output_digest: null }, manifest: null,
  }],
  ['T0 terminal receipt', 'T0ProbeReceipt', t0Receipt],
];

const negative = [
  ['bootstrap proof absent', 'SessionBootstrapRequest', {}],
  ['identity in place of role', 'SessionResponse', { ...session, role: 'principal-example' }],
  ['extra authority override', 'SessionResponse', { ...session, audience: 'foreign-example' }],
  ['malformed node ID', 'NodeDiscoveryResponse', { nodes: [{ ...node, node_id: 'bad id' }] }],
  ['partially missing freshness', 'NodeDiscoveryResponse', {
    nodes: [{ ...node, observation: { ...observation, fresh_until: null } }],
  }],
  ['negative freshness age', 'NodeDiscoveryResponse', {
    nodes: [{ ...node, observation: { ...observation, observed_age_ms: -1 } }],
  }],
  ['invented health state', 'CapabilityHealthResponse', {
    ...health, capabilities: [{ ...capability, healthy: 'installed' }],
  }],
  ['missing independent permission axis', 'CapabilityHealthResponse', {
    ...health, capabilities: [capabilityWithoutPermission],
  }],
  ['claimed use without work scope', 'CapabilityHealthResponse', { ...health, work_id: null }],
  ['short operation ID', 'WorkStartRequest', { ...start, operation_id: 'short' }],
  ['missing prompt on start', 'WorkStartRequest', stop],
  ['oversized prompt', 'WorkStartRequest', { ...start, prompt: 'x'.repeat(4001) }],
  ['operation absent on stop', 'WorkStopRequest', {}],
  ['checkpoint absent on resume', 'WorkResumeRequest', stop],
  ['plan ready without saved plan', 'WorkStatus', { ...planReady, plan: null }],
  ['waiting for approval without an ASKO checkpoint', 'WorkStatus', {
    ...planReady, status: 'waiting_for_approval', resume_checkpoint_id: null,
  }],
  ['fake completion without job', 'WorkStatus', { ...completed, jobs: [] }],
  ['fake completion with only a queued job', 'WorkStatus', { ...completed, jobs: [{ ...job, status: 'queued' }] }],
  ['fake completion without enough receipt links', 'WorkStatus', { ...completed, receipt_ids: ['receipt-read'] }],
  ['duplicate proof reference', 'WorkStatus', { ...completed, receipt_ids: ['receipt-read', 'receipt-read'] }],
  ['malformed accepted digest', 'WorkStatus', { ...completed, result: { ...result, digest: 'xyz' } }],
  ['impossible UTC date', 'WorkStatus', { ...completed, updated_at: '2030-02-31T10:00:00Z' }],
  ['interruption with no problem', 'WorkStatus', { ...interrupted, problem: null }],
  ['resume checkpoint on unknown outcome', 'WorkStatus', { ...interrupted, resume_checkpoint_id: 'checkpoint-retry' }],
  ['receipt missing operation ID', 'ReceiptListResponse', {
    ...receipts, receipts: [{ ...read, operation_id: null }],
  }],
  ['nonintegral source sequence', 'ReceiptDetail', { ...detail, source: { ...detail.source, sequence: 1.5 } }],
  ['broker receipt with no node', 'ReceiptDetail', { ...detail, receipt: { ...read, node_id: null } }],
  ['claimed broker verification on an app record', 'ReceiptDetail', {
    ...detail, source: { kind: 'app_runtime', event_id: 'event-example' },
  }],
  ['arbitrary shell action', 'PermissionActionRequest', {
    ...proposal, action: { ...proposal.action, kind: 'shell' },
  }],
  ['extra command field on a typed action', 'PermissionActionRequest', {
    ...proposal, action: { ...proposal.action, command: 'placeholder' },
  }],
  ['approval checkpoint absent', 'PermissionActionStatus', { ...pending, checkpoint: null }],
  ['generic boolean approval', 'AskOwnerDecisionRequest', { ...decision, decision: true }],
  ['decision missing the bound digest', 'AskOwnerDecisionRequest', { ...decision, effect_digest: null }],
  ['unexpected error details', 'ApiError', { ...apiError, raw_detail: 'placeholder' }],
  ['unconsented capability request', 'CapabilityProbeRequest', { operation_id: 'op-probe-01', node_id: node.node_id }],
  ['cross-tier backend', 'ExecutionTopology', { ...topology, tiers: { ...tiers, T1: { ...tiers.T1, backend: 'host' } } }],
  ['selected backend unavailable', 'ExecutionTopology', { ...topology, selected_tier: 'T1', fallback_reason: null }],
  ['fallback without a reason', 'ExecutionTopology', { ...topology, fallback_reason: null }],
  ['ready tier without evidence', 'ExecutionTopology', {
    ...topology, tiers: { ...tiers, T0: { ...tiers.T0, evidence_receipt_id: null } },
  }],
  ['unknown profile capability', 'FeatureProfile', { ...profile, features: { ...profile.features, unknown: 'ON' } }],
  ['unversioned feature profile diff', 'FeatureProfileDiff', { from_revision: 1, changes: profileDiff.changes }],
  ['untested model with a measurement', 'LocalModelAdapter', { ...modelTested, state: 'READY' }],
  ['tested model without evidence', 'LocalModelAdapter', { ...modelTested, measurement: null }],
  ['signed claim on digest-only manifest', 'EnvironmentManifest', { ...manifest, signature: 'placeholder' }],
  ['apply without approval', 'InstallerProgress', { ...installProgress, stage: 'APPLY', approval_receipt_id: null }],
  ['approval without a plan digest', 'InstallerProgress', { ...installProgress, stage: 'APPROVE', plan_digest: null }],
  ['phone with owner-role override', 'PhonePrincipal', { ...phone, role: 'owner' }],
  ...['work_id', 'operation_id', 'effect_digest', 'scope', 'realm_id', 'node_id', 'expires_at', 'nonce', 'principal_id'].map((field) => {
    const challenge = { ...phoneChallenge };
    delete challenge[field];
    return [`phone challenge missing ${field}`, 'PhoneApprovalChallenge', challenge];
  }),
  ['phone decision with an invalid nonce', 'PhoneApprovalDecision', { ...phoneDecision, challenge: { ...phoneChallenge, nonce: 'short' } }],
  ['T0 completed without a manifest', 'T0ProbeOutput', { ...t0Output, manifest: null }],
  ['T0 receipt claiming broker verification', 'T0ProbeReceipt', { ...t0Receipt, verification: 'chain_verified' }],
];

test('the built-in validator recognizes every schema keyword and message has a positive fixture', () => {
  assertSupported(schema);
  assert.deepEqual(
    new Set(schema.oneOf.map((rule) => rule.$ref)),
    new Set(positive.map(([, name]) => `#/$defs/${name}`)),
  );
});

for (const [label, name, payload] of positive) {
  test(`accepts ${label}`, () => {
    assert.ok(matches(schema.$defs[name], payload), `Expected ${name} to accept fixture`);
    assert.ok(matches(schema, payload), 'Expected exactly one root payload match');
  });
}

for (const [label, name, payload] of negative) {
  test(`rejects ${label}`, () => {
    assert.ok(!matches(schema.$defs[name], payload), `Expected ${name} to reject fixture`);
  });
}
