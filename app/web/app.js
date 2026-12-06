const byId = (id) => document.getElementById(id);
const connect = byId('connect');
const compose = byId('compose');
const promptInput = byId('prompt');
const proofInput = byId('proof-input');
const notice = byId('notice');
const health = byId('health');
const workCard = byId('work');
const workState = byId('work-state');
const workMessage = byId('work-message');
const workResult = byId('work-result');
const proofMessage = byId('proof-message');
const timeline = byId('timeline');
const jsonDetails = byId('json-details');
const proofJson = byId('proof-json');

const states = {
  queued: 'Queued',
  running: 'Running',
  completed: 'Completed',
  denied: 'Denied',
  failed: 'Failed',
  interrupted: 'Interrupted',
};

const receiptText = {
  authorization: 'Allowed a read-only computer check.',
  result: 'Saved the result of the computer check.',
  denied: 'Declined a task outside the read-only computer check.',
  unknown: 'Recorded that the computer check could not finish.',
};

let csrfToken;
let pending;
let currentWork;
let busy = false;
let receiptKey;

function setHealth(state, label) {
  health.dataset.state = state;
  byId('health-text').textContent = label;
}

async function api(path, { body, bootstrap = false } = {}) {
  const headers = { 'X-New4-Client': 'v1' };
  if (body) {
    headers['Content-Type'] = 'application/json';
    if (!bootstrap) headers['X-New4-CSRF'] = csrfToken;
  }
  const response = await fetch(path, {
    method: body ? 'POST' : 'GET',
    headers,
    credentials: 'same-origin',
    cache: 'no-store',
    body: body ? JSON.stringify(body) : undefined,
  });
  const payload = await response.json();
  if (!response.ok) throw Object.assign(new Error(payload.message), { status: response.status });
  return payload;
}

function showConnect() {
  csrfToken = undefined;
  compose.hidden = true;
  connect.hidden = false;
  setHealth('checking', 'Waiting for local sign-in');
}

function showError(error) {
  if (error.status === 401) showConnect();
  if (!error.status) setHealth('offline', 'Local app disconnected');
  notice.textContent = error.status ? error.message : 'Could not reach the local app. Try again when it is available.';
}

async function refreshHealth() {
  if (!csrfToken) return;
  try {
    const { nodes } = await api('/v1/nodes');
    const local = nodes.find((node) => node.source === 'local');
    if (local?.reachable === 'reachable' && Date.parse(local.observation.fresh_until) > Date.now()) {
      setHealth('connected', 'This computer connected');
    } else {
      setHealth('offline', 'This computer unavailable');
    }
  } catch (error) {
    if (error.status === 401) showError(error);
    else setHealth('offline', 'Local connection unavailable');
  }
}

function showComposer(session) {
  csrfToken = session.csrf_token;
  connect.hidden = true;
  compose.hidden = false;
  void refreshHealth();
}

function renderWork(work) {
  currentWork = work.work_id;
  workCard.hidden = false;
  workState.dataset.state = work.status;
  workState.textContent = states[work.status] ?? work.status;
  workMessage.textContent = work.problem?.message ?? '';
  workMessage.hidden = !work.problem;
  workResult.textContent = work.result?.content ?? '';
  workResult.hidden = !work.result;
}

function clearProof() {
  receiptKey = undefined;
  timeline.replaceChildren();
  proofMessage.textContent = 'Waiting for a receipt…';
  jsonDetails.hidden = true;
  jsonDetails.open = false;
}

async function updateProof(work) {
  const key = work.receipt_ids.join(',');
  if (key === receiptKey) return;
  const list = await api(`/v1/work/${work.work_id}/receipts`);
  if (currentWork !== work.work_id) return;
  const receipts = list.receipts.filter((row) => work.receipt_ids.includes(row.receipt_id));
  const items = receipts.map((row) => {
    const item = document.createElement('li');
    item.append(receiptText[row.phase] ?? 'Recorded a task update.');
    const meta = document.createElement('span');
    meta.className = 'receipt-meta';
    const time = document.createElement('time');
    time.dateTime = row.at;
    time.textContent = new Date(row.at).toLocaleString();
    meta.append(row.node_id === 'local-computer' ? 'This computer · ' : 'Computer unknown · ', time);
    item.append(meta);
    if (row.phase === 'result' && work.result) {
      const digest = document.createElement('span');
      digest.className = 'digest';
      const code = document.createElement('code');
      code.textContent = work.result.digest;
      digest.append('Result fingerprint (SHA-256) ', code);
      item.append(digest);
    }
    return item;
  });
  timeline.replaceChildren(...items);
  proofMessage.textContent = items.length ? 'Recorded by this local app.' : 'Waiting for a receipt…';
  proofJson.textContent = JSON.stringify({ ...list, receipts, result_digest: work.result?.digest ?? null }, null, 2);
  jsonDetails.hidden = !items.length;
  receiptKey = key;
}

function delay() {
  return new Promise((resolve) => setTimeout(resolve, 200));
}

async function follow(work) {
  while (true) {
    renderWork(work);
    await updateProof(work);
    if (work.status !== 'queued' && work.status !== 'running') return;
    await delay();
    work = await api(`/v1/work/${work.work_id}`);
  }
}

byId('suggested').addEventListener('click', (event) => {
  promptInput.value = event.currentTarget.textContent;
  promptInput.focus();
});

connect.addEventListener('submit', async (event) => {
  event.preventDefault();
  const button = connect.querySelector('button');
  if (button.hasAttribute('aria-disabled')) return;
  button.setAttribute('aria-disabled', 'true');
  notice.textContent = '';
  try {
    const session = await api('/v1/session', { body: { bootstrap_proof: proofInput.value.trim() }, bootstrap: true });
    showComposer(session);
    promptInput.focus();
  } catch (error) {
    showError(error);
    proofInput.focus();
  } finally {
    proofInput.value = '';
    button.removeAttribute('aria-disabled');
  }
});

compose.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (busy) return;
  const prompt = promptInput.value;
  if (!prompt.trim()) {
    notice.textContent = 'Enter a task first.';
    return;
  }
  const button = compose.querySelector('button[type="submit"]');
  let finished = false;
  busy = true;
  button.setAttribute('aria-disabled', 'true');
  promptInput.readOnly = true;
  notice.textContent = '';
  try {
    if (pending?.prompt !== prompt) {
      pending = { operation_id: crypto.randomUUID(), prompt };
    }
    const work = await api('/v1/work', { body: pending });
    if (currentWork !== work.work_id) clearProof();
    await follow(work);
    pending = undefined;
    finished = true;
  } catch (error) {
    if (error.status >= 400 && error.status < 500 && error.status !== 401) pending = undefined;
    showError(error);
  } finally {
    busy = false;
    button.removeAttribute('aria-disabled');
    promptInput.readOnly = false;
    if (!finished && !compose.hidden) promptInput.focus();
  }
});

async function start() {
  try {
    showComposer(await api('/v1/session'));
  } catch (error) {
    showConnect();
    if (error.status !== 401) showError(error);
  }
}

void start();
setInterval(refreshHealth, 10_000);
