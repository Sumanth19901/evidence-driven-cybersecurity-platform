import { buildGraphModel } from './graph-model.js';

let authToken = null;
let currentUser = null;
let selectedIncidentId = null;
let allIncidents = [];
let graphMode = 'list';
let graphRenderer = null;
let graphLoadGeneration = 0;

const loginForm = document.getElementById('login-form');
const sessionInfo = document.getElementById('session-info');
const userBadge = document.getElementById('user-badge');
const logoutBtn = document.getElementById('logout-btn');
const ingestForm = document.getElementById('ingest-form');
const ingestStatus = document.getElementById('ingest-status');
const refreshBtn = document.getElementById('refresh-btn');
const incidentsList = document.getElementById('incidents-list');
const incidentDetail = document.getElementById('incident-detail');
const incidentSearch = document.getElementById('incident-search');
const incidentSeverityFilter = document.getElementById('incident-severity-filter');
const incidentStatusFilter = document.getElementById('incident-status-filter');
const clearIncidentFilters = document.getElementById('clear-incident-filters');
const incidentFilterSummary = document.getElementById('incident-filter-summary');
const graphListToggle = document.getElementById('graph-list-toggle');
const graph3dToggle = document.getElementById('graph-3d-toggle');
const graphList = document.getElementById('graph-2d-list');
const graph3dViewport = document.getElementById('graph-3d-viewport');
const graphStatus = document.getElementById('graph-status');
const motionToggle = document.getElementById('motion-toggle');
const reducedMotionPreference = window.matchMedia('(prefers-reduced-motion: reduce)');

function syncMotionPreference() {
  if (reducedMotionPreference.matches) {
    document.body.classList.add('motion-paused');
    motionToggle.setAttribute('aria-pressed', 'true');
    motionToggle.textContent = 'Reduced motion on';
    motionToggle.disabled = true;
    return;
  }

  motionToggle.disabled = false;
  const paused = document.body.classList.contains('motion-paused');
  motionToggle.setAttribute('aria-pressed', String(paused));
  motionToggle.textContent = paused ? 'Resume motion' : 'Pause motion';
}

motionToggle.addEventListener('click', () => {
  if (reducedMotionPreference.matches) return;
  document.body.classList.toggle('motion-paused');
  syncMotionPreference();
});

reducedMotionPreference.addEventListener('change', syncMotionPreference);
syncMotionPreference();

async function apiFetch(url, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...(options.headers ?? {}) };
  if (authToken) {
    headers.Authorization = `Bearer ${authToken}`;
  }
  const response = await fetch(url, { ...options, headers });
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || `Request failed (${response.status})`);
  }
  return data;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function updateAuthUI() {
  if (currentUser) {
    loginForm.classList.add('hidden');
    sessionInfo.classList.remove('hidden');
    userBadge.textContent = `${currentUser.username} (${currentUser.role})`;
  } else {
    loginForm.classList.remove('hidden');
    sessionInfo.classList.add('hidden');
    userBadge.textContent = '';
  }
  [incidentSearch, incidentSeverityFilter, incidentStatusFilter, clearIncidentFilters].forEach((control) => {
    control.disabled = !currentUser;
  });
}

function renderIncidentGraph(incidents, authenticated = true, loadError = false) {
  if ((!authenticated || loadError || incidents.length === 0) && graphMode === '3d') {
    setGraphListView();
  }
  const model = buildGraphModel(incidents, { maxIncidents: Infinity });
  const sceneModel = buildGraphModel(incidents);
  graphList.replaceChildren();
  graph3dToggle.disabled = !authenticated || incidents.length === 0;

  if (!authenticated) {
    graphStatus.textContent = 'Sign in to view incident connections.';
    graphList.appendChild(el('li', 'muted', 'Sign in to inspect linked incidents and entities.'));
    return;
  }
  if (loadError) {
    graphStatus.textContent = 'Incident graph could not be loaded.';
    graphList.appendChild(el('li', 'muted', 'Check your session and refresh the dashboard.'));
    return;
  }
  if (model.nodes.length === 0) {
    graphStatus.textContent = 'No correlated incidents yet.';
    graphList.appendChild(el('li', 'muted', 'No incident-linked signals are available.'));
    return;
  }

  const nodesById = new Map(model.nodes.map((node) => [node.id, node]));
  const incidentNodes = model.nodes.filter((node) => node.kind === 'incident');
  for (const incident of incidentNodes) {
    const item = el('li', 'graph-incident');
    const select = el('button', 'graph-incident-select');
    select.type = 'button';
    const badge = el('span', `badge badge-${incident.severity}`, incident.severity);
    const title = el('strong', '', incident.label);
    const meta = el('span', 'muted', `Risk ${incident.riskScore}/100 · ${incident.severity} · ${incident.incidentId}`);
    select.append(badge, title, meta);
    select.addEventListener('click', () => openIncidentFromGraph(incident.incidentId));
    item.appendChild(select);

    const entities = model.edges
      .filter((edge) => edge.sourceId === incident.id)
      .map((edge) => nodesById.get(edge.targetId))
      .filter(Boolean);
    if (entities.length) {
      const entityList = document.createElement('ul');
      entityList.className = 'graph-entity-list';
      for (const entity of entities) {
        const entityType = entity.entityType === 'sourceIp' ? 'Source IP' : entity.entityType === 'actor' ? 'User / actor' : 'Host';
        entityList.appendChild(el('li', '', `${entityType}: ${entity.label}`));
      }
      item.appendChild(entityList);
    }
    graphList.appendChild(item);
  }

  const omitted = graphMode === '3d' && sceneModel.omittedIncidents ? ` · showing ${sceneModel.nodes.filter((node) => node.kind === 'incident').length} highest-risk incidents` : '';
  graphStatus.textContent = `${incidents.length} incidents · ${model.nodes.filter((node) => node.kind === 'entity').length} linked entities${omitted}`;
  if (graphMode === '3d') void show3dView();
}

function setGraphListView(message) {
  graphLoadGeneration += 1;
  graphMode = 'list';
  graphRenderer?.dispose();
  graphRenderer = null;
  graph3dViewport.replaceChildren();
  graph3dViewport.hidden = true;
  graphList.hidden = false;
  graphListToggle.setAttribute('aria-pressed', 'true');
  graph3dToggle.setAttribute('aria-pressed', 'false');
  graph3dToggle.disabled = !authToken || allIncidents.length === 0;
  if (message) graphStatus.textContent = message;
}

async function show3dView() {
  if (!authToken || allIncidents.length === 0) return;
  const generation = ++graphLoadGeneration;
  graphMode = '3d';
  graphList.hidden = true;
  graph3dViewport.hidden = false;
  graphListToggle.setAttribute('aria-pressed', 'false');
  graph3dToggle.setAttribute('aria-pressed', 'true');
  graph3dToggle.disabled = true;
  graphStatus.textContent = 'Loading local 3D graph…';
  graphRenderer?.dispose();
  graphRenderer = null;
  try {
    const [THREE, rendererModule] = await Promise.all([
      import('./vendor/three.module.js'),
      import('./graph3d.js')
    ]);
    if (generation !== graphLoadGeneration || graphMode !== '3d') return;
    const model = buildGraphModel(allIncidents);
    graphRenderer = rendererModule.mountIncidentGraph(THREE, graph3dViewport, model, {
      onSelect: openIncidentFromGraph,
      onUnavailable: () => setGraphListView('3D rendering stopped. Showing the 2D list.')
    });
    graph3dToggle.disabled = false;
    graphStatus.textContent = `3D graph loaded with ${model.nodes.length} nodes. Drag to rotate; select a node to open its incident.`;
    if (model.omittedIncidents) graphStatus.textContent += ` Showing the ${model.nodes.filter((node) => node.kind === 'incident').length} highest-risk incidents.`;
  } catch {
    if (generation === graphLoadGeneration) {
      setGraphListView('3D is unavailable in this browser. Showing the 2D list.');
    }
  }
}

function openIncidentFromGraph(incidentId) {
  if (!incidentId) return;
  loadIncidentDetail(incidentId);
  document.getElementById('investigation').scrollIntoView({
    behavior: reducedMotionPreference.matches ? 'auto' : 'smooth',
    block: 'start'
  });
}

function renderIncidents() {
  if (!authToken) {
    incidentFilterSummary.textContent = 'Sign in to search incidents.';
    incidentsList.replaceChildren(el('p', 'muted', 'Sign in to inspect incidents.'));
    return;
  }

  if (allIncidents.length === 0) {
    incidentFilterSummary.textContent = '0 incidents';
    incidentsList.replaceChildren(el('p', 'muted', 'No incidents recorded yet.'));
    return;
  }

  const query = incidentSearch.value.trim().toLowerCase();
  const severity = incidentSeverityFilter.value;
  const status = incidentStatusFilter.value;
  const filtered = allIncidents.filter((incident) => {
    if (severity !== 'all' && incident.severity !== severity) return false;
    if (status !== 'all' && incident.status !== status) return false;
    if (!query) return true;

    const correlationValues = Object.values(incident.correlationKeys ?? {})
      .flatMap((values) => Array.isArray(values) ? values : []);
    const timelineValues = (incident.timeline ?? []).flatMap((step) => [
      step.eventType,
      step.actor,
      step.host,
      step.sourceIp,
      step.targetResource
    ]);
    const searchable = [
      incident.id,
      incident.title,
      incident.status,
      incident.severity,
      incident.riskScore,
      incident.assignedTo,
      ...(incident.eventIds ?? []),
      ...correlationValues,
      ...timelineValues
    ].filter((value) => value != null).join(' ').toLowerCase();
    return searchable.includes(query);
  });

  const hasFilters = Boolean(query) || severity !== 'all' || status !== 'all';
  incidentFilterSummary.textContent = hasFilters
    ? `${filtered.length} of ${allIncidents.length} incidents match`
    : `${allIncidents.length} incidents · highest risk first`;

  if (filtered.length === 0) {
    incidentsList.replaceChildren(el('p', 'muted', 'No incidents match these filters.'));
    return;
  }

  const cards = filtered.map((incident) => {
    const card = el('button', 'incident-item');
    card.type = 'button';
    const header = el('span', 'incident-item-header');
    const badge = el('span', `badge badge-${incident.severity}`, incident.severity);
    const title = el('strong', '', incident.title);
    header.append(badge, title);
    const meta = el(
      'span',
      'muted',
      `Status: ${incident.status} · Risk: ${incident.riskScore}/100 · Events: ${(incident.eventIds ?? []).length} · Owner: ${incident.assignedTo || 'Unassigned'}`
    );
    card.append(header, meta);
    card.addEventListener('click', () => loadIncidentDetail(incident.id));
    return card;
  });
  incidentsList.replaceChildren(...cards);
}

async function loadIncidents() {
  if (!authToken) {
    allIncidents = [];
    refreshBtn.disabled = false;
    incidentsList.setAttribute('aria-busy', 'false');
    renderIncidentGraph([], false);
    renderIncidents();
    return;
  }

  refreshBtn.disabled = true;
  incidentsList.setAttribute('aria-busy', 'true');
  incidentFilterSummary.textContent = 'Loading incidents…';
  incidentsList.replaceChildren(el('p', 'muted', 'Loading incidents…'));
  try {
    const data = await apiFetch('/api/incidents');
    allIncidents = Array.isArray(data.incidents) ? data.incidents : [];
    renderIncidentGraph(allIncidents);
    renderIncidents();
  } catch (err) {
    allIncidents = [];
    renderIncidentGraph([], true, true);
    incidentFilterSummary.textContent = 'Unable to load incidents.';
    incidentsList.replaceChildren(el('p', 'muted', err.message));
  } finally {
    refreshBtn.disabled = false;
    incidentsList.setAttribute('aria-busy', 'false');
  }
}

async function loadIncidentDetail(incidentId) {
  selectedIncidentId = incidentId;
  try {
    const { incident, evidence } = await apiFetch(`/api/incidents/${encodeURIComponent(incidentId)}`);
    const container = el('div');

    const heading = el('div');
    heading.append(
      el('span', `badge badge-${incident.severity}`, incident.severity),
      el('strong', '', ` ${incident.title} (${incident.id}) — Risk ${incident.riskScore}/100 [${incident.status}] · Owner: ${incident.assignedTo || 'Unassigned'}`)
    );
    container.appendChild(heading);

    const grid = el('div', 'detail-grid');

    // Explanation panel
    const expBox = el('div', 'panel-box');
    expBox.appendChild(el('h3', '', 'Investigation Explanation'));
    expBox.appendChild(el('p', '', incident.explanation?.analyticalSummary ?? 'No explanation generated.'));
    expBox.appendChild(el('p', 'muted', `Provenance: ${incident.explanation?.provenanceMode ?? 'n/a'}`));
    grid.appendChild(expBox);

    // Risk factors panel
    const riskBox = el('div', 'panel-box');
    riskBox.appendChild(el('h3', '', 'Risk Assessment Breakdown'));
    const riskUl = el('ul', 'clean-list');
    for (const factor of incident.riskFactors ?? []) {
      riskUl.appendChild(el('li', '', `${factor.name}: +${factor.points} (${factor.detail})`));
    }
    riskBox.appendChild(riskUl);
    grid.appendChild(riskBox);

    // Evidence panel
    const evdBox = el('div', 'panel-box');
    evdBox.appendChild(el('h3', '', `Verified Evidence (${evidence.length})`));
    const evdUl = el('ul', 'clean-list');
    for (const item of evidence) {
      const rulesText = (item.findings ?? []).map((f) => f.ruleId).join(', ') || 'severity-trigger';
      evdUl.appendChild(
        el(
          'li',
          '',
          `${item.id} | event=${item.eventId} | sha256=${item.payloadHash.slice(0, 12)}... | rules=[${rulesText}]`
        )
      );
    }
    evdBox.appendChild(evdUl);
    grid.appendChild(evdBox);

    // Timeline panel
    const tlBox = el('div', 'panel-box');
    tlBox.appendChild(el('h3', '', 'Reconstructed Timeline'));
    const tlUl = el('ul', 'clean-list');
    for (const step of incident.timeline ?? []) {
      tlUl.appendChild(
        el(
          'li',
          '',
          `${step.timestamp} — ${step.eventType} (${step.actor} @ ${step.sourceIp ?? step.host ?? 'n/a'})`
        )
      );
    }
    tlBox.appendChild(tlUl);
    grid.appendChild(tlBox);

    // Recommendations panel
    const recBox = el('div', 'panel-box');
    recBox.appendChild(el('h3', '', 'Response Recommendations'));
    const recUl = el('ul', 'clean-list');
    for (const rec of incident.recommendations ?? []) {
      recUl.appendChild(el('li', '', `[${rec.priority.toUpperCase()}] ${rec.action} (Target: ${rec.target})`));
    }
    recBox.appendChild(recUl);
    grid.appendChild(recBox);

    // Analyst Review form
    const reviewBox = el('div', 'panel-box');
    reviewBox.appendChild(el('h3', '', 'Analyst Review & Case Management'));
    const statusSelect = el('select', 'review-input');
    for (const st of ['open', 'investigating', 'contained', 'resolved', 'false_positive']) {
      const opt = el('option', '', st);
      opt.value = st;
      if (st === incident.status) opt.selected = true;
      statusSelect.appendChild(opt);
    }
    const statusLabel = el('label', 'review-field', 'Incident status');
    statusLabel.appendChild(statusSelect);

    const ownerInput = el('input', 'review-input');
    ownerInput.type = 'text';
    ownerInput.value = incident.assignedTo ?? '';
    ownerInput.placeholder = 'Leave blank to unassign';
    ownerInput.maxLength = 80;
    const ownerLabel = el('label', 'review-field', 'Assigned analyst username');
    ownerLabel.appendChild(ownerInput);

    const noteInput = el('textarea');
    noteInput.placeholder = 'Add investigation note...';
    noteInput.rows = 2;
    const noteLabel = el('label', 'review-field', 'Review note');
    noteLabel.appendChild(noteInput);
    const saveBtn = el('button', '', 'Update Incident');
    saveBtn.type = 'button';
    saveBtn.addEventListener('click', async () => {
      try {
        await apiFetch(`/api/incidents/${encodeURIComponent(incident.id)}`, {
          method: 'PATCH',
          body: JSON.stringify({
            status: statusSelect.value,
            assignedTo: ownerInput.value.trim() || null,
            note: noteInput.value
          })
        });
        await loadIncidents();
        await loadIncidentDetail(incident.id);
      } catch (err) {
        ingestStatus.textContent = `Update failed: ${err.message}`;
      }
    });
    reviewBox.append(statusLabel, ownerLabel, noteLabel, saveBtn);
    if ((incident.analystNotes ?? []).length > 0) {
      const notesUl = el('ul', 'clean-list');
      for (const n of incident.analystNotes) {
        notesUl.appendChild(el('li', '', `${n.timestamp} (${n.author}): ${n.text}`));
      }
      reviewBox.appendChild(notesUl);
    }
    grid.appendChild(reviewBox);

    container.appendChild(grid);
    incidentDetail.replaceChildren(container);
  } catch (err) {
    incidentDetail.replaceChildren(el('p', 'muted', err.message));
  }
}

loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const username = document.getElementById('username-input').value;
    const password = document.getElementById('password-input').value;
    const data = await apiFetch('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password })
    });
    authToken = data.token;
    currentUser = data.user;
    updateAuthUI();
    await loadIncidents();
  } catch (err) {
    ingestStatus.textContent = `Login failed: ${err.message}`;
  }
});

logoutBtn.addEventListener('click', () => {
  authToken = null;
  currentUser = null;
  selectedIncidentId = null;
  setGraphListView();
  updateAuthUI();
  loadIncidents();
  incidentDetail.replaceChildren(el('p', 'muted', 'Signed out.'));
});

ingestForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!authToken) {
    ingestStatus.textContent = 'Please sign in first.';
    return;
  }
  try {
    const payload = {
      eventType: document.getElementById('evt-type').value,
      source: document.getElementById('evt-source').value,
      actor: document.getElementById('evt-actor').value,
      sourceIp: document.getElementById('evt-ip').value,
      host: document.getElementById('evt-host').value,
      targetResource: document.getElementById('evt-target').value,
      severity: document.getElementById('evt-severity').value,
      assetCriticality: document.getElementById('evt-criticality').value,
      commandLine: document.getElementById('evt-cmd').value || undefined,
      timestamp: new Date().toISOString()
    };
    const res = await apiFetch('/api/events/ingest', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
    ingestStatus.textContent = `Event ${res.status}: ${res.event.id}${res.incident ? ` -> Incident ${res.incident.id}` : ''}`;
    await loadIncidents();
    if (res.incident) {
      await loadIncidentDetail(res.incident.id);
    } else if (selectedIncidentId) {
      await loadIncidentDetail(selectedIncidentId);
    }
  } catch (err) {
    ingestStatus.textContent = `Ingestion error: ${err.message}`;
  }
});

refreshBtn.addEventListener('click', loadIncidents);
graphListToggle.addEventListener('click', () => setGraphListView());
graph3dToggle.addEventListener('click', show3dView);
incidentSearch.addEventListener('input', renderIncidents);
incidentSeverityFilter.addEventListener('change', renderIncidents);
incidentStatusFilter.addEventListener('change', renderIncidents);
clearIncidentFilters.addEventListener('click', () => {
  incidentSearch.value = '';
  incidentSeverityFilter.value = 'all';
  incidentStatusFilter.value = 'all';
  renderIncidents();
});
renderIncidentGraph([], false);
updateAuthUI();

