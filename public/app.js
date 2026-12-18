let authToken = null;
let currentUser = null;
let selectedIncidentId = null;
let allIncidents = [];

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
const globeDataLayer = document.getElementById('globe-data-layer');
const globeEmpty = document.getElementById('globe-empty');
const globeDataSummary = document.getElementById('globe-data-summary');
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

function renderThreatGlobe(incidents, authenticated = true, loadError = false) {
  const maxIncidents = 8;
  const visibleIncidents = incidents.slice(0, maxIncidents);
  const nodes = new Map();
  const edges = [];
  const edgeKeys = new Set();
  const allEventIds = new Set();
  const allEntityKeys = new Set();

  function addNode(key, type, label, description, incidentId, subtype = '') {
    let node = nodes.get(key);
    if (!node) {
      node = { key, type, subtype, label, description, incidentIds: [] };
      nodes.set(key, node);
    }
    if (incidentId && !node.incidentIds.includes(incidentId)) {
      node.incidentIds.push(incidentId);
    }
    return node;
  }

  function addEdge(from, to, type) {
    if (from === to) return;
    const edgeKey = `${from}|${to}`;
    if (edgeKeys.has(edgeKey)) return;
    edgeKeys.add(edgeKey);
    edges.push({ from, to, type });
  }

  function entityKey(type, value) {
    if (typeof value !== 'string' || !value.trim() || value === 'unknown') return null;
    return `entity:${type}:${value}`;
  }

  for (const incident of incidents) {
    for (const eventId of incident.eventIds ?? []) {
      if (eventId) allEventIds.add(eventId);
    }
    const keys = incident.correlationKeys ?? {};
    for (const [type, values] of Object.entries({
      host: keys.hosts ?? [],
      actor: keys.actors ?? [],
      sourceIp: keys.sourceIps ?? []
    })) {
      for (const value of values) {
        const key = entityKey(type, value);
        if (key) allEntityKeys.add(key);
      }
    }
    for (const step of incident.timeline ?? []) {
      for (const [type, value] of Object.entries({
        host: step.host,
        actor: step.actor,
        sourceIp: step.sourceIp
      })) {
        const key = entityKey(type, value);
        if (key) allEntityKeys.add(key);
      }
    }
  }

  for (const incident of visibleIncidents) {
    const incidentKey = `incident:${incident.id}`;
    addNode(
      incidentKey,
      'incident',
      incident.title || incident.id,
      `Incident ${incident.title || incident.id}; ${incident.severity} severity; risk ${incident.riskScore}/100; ${incident.status}; ${(incident.eventIds ?? []).length} linked events`,
      incident.id
    );

    const timeline = Array.isArray(incident.timeline) ? incident.timeline.slice(-2) : [];
    for (const [eventIndex, step] of timeline.entries()) {
      const eventId = step.eventId ?? (incident.eventIds ?? [])[eventIndex];
      if (!eventId) continue;
      const eventKey = `event:${eventId}`;
      const eventLabel = step.eventType || 'Security event';
      addNode(
        eventKey,
        'event',
        eventLabel,
        `Event ${eventLabel}; ${step.timestamp || 'time unavailable'}; host ${step.host || 'unknown'}; source ${step.sourceIp || 'unknown'}`,
        incident.id
      );
      addEdge(incidentKey, eventKey, 'event');

      for (const [type, value] of Object.entries({
        host: step.host,
        actor: step.actor,
        sourceIp: step.sourceIp
      })) {
        const key = entityKey(type, value);
        if (!key) continue;
        addNode(key, 'entity', value, `${type === 'sourceIp' ? 'Source IP' : type} ${value}`, incident.id, type);
        addEdge(eventKey, key, 'entity');
      }
    }

    const correlationKeys = incident.correlationKeys ?? {};
    for (const [type, values] of Object.entries({
      host: correlationKeys.hosts ?? [],
      actor: correlationKeys.actors ?? [],
      sourceIp: correlationKeys.sourceIps ?? []
    })) {
      for (const value of values) {
        const key = entityKey(type, value);
        if (!key) continue;
        addNode(key, 'entity', value, `${type === 'sourceIp' ? 'Source IP' : type} ${value}`, incident.id, type);
        addEdge(incidentKey, key, 'entity');
      }
    }

    if (!timeline.length) {
      for (const eventId of (incident.eventIds ?? []).slice(-2)) {
        const eventKey = `event:${eventId}`;
        addNode(eventKey, 'event', 'Linked event', `Linked event ${eventId}`, incident.id);
        addEdge(incidentKey, eventKey, 'event');
      }
    }
  }

  globeDataLayer.replaceChildren();
  const links = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  links.setAttribute('viewBox', '0 0 100 100');
  links.setAttribute('aria-hidden', 'true');
  links.classList.add('globe-links');

  const positioned = [...nodes.values()].map((node, index, allNodes) => {
    const angle = index * Math.PI * (3 - Math.sqrt(5));
    const vertical = 1 - (2 * (index + 0.5)) / allNodes.length;
    const radius = Math.sqrt(1 - vertical * vertical);
    const x = Math.cos(angle) * radius;
    const z = Math.sin(angle) * radius;
    const point = { x: 50 + x * 39, y: 50 - vertical * 39, depth: z };
    return { ...node, point };
  });
  const positionsByKey = new Map(positioned.map((node) => [node.key, node.point]));

  for (const edge of edges) {
    const from = positionsByKey.get(edge.from);
    const to = positionsByKey.get(edge.to);
    if (!from || !to) continue;
    const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
    line.setAttribute('x1', from.x.toFixed(2));
    line.setAttribute('y1', from.y.toFixed(2));
    line.setAttribute('x2', to.x.toFixed(2));
    line.setAttribute('y2', to.y.toFixed(2));
    line.classList.add(edge.type === 'event' ? 'link-event' : 'link-entity');
    links.appendChild(line);
  }

  globeDataLayer.appendChild(links);
  for (const node of positioned) {
    const marker = el('button', `globe-node globe-node--${node.type}`);
    marker.type = 'button';
    marker.style.left = `${node.point.x}%`;
    marker.style.top = `${node.point.y}%`;
    marker.style.opacity = String(0.52 + ((node.point.depth + 1) / 2) * 0.48);
    marker.style.zIndex = String(2 + Math.round((node.point.depth + 1) * 3));
    marker.setAttribute('aria-label', node.description);
    marker.title = node.description;

    const glyph = node.type === 'incident' ? 'I' : node.type === 'event' ? 'E' : node.subtype === 'sourceIp' ? 'IP' : node.subtype === 'host' ? 'H' : 'A';
    marker.append(el('span', 'globe-node-glyph', glyph), el('span', 'globe-node-label', node.label));
    marker.addEventListener('click', () => openIncidentFromGlobe(node.incidentIds[0]));
    globeDataLayer.appendChild(marker);
  }

  globeEmpty.classList.toggle('is-hidden', authenticated && incidents.length > 0 && !loadError);
  if (!authenticated) {
    globeEmpty.textContent = 'Sign in to view incident connections';
    globeDataSummary.textContent = 'Incident graph loads after sign in';
  } else if (loadError) {
    globeEmpty.textContent = 'Incident data could not be loaded';
    globeDataSummary.textContent = 'Check your session and refresh';
  } else if (incidents.length === 0) {
    globeEmpty.textContent = 'No correlated incidents yet';
    globeDataSummary.textContent = 'No incident-linked signals';
  } else {
    const clippedNote = incidents.length > maxIncidents ? ` · showing ${maxIncidents} highest risk` : '';
    globeDataSummary.textContent = `${incidents.length} incidents · ${allEventIds.size} linked events · ${allEntityKeys.size} entities${clippedNote}`;
  }
}

function openIncidentFromGlobe(incidentId) {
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
    renderThreatGlobe([], false);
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
    renderThreatGlobe(allIncidents);
    renderIncidents();
  } catch (err) {
    allIncidents = [];
    renderThreatGlobe([], true, true);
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
incidentSearch.addEventListener('input', renderIncidents);
incidentSeverityFilter.addEventListener('change', renderIncidents);
incidentStatusFilter.addEventListener('change', renderIncidents);
clearIncidentFilters.addEventListener('click', () => {
  incidentSearch.value = '';
  incidentSeverityFilter.value = 'all';
  incidentStatusFilter.value = 'all';
  renderIncidents();
});
updateAuthUI();

