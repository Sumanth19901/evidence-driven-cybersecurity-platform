import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

class FakeElement {
  constructor(id = '') {
    this.id = id;
    this.children = [];
    this.listeners = new Map();
    this.attributes = new Map();
    this.style = {};
    this.value = '';
    this.disabled = false;
    this.className = '';
    this.classList = {
      add: (...names) => names.forEach((name) => this.classes.add(name)),
      remove: (...names) => names.forEach((name) => this.classes.delete(name)),
      toggle: (name, force) => {
        const shouldAdd = force ?? !this.classes.has(name);
        if (shouldAdd) this.classes.add(name);
        else this.classes.delete(name);
        return shouldAdd;
      },
      contains: (name) => this.classes.has(name)
    };
    this.classes = new Set();
  }

  set textContent(value) {
    this._textContent = String(value);
    this.children = [];
  }

  get textContent() {
    return this._textContent ?? this.children.map((child) => child.textContent).join('');
  }

  append(...nodes) { this.children.push(...nodes); }
  appendChild(node) { this.children.push(node); return node; }
  replaceChildren(...nodes) { this.children = nodes; }
  addEventListener(type, callback) {
    const callbacks = this.listeners.get(type) ?? [];
    callbacks.push(callback);
    this.listeners.set(type, callbacks);
  }
  setAttribute(name, value) { this.attributes.set(name, String(value)); }
  scrollIntoView() {}
  async dispatch(type, event = {}) {
    for (const callback of this.listeners.get(type) ?? []) await callback({ preventDefault() {}, ...event });
  }
}

let dashboardRunId = 0;

async function loadDashboard(fetchImpl, testContext) {
  const ids = [
    'login-form', 'session-info', 'user-badge', 'logout-btn', 'ingest-form', 'ingest-status',
    'refresh-btn', 'incidents-list', 'incident-detail', 'incident-search',
    'incident-severity-filter', 'incident-status-filter', 'clear-incident-filters',
    'incident-filter-summary', 'globe-data-layer', 'globe-empty', 'globe-data-summary',
    'motion-toggle', 'investigation', 'username-input', 'password-input', 'graph-list-toggle',
    'graph-3d-toggle', 'graph-2d-list', 'graph-3d-viewport', 'graph-status'
  ];
  const elements = new Map(ids.map((id) => [id, new FakeElement(id)]));
  elements.get('incident-severity-filter').value = 'all';
  elements.get('incident-status-filter').value = 'all';
  const document = {
    body: new FakeElement('body'),
    getElementById: (id) => elements.get(id) ?? new FakeElement(id),
    createElement: (tag) => Object.assign(new FakeElement(), { tagName: tag }),
    createElementNS: (_namespace, tag) => Object.assign(new FakeElement(), { tagName: tag })
  };
  const previous = { document: globalThis.document, window: globalThis.window, fetch: globalThis.fetch };
  globalThis.document = document;
  globalThis.window = { matchMedia: () => ({ matches: false, addEventListener() {} }) };
  globalThis.fetch = fetchImpl;
  testContext.after(() => {
    for (const key of Object.keys(previous)) {
      if (previous[key] === undefined) delete globalThis[key];
      else globalThis[key] = previous[key];
    }
  });
  const moduleUrl = new URL('../public/app.js', import.meta.url);
  moduleUrl.searchParams.set('test-run', String(++dashboardRunId));
  await import(moduleUrl.href);
  return elements;
}

test('dashboard announces incident loading while the request is pending', async (t) => {
  let finishRequest;
  const elements = await loadDashboard((url) => {
    if (url === '/api/auth/login') {
      return Promise.resolve({ ok: true, json: async () => ({ token: 'test-token', user: { username: 'analyst', role: 'analyst' } }) });
    }
    return new Promise((resolve) => { finishRequest = resolve; });
  }, t);
  elements.get('username-input').value = 'analyst';
  elements.get('password-input').value = 'example';

  const login = elements.get('login-form').dispatch('submit');
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(elements.get('incident-filter-summary').textContent, 'Loading incidents…');
  assert.equal(elements.get('refresh-btn').disabled, true);
  assert.equal(elements.get('incidents-list').attributes.get('aria-busy'), 'true');
  finishRequest({ ok: true, json: async () => ({ incidents: [] }) });
  await login;
  assert.equal(elements.get('refresh-btn').disabled, false);
  assert.equal(elements.get('incidents-list').attributes.get('aria-busy'), 'false');
});

test('dashboard restores refresh and shows a useful state after an incident load error', async (t) => {
  const elements = await loadDashboard(async (url) => url === '/api/auth/login'
    ? { ok: true, json: async () => ({ token: 'test-token', user: { username: 'analyst', role: 'analyst' } }) }
    : { ok: false, status: 503, json: async () => ({ error: 'Service unavailable' }) }, t);
  elements.get('username-input').value = 'analyst';
  elements.get('password-input').value = 'example';

  await elements.get('login-form').dispatch('submit');

  assert.equal(elements.get('refresh-btn').disabled, false);
  assert.equal(elements.get('incidents-list').attributes.get('aria-busy'), 'false');
  assert.match(elements.get('incident-filter-summary').textContent, /Unable to load incidents/);
  assert.match(elements.get('incidents-list').textContent, /Service unavailable/);
});

test('dashboard gives a clear empty state when no incidents are returned', async (t) => {
  const elements = await loadDashboard(async (url) => url === '/api/auth/login'
    ? { ok: true, json: async () => ({ token: 'test-token', user: { username: 'analyst', role: 'analyst' } }) }
    : { ok: true, json: async () => ({ incidents: [] }) }, t);
  elements.get('username-input').value = 'analyst';
  elements.get('password-input').value = 'example';

  await elements.get('login-form').dispatch('submit');

  assert.match(elements.get('incidents-list').textContent, /No incidents recorded yet/);
});

test('dashboard renders untrusted incident titles as text and does not use innerHTML', async (t) => {
  const title = '<img src=x onerror=alert(1)>';
  const elements = await loadDashboard(async (url) => url === '/api/auth/login'
    ? { ok: true, json: async () => ({ token: 'test-token', user: { username: 'analyst', role: 'analyst' } }) }
    : {
      ok: true,
      json: async () => ({ incidents: [{ id: 'inc-1', title, severity: 'high', riskScore: 70, status: 'open', eventIds: [] }] })
    }, t);
  elements.get('username-input').value = 'analyst';
  elements.get('password-input').value = 'example';

  await elements.get('login-form').dispatch('submit');

  assert.equal(elements.get('incidents-list').textContent.includes(title), true);
  const source = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');
  assert.equal(/\.innerHTML\s*=|\.insertAdjacentHTML\s*\(/.test(source), false);
});

test('dashboard falls back to the accessible 2D list when WebGL initialization fails', async (t) => {
  const elements = await loadDashboard(async (url) => url === '/api/auth/login'
    ? { ok: true, json: async () => ({ token: 'test-token', user: { username: 'analyst', role: 'analyst' } }) }
    : {
      ok: true,
      json: async () => ({ incidents: [{
        id: 'inc-1', title: 'Test incident', severity: 'high', riskScore: 85, status: 'open', eventIds: [],
        correlationKeys: { sourceIps: ['198.51.100.4'], actors: ['svc-app'], hosts: ['server-1'] }
      }] })
    }, t);
  elements.get('username-input').value = 'analyst';
  elements.get('password-input').value = 'example';
  await elements.get('login-form').dispatch('submit');

  assert.equal(elements.get('graph-3d-toggle').disabled, false);
  await elements.get('graph-3d-toggle').dispatch('click');

  assert.equal(elements.get('graph-2d-list').hidden, false);
  assert.equal(elements.get('graph-3d-viewport').hidden, true);
  assert.match(elements.get('graph-status').textContent, /3D is unavailable.*2D list/);
});

test('selecting an incident in the 2D graph list opens its investigation', async (t) => {
  const incident = {
    id: 'inc-list', title: 'Suspicious PowerShell', severity: 'high', riskScore: 81,
    status: 'open', assignedTo: null, eventIds: [], timeline: [], riskFactors: [],
    explanation: { analyticalSummary: 'Encoded command observed', provenanceMode: 'deterministic' },
    recommendations: [], analystNotes: []
  };
  const elements = await loadDashboard(async (url) => {
    if (url === '/api/auth/login') return { ok: true, json: async () => ({ token: 'test-token', user: { username: 'analyst', role: 'analyst' } }) };
    if (url === '/api/incidents/inc-list') return { ok: true, json: async () => ({ incident, evidence: [] }) };
    return { ok: true, json: async () => ({ incidents: [incident] }) };
  }, t);
  elements.get('username-input').value = 'analyst';
  elements.get('password-input').value = 'example';
  await elements.get('login-form').dispatch('submit');

  await elements.get('graph-2d-list').children[0].children[0].dispatch('click');
  await new Promise((resolve) => setImmediate(resolve));

  assert.match(elements.get('incident-detail').textContent, /Encoded command observed/);
});

test('the 2D graph fallback lists all incidents even when the 3D scene is capped', async (t) => {
  const incidents = Array.from({ length: 42 }, (_, index) => ({
    id: `inc-${index + 1}`, title: `Incident ${index + 1}`, severity: 'medium', riskScore: 100 - index,
    status: 'open', eventIds: [], correlationKeys: { hosts: [`host-${index + 1}`] }
  }));
  const elements = await loadDashboard(async (url) => url === '/api/auth/login'
    ? { ok: true, json: async () => ({ token: 'test-token', user: { username: 'analyst', role: 'analyst' } }) }
    : { ok: true, json: async () => ({ incidents }) }, t);
  elements.get('username-input').value = 'analyst';
  elements.get('password-input').value = 'example';
  await elements.get('login-form').dispatch('submit');

  assert.equal(elements.get('graph-2d-list').children.length, incidents.length);
});

test('dashboard primary action and severity badges meet WCAG AA text contrast', async () => {
  const css = await readFile(new URL('../public/styles.css', import.meta.url), 'utf8');
  const rootDeclarations = css.match(/:root\s*\{([^}]+)\}/)?.[1] ?? '';
  const tokens = Object.fromEntries([...rootDeclarations.matchAll(/--([\w-]+):\s*(#[\da-f]{6})/gi)].map((match) => [match[1], match[2]]));
  const normalize = (hex) => hex.length === 4 ? `#${[...hex.slice(1)].map((part) => part + part).join('')}` : hex;
  const luminance = (hex) => hex.match(/[\da-f]{2}/gi)
    .map((channel) => parseInt(channel, 16) / 255)
    .map((channel) => channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4)
    .reduce((sum, channel, index) => sum + channel * [0.2126, 0.7152, 0.0722][index], 0);
  const contrast = (foreground, background) => {
    const a = luminance(foreground), b = luminance(background);
    return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
  };
  const button = css.match(/button\s*\{([^}]+)\}/)?.[1] ?? '';
  const buttonBackground = button.match(/background:\s*var\(--([\w-]+)\)/)?.[1];
  const buttonForeground = normalize(button.match(/color:\s*(#[\da-f]{3}(?:[\da-f]{3})?)/i)?.[1] ?? '');
  assert.ok(contrast(buttonForeground, tokens[buttonBackground]) >= 4.5, 'primary button text must meet 4.5:1');

  for (const match of css.matchAll(/\.badge-(critical|high|medium|low)\s*\{([^}]+)\}/g)) {
    const [, severity, declarations] = match;
    const foreground = normalize(declarations.match(/color:\s*(#[\da-f]{3}(?:[\da-f]{3})?)/i)?.[1] ?? '');
    const backgroundToken = declarations.match(/background:\s*var\(--([\w-]+)\)/)?.[1];
    assert.ok(contrast(foreground, tokens[backgroundToken]) >= 4.5, `${severity} badge text must meet 4.5:1`);
  }
});


