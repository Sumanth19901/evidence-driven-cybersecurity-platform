import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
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

async function loadDashboard(fetchImpl) {
  const ids = [
    'login-form', 'session-info', 'user-badge', 'logout-btn', 'ingest-form', 'ingest-status',
    'refresh-btn', 'incidents-list', 'incident-detail', 'incident-search',
    'incident-severity-filter', 'incident-status-filter', 'clear-incident-filters',
    'incident-filter-summary', 'globe-data-layer', 'globe-empty', 'globe-data-summary',
    'motion-toggle', 'investigation', 'username-input', 'password-input'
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
  const context = {
    document,
    window: { matchMedia: () => ({ matches: false, addEventListener() {} }) },
    fetch: fetchImpl,
    URL,
    console
  };
  const source = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');
  vm.runInNewContext(source, context, { filename: 'public/app.js' });
  return elements;
}

test('dashboard announces incident loading while the request is pending', async () => {
  let finishRequest;
  const elements = await loadDashboard((url) => {
    if (url === '/api/auth/login') {
      return Promise.resolve({ ok: true, json: async () => ({ token: 'test-token', user: { username: 'analyst', role: 'analyst' } }) });
    }
    return new Promise((resolve) => { finishRequest = resolve; });
  });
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

test('dashboard restores refresh and shows a useful state after an incident load error', async () => {
  const elements = await loadDashboard(async (url) => url === '/api/auth/login'
    ? { ok: true, json: async () => ({ token: 'test-token', user: { username: 'analyst', role: 'analyst' } }) }
    : { ok: false, status: 503, json: async () => ({ error: 'Service unavailable' }) });
  elements.get('username-input').value = 'analyst';
  elements.get('password-input').value = 'example';

  await elements.get('login-form').dispatch('submit');

  assert.equal(elements.get('refresh-btn').disabled, false);
  assert.equal(elements.get('incidents-list').attributes.get('aria-busy'), 'false');
  assert.match(elements.get('incident-filter-summary').textContent, /Unable to load incidents/);
  assert.match(elements.get('incidents-list').textContent, /Service unavailable/);
});

test('dashboard gives a clear empty state when no incidents are returned', async () => {
  const elements = await loadDashboard(async (url) => url === '/api/auth/login'
    ? { ok: true, json: async () => ({ token: 'test-token', user: { username: 'analyst', role: 'analyst' } }) }
    : { ok: true, json: async () => ({ incidents: [] }) });
  elements.get('username-input').value = 'analyst';
  elements.get('password-input').value = 'example';

  await elements.get('login-form').dispatch('submit');

  assert.match(elements.get('incidents-list').textContent, /No incidents recorded yet/);
});

test('dashboard renders untrusted incident titles as text and does not use innerHTML', async () => {
  const title = '<img src=x onerror=alert(1)>';
  const elements = await loadDashboard(async (url) => url === '/api/auth/login'
    ? { ok: true, json: async () => ({ token: 'test-token', user: { username: 'analyst', role: 'analyst' } }) }
    : {
      ok: true,
      json: async () => ({ incidents: [{ id: 'inc-1', title, severity: 'high', riskScore: 70, status: 'open', eventIds: [] }] })
    });
  elements.get('username-input').value = 'analyst';
  elements.get('password-input').value = 'example';

  await elements.get('login-form').dispatch('submit');

  assert.equal(elements.get('incidents-list').textContent.includes(title), true);
  const source = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');
  assert.equal(/\.innerHTML\s*=|\.insertAdjacentHTML\s*\(/.test(source), false);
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


