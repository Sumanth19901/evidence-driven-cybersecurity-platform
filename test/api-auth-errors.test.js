import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createApp } from '../src/server.js';
import { createStore } from '../src/persistence/store.js';
import { loadConfig } from '../src/config/env.js';
import { createToken, verifyToken, hashPassword, verifyPassword } from '../src/auth/authService.js';

async function withTestServer(fn) {
  const passwords = {
    analyst: crypto.randomBytes(24).toString('base64url'),
    ingestor: crypto.randomBytes(24).toString('base64url')
  };
  const store = createStore({
    filePath: null,
    bootstrapUsers: [
      { username: 'analyst', role: 'analyst', password: passwords.analyst },
      { username: 'ingestor', role: 'ingestor', password: passwords.ingestor }
    ]
  });
  const { server, config } = createApp({
    configOverrides: { port: 0, host: '127.0.0.1', dataFile: null },
    store
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    await fn({ baseUrl, store, config, passwords });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test('CURRENT BEHAVIOUR: authService hashes passwords with scrypt and verifies HS256 JWT tokens with expiration', () => {
  const hash = hashPassword('Secret123!');
  assert.equal(verifyPassword('Secret123!', hash), true);
  assert.equal(verifyPassword('WrongPass', hash), false);

  const secret = 'unit-test-secret';
  const token = createToken({ id: 'u1', username: 'alice', role: 'analyst' }, secret, 60);
  const claims = verifyToken(token, secret);
  assert.equal(claims.username, 'alice');
  assert.equal(verifyToken(token, 'wrong-secret'), null);

  const expired = createToken({ id: 'u1', username: 'alice', role: 'analyst' }, secret, -10);
  assert.equal(verifyToken(expired, secret), null);
});

test('development uses a fresh signing secret and only configured bootstrap users can sign in', async () => {
  const defaultConfig = loadConfig({ dataFile: null });
  const secondConfig = loadConfig({ dataFile: null });
  assert.notEqual(defaultConfig.authSecret, secondConfig.authSecret);

  await withTestServer(async ({ baseUrl, passwords }) => {
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'analyst', password: passwords.analyst })
    });
    assert.equal(loginRes.status, 200);
    const body = await loginRes.json();
    assert.equal(body.user.role, 'analyst');
    assert.ok(body.token);
  });
});

test('API enforces authentication (401) and RBAC roles (403) across ingestor and analyst endpoints', async () => {
  await withTestServer(async ({ baseUrl, passwords }) => {
    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);

    const unauthIncidents = await fetch(`${baseUrl}/api/incidents`);
    assert.equal(unauthIncidents.status, 401);

    const ingestorLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'ingestor', password: passwords.ingestor })
    });
    const { token: ingestorToken } = await ingestorLogin.json();

    const ingestRes = await fetch(`${baseUrl}/api/events/ingest`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${ingestorToken}`
      },
      body: JSON.stringify({
        eventType: 'privilege_escalation',
        source: 'edr',
        timestamp: '2026-05-01T13:00:00Z',
        actor: 'svc-x'
      })
    });
    assert.equal(ingestRes.status, 201);
    const ingestBody = await ingestRes.json();
    assert.deepEqual(Object.keys(ingestBody).sort(), ['eventId', 'status']);
    assert.equal(ingestBody.status, 'ingested');
    assert.match(ingestBody.eventId, /^evt-/);

    const forbiddenIncidents = await fetch(`${baseUrl}/api/incidents`, {
      headers: { Authorization: `Bearer ${ingestorToken}` }
    });
    assert.equal(forbiddenIncidents.status, 403);
  });
});

test('error handling returns 400 on malformed JSON/status/null PATCH body and 404 on unknown API route', async () => {
  await withTestServer(async ({ baseUrl, passwords }) => {
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'analyst', password: passwords.analyst })
    });
    const { token } = await loginRes.json();
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`
    };

    const badJsonRes = await fetch(`${baseUrl}/api/events/ingest`, {
      method: 'POST',
      headers: authHeaders,
      body: '{invalid-json'
    });
    assert.equal(badJsonRes.status, 400);

    const notFoundRes = await fetch(`${baseUrl}/api/does-not-exist`, {
      headers: authHeaders
    });
    assert.equal(notFoundRes.status, 404);

    const ingestRes = await fetch(`${baseUrl}/api/events/ingest`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        eventType: 'privilege_escalation',
        source: 'edr',
        timestamp: '2026-05-01T13:00:00Z',
        actor: 'bob'
      })
    });
    const { incident } = await ingestRes.json();

    const badStatusRes = await fetch(`${baseUrl}/api/incidents/${incident.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ status: 'deleted' })
    });
    assert.equal(badStatusRes.status, 400);

    const nullPatchRes = await fetch(`${baseUrl}/api/incidents/${incident.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: 'null'
    });
    assert.equal(nullPatchRes.status, 400);
    const errBody = await nullPatchRes.json();
    assert.equal(errBody.error, 'Request body must be a JSON object');
  });
});

