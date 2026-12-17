import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { validateAndNormalizeEvent, ValidationError } from '../src/ingestion/eventValidator.js';
import { createStore } from '../src/persistence/store.js';
import { createApp } from '../src/server.js';
import { createRouter } from '../src/api/router.js';

async function withServer(fn) {
  const password = crypto.randomBytes(24).toString('base64url');
  const store = createStore({
    filePath: null,
    bootstrapUsers: [{ username: 'analyst', role: 'analyst', password }]
  });
  const { server } = createApp({
    configOverrides: { port: 0, host: '127.0.0.1', dataFile: null },
    store
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    await fn({ baseUrl, store, password });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test('TICKET-1B: validateAndNormalizeEvent rejects invalid severity, assetCriticality, outcome, and negative bytesOut', () => {
  assert.throws(
    () =>
      validateAndNormalizeEvent({
        eventType: 'network_flow',
        source: 'netflow',
        timestamp: '2026-05-01T10:00:00Z',
        severity: 'urgent'
      }),
    (err) => err instanceof ValidationError && err.statusCode === 400
  );

  assert.throws(
    () =>
      validateAndNormalizeEvent({
        eventType: 'network_flow',
        source: 'netflow',
        timestamp: '2026-05-01T10:00:00Z',
        assetCriticality: 'tier0'
      }),
    ValidationError
  );

  assert.throws(
    () =>
      validateAndNormalizeEvent({
        eventType: 'network_flow',
        source: 'netflow',
        timestamp: '2026-05-01T10:00:00Z',
        outcome: 'blocked'
      }),
    ValidationError
  );

  assert.throws(
    () =>
      validateAndNormalizeEvent({
        eventType: 'network_flow',
        source: 'netflow',
        timestamp: '2026-05-01T10:00:00Z',
        bytesOut: -500
      }),
    ValidationError
  );
});

test('TICKET-1B: PATCH /api/incidents/:id returns 400 on null/array body or oversized note and masks 500 internal error details', async () => {
  await withServer(async ({ baseUrl, password }) => {
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'analyst', password })
    });
    const { token } = await loginRes.json();
    const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` };

    const ingestRes = await fetch(`${baseUrl}/api/events/ingest`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        eventType: 'privilege_escalation',
        source: 'edr',
        timestamp: '2026-05-01T10:00:00Z',
        actor: 'bob'
      })
    });
    const { incident } = await ingestRes.json();

    const nullRes = await fetch(`${baseUrl}/api/incidents/${incident.id}`, {
      method: 'PATCH',
      headers,
      body: 'null'
    });
    assert.equal(nullRes.status, 400);

    const arrayRes = await fetch(`${baseUrl}/api/incidents/${incident.id}`, {
      method: 'PATCH',
      headers,
      body: '[]'
    });
    assert.equal(arrayRes.status, 400);

    const longNoteRes = await fetch(`${baseUrl}/api/incidents/${incident.id}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ note: 'a'.repeat(2001) })
    });
    assert.equal(longNoteRes.status, 400);
  });

  // Verify 500 error masking when an unexpected internal error occurs
  const throwingStore = {
    getSnapshot() {
      throw new Error('sensitive-internal-db-path-leak');
    }
  };
  const router = createRouter({
    store: throwingStore,
    config: { authSecret: 's', maxBodyBytes: 1024 },
    publicDir: '.'
  });
  let status = 0;
  let bodyText = '';
  await router(
    { url: '/api/health', method: 'GET', headers: { host: 'localhost' } },
    {
      writeHead(code) {
        status = code;
      },
      end(chunk) {
        bodyText = chunk;
      }
    }
  );
  assert.equal(status, 500);
  const parsed = JSON.parse(bodyText);
  assert.equal(parsed.error, 'Internal server error');
});

