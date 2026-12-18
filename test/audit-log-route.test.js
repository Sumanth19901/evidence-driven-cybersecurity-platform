import test from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/server.js';
import { createStore } from '../src/persistence/store.js';
import { createToken } from '../src/auth/authService.js';

test('GET /api/audit-logs is admin-only and returns recorded audit entries', async () => {
  const store = createStore({ databasePath: ':memory:' });
  store.addAuditLog({
    id: 'aud-route-1',
    timestamp: '2026-05-01T12:00:00Z',
    action: 'event.ingested',
    actor: 'ingestor-test',
    targetId: 'evt-route-1',
    details: { eventType: 'auth_failure' }
  });
  const { server, config } = createApp({
    configOverrides: { port: 0, host: '127.0.0.1', dataFile: null },
    store
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const tokenFor = (role) => createToken({ id: `${role}-id`, username: `${role}-test`, role }, config.authSecret);

  try {
    const adminResponse = await fetch(`${baseUrl}/api/audit-logs`, {
      headers: { Authorization: `Bearer ${tokenFor('admin')}` }
    });
    assert.equal(adminResponse.status, 200);
    assert.deepEqual(await adminResponse.json(), { auditLogs: store.listAuditLogs() });

    for (const role of ['analyst', 'ingestor']) {
      const response = await fetch(`${baseUrl}/api/audit-logs`, {
        headers: { Authorization: `Bearer ${tokenFor(role)}` }
      });
      assert.equal(response.status, 403);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
    store.close();
  }
});

