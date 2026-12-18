import test from 'node:test';
import assert from 'node:assert/strict';
import { createStore } from '../src/persistence/store.js';
import { ingestEvent } from '../src/ingestion/ingestionService.js';
import { handleListEvents } from '../src/api/routes/eventRoutes.js';
import { handleListIncidents } from '../src/api/routes/incidentRoutes.js';

test('event listing supports filtered pages while preserving the original no-pagination response', () => {
  const store = createStore({ databasePath: ':memory:' });
  try {
    for (const [minute, severity, eventType] of [
      ['01', 'low', 'auth_failure'],
      ['02', 'high', 'auth_failure'],
      ['03', 'high', 'network_flow']
    ]) {
      ingestEvent(
        {
          eventType,
          source: 'pagination-test',
          timestamp: `2026-05-01T12:${minute}:00Z`,
          severity
        },
        store
      );
    }

    const legacyResponse = handleListEvents({}, store);
    assert.deepEqual(Object.keys(legacyResponse.body), ['events']);
    assert.equal(legacyResponse.body.events.length, 3);

    const page = handleListEvents({ eventType: 'auth_failure', severity: 'high', page: '1', pageSize: '1' }, store);
    assert.equal(page.statusCode, 200);
    assert.equal(page.body.events.length, 1);
    assert.equal(page.body.events[0].timestamp, '2026-05-01T12:02:00.000Z');
    assert.deepEqual(page.body.pagination, { page: 1, pageSize: 1, total: 1, totalPages: 1 });
  } finally {
    store.close();
  }
});

test('incident listing supports risk-ranked pages and rejects invalid pagination values', () => {
  const store = createStore({ databasePath: ':memory:' });
  try {
    for (const [id, status, riskScore] of [
      ['inc-low', 'open', 10],
      ['inc-high', 'open', 90],
      ['inc-mid', 'investigating', 50]
    ]) {
      store.saveIncident({
        id,
        status,
        severity: 'high',
        riskScore,
        firstSeenAt: `2026-05-01T12:${String(riskScore).padStart(2, '0')}:00Z`
      });
    }

    const page = handleListIncidents({ status: 'open', page: '2', pageSize: '1' }, store);
    assert.equal(page.statusCode, 200);
    assert.deepEqual(page.body.incidents.map((incident) => incident.id), ['inc-low']);
    assert.deepEqual(page.body.pagination, { page: 2, pageSize: 1, total: 2, totalPages: 2 });
    assert.equal(handleListIncidents({ page: '0' }, store).statusCode, 400);
    assert.equal(handleListIncidents({ pageSize: '101' }, store).statusCode, 400);
  } finally {
    store.close();
  }
});

