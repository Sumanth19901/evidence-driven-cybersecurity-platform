import test from 'node:test';
import assert from 'node:assert/strict';
import { createStore } from '../src/persistence/store.js';
import { loadConfig } from '../src/config/env.js';
import { processSecurityEvent } from '../src/investigation/investigationPipeline.js';
import { handleUpdateIncident } from '../src/api/routes/incidentRoutes.js';

function storeThatFailsAt(store, methodName) {
  return new Proxy(store, {
    get(target, property) {
      if (property === methodName) {
        return () => {
          throw new Error(`simulated ${methodName} failure`);
        };
      }
      const value = Reflect.get(target, property, target);
      return typeof value === 'function' ? value.bind(target) : value;
    }
  });
}

test('event ingestion rolls back the event and audit row when incident persistence fails', () => {
  const store = createStore({ databasePath: ':memory:' });
  const failingStore = storeThatFailsAt(store, 'saveIncident');
  const config = loadConfig({ dataFile: null });

  try {
    assert.throws(
      () =>
        processSecurityEvent(
          {
            eventType: 'privilege_escalation',
            source: 'edr',
            timestamp: '2026-05-01T12:00:00Z',
            actor: 'transaction-test'
          },
          failingStore,
          config
        ),
      /simulated saveIncident failure/
    );
    assert.deepEqual(store.listEvents(), []);
    assert.deepEqual(store.listAuditLogs(), []);
    assert.deepEqual(store.listIncidents(), []);
  } finally {
    store.close();
  }
});

test('incident review rolls back its update when its audit log write fails', () => {
  const store = createStore({ databasePath: ':memory:' });
  const incident = {
    id: 'inc-transaction-test',
    status: 'open',
    severity: 'high',
    riskScore: 75,
    firstSeenAt: '2026-05-01T12:00:00Z',
    analystNotes: []
  };
  store.saveIncident(incident);

  try {
    assert.throws(
      () =>
        handleUpdateIncident(
          incident.id,
          { status: 'contained' },
          storeThatFailsAt(store, 'addAuditLog'),
          { username: 'analyst-test' }
        ),
      /simulated addAuditLog failure/
    );
    assert.equal(store.getIncidentById(incident.id).status, 'open');
    assert.deepEqual(store.listAuditLogs(), []);
  } finally {
    store.close();
  }
});

