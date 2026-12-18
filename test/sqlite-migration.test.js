import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createStore } from '../src/persistence/store.js';
import { validateAndNormalizeEvent } from '../src/ingestion/eventValidator.js';

test('createStore migrates the legacy JSON collections into SQLite without changing the source file', () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sqlite-migration-'));
  const legacyJsonPath = path.join(tempDir, 'platform-store.json');
  const databasePath = path.join(tempDir, 'platform-store.sqlite');
  const event = {
    id: 'evt-migration-1',
    ...validateAndNormalizeEvent({
      eventType: 'auth_failure',
      source: 'idp',
      timestamp: '2026-05-01T12:00:00Z',
      actor: 'analyst-test'
    }),
    ingestedAt: '2026-05-01T12:00:01.000Z',
    ingestedBy: 'migration-test'
  };
  const incident = {
    id: 'inc-migration-1',
    status: 'open',
    severity: 'high',
    riskScore: 80,
    firstSeenAt: event.timestamp,
    eventIds: [event.id]
  };
  const legacyData = {
    events: [event],
    incidents: [incident],
    evidence: [{ id: 'evd-migration-1', incidentId: incident.id, eventId: event.id }],
    auditLogs: [{ id: 'aud-migration-1', action: 'event.ingested', actor: 'migration-test' }],
    users: [{ id: 'usr-migration-1', username: 'analyst-test', role: 'analyst', passwordHash: 'test-hash' }]
  };
  const legacyContents = JSON.stringify(legacyData);
  fs.writeFileSync(legacyJsonPath, legacyContents, 'utf8');
  let store;
  let reopenedStore;

  try {
    store = createStore({ databasePath, legacyJsonPath });
    assert.deepEqual(store.listEvents(), [event]);
    assert.deepEqual(store.listIncidents(), [incident]);
    assert.deepEqual(store.listEvidenceByIncident(incident.id), legacyData.evidence);
    assert.deepEqual(store.listAuditLogs(), legacyData.auditLogs);
    assert.deepEqual(store.getUserByUsername('analyst-test'), legacyData.users[0]);
    store.close();
    store = null;

    reopenedStore = createStore({ databasePath, legacyJsonPath });
    assert.equal(reopenedStore.listEvents().length, 1);
    assert.equal(reopenedStore.listIncidents().length, 1);
    reopenedStore.close();
    reopenedStore = null;
    assert.equal(fs.readFileSync(legacyJsonPath, 'utf8'), legacyContents);
  } finally {
    store?.close();
    reopenedStore?.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('createStore treats a blank legacy JSON file as an empty store and seeds the configured first user', () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sqlite-blank-migration-'));
  const legacyJsonPath = path.join(tempDir, 'platform-store.json');
  const databasePath = path.join(tempDir, 'platform-store.sqlite');
  const legacyContents = ' \r\n ';
  fs.writeFileSync(legacyJsonPath, legacyContents, 'utf8');
  let store;

  try {
    store = createStore({
      databasePath,
      legacyJsonPath,
      bootstrapUsers: [{ username: 'admin-test', role: 'admin', password: crypto.randomBytes(24).toString('base64url') }]
    });
    assert.equal(store.listEvents().length, 0);
    assert.equal(store.getUserByUsername('admin-test').role, 'admin');
    assert.equal(fs.readFileSync(legacyJsonPath, 'utf8'), legacyContents);
  } finally {
    store?.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

