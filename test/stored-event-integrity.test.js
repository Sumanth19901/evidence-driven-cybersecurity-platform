import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createStore } from '../src/persistence/store.js';
import { ingestEvent } from '../src/ingestion/ingestionService.js';

function assertStoredReadFails(databasePath, pattern) {
  const store = createStore({ databasePath });
  try {
    assert.throws(() => store.listEvents(), pattern);
  } finally {
    store.close();
  }
}

test('createStore verifies persisted event hashes when reading and detects modified stored events', () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'event-integrity-'));
  const databasePath = path.join(tempDir, 'store.sqlite');
  let store;
  let reopenedStore;

  try {
    store = createStore({ databasePath });
    const ingested = ingestEvent(
      {
        eventType: 'auth_failure',
        source: 'idp',
        timestamp: '2026-05-01T12:00:00Z',
        actor: 'alice'
      },
      store
    );
    store.close();
    store = null;

    reopenedStore = createStore({ databasePath });
    assert.equal(reopenedStore.getEventById(ingested.event.id).payloadHash, ingested.event.payloadHash);
    reopenedStore.close();
    reopenedStore = null;

    const database = new DatabaseSync(databasePath);
    const persisted = JSON.parse(
      database.prepare('SELECT payload FROM events WHERE id = ?').get(ingested.event.id).payload
    );
    const alteredPayload = { ...persisted, actor: 'tampered-actor' };
    database.prepare('UPDATE events SET payload = ? WHERE id = ?').run(
      JSON.stringify(alteredPayload),
      ingested.event.id
    );
    database.close();

    assertStoredReadFails(databasePath, /stored event payload hash verification failed/i);

    const reopenedDatabase = new DatabaseSync(databasePath);
    const alteredFingerprint = { ...persisted, fingerprint: 'f'.repeat(64) };
    reopenedDatabase.prepare('UPDATE events SET payload = ? WHERE id = ?').run(
      JSON.stringify(alteredFingerprint),
      ingested.event.id
    );
    reopenedDatabase.close();

    assertStoredReadFails(databasePath, /stored event fingerprint verification failed/i);
  } finally {
    store?.close();
    reopenedStore?.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

