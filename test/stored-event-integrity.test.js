import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createStore } from '../src/persistence/store.js';
import { ingestEvent } from '../src/ingestion/ingestionService.js';

test('createStore verifies persisted event payload hashes and rejects modified stored events', () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'event-integrity-'));
  const filePath = path.join(tempDir, 'store.json');

  try {
    const store = createStore({ filePath });
    const ingested = ingestEvent(
      {
        eventType: 'auth_failure',
        source: 'idp',
        timestamp: '2026-05-01T12:00:00Z',
        actor: 'alice'
      },
      store
    );

    const reopenedStore = createStore({ filePath });
    assert.equal(reopenedStore.getEventById(ingested.event.id).payloadHash, ingested.event.payloadHash);

    const persisted = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    const alteredPayload = structuredClone(persisted);
    alteredPayload.events[0].actor = 'tampered-actor';
    fs.writeFileSync(filePath, JSON.stringify(alteredPayload), 'utf8');

    assert.throws(() => createStore({ filePath }), /stored event payload hash verification failed/i);

    const alteredFingerprint = structuredClone(persisted);
    alteredFingerprint.events[0].fingerprint = 'f'.repeat(64);
    fs.writeFileSync(filePath, JSON.stringify(alteredFingerprint), 'utf8');

    assert.throws(() => createStore({ filePath }), /stored event fingerprint verification failed/i);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

