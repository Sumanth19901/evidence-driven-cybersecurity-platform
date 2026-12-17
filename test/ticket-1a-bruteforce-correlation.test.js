import test from 'node:test';
import assert from 'node:assert/strict';
import { createStore } from '../src/persistence/store.js';
import { loadConfig } from '../src/config/env.js';
import { processSecurityEvent } from '../src/investigation/investigationPipeline.js';

test('TICKET-1A: RULE-001 brute-force incident retroactively links all 5 matching auth failures into evidence, timeline, and explanation', () => {
  const store = createStore({ filePath: null });
  const config = loadConfig({ dataFile: null });

  const ingestedIds = [];
  let finalResult = null;

  for (let i = 1; i <= 5; i += 1) {
    finalResult = processSecurityEvent(
      {
        eventType: 'auth_failure',
        source: 'vpn',
        timestamp: `2026-05-01T10:0${i}:00Z`,
        actor: 'alice',
        sourceIp: '198.51.100.99',
        host: `vpn-gw-${i === 1 ? '01' : '02'}`,
        outcome: 'failure',
        severity: 'low'
      },
      store,
      config
    );
    ingestedIds.push(finalResult.event.id);
  }

  assert.ok(finalResult.incident, 'Expected 5th auth failure to create an incident');
  assert.equal(finalResult.findings[0].ruleId, 'RULE-001');
  assert.deepEqual(finalResult.findings[0].matchedFields.relatedEventIds, ingestedIds);

  // All 5 correlated auth failures must be present in incident, evidence, timeline, and explanation
  assert.equal(finalResult.incident.eventIds.length, 5);
  for (const id of ingestedIds) {
    assert.ok(finalResult.incident.eventIds.includes(id), `Missing event ${id} from incident.eventIds`);
  }

  const evidence = store.listEvidenceByIncident(finalResult.incident.id);
  assert.equal(evidence.length, 5);
  assert.equal(finalResult.incident.timeline.length, 5);
  assert.equal(finalResult.incident.timeline[0].timestamp, '2026-05-01T10:01:00.000Z');
  assert.equal(finalResult.incident.timeline[4].timestamp, '2026-05-01T10:05:00.000Z');
  assert.equal(finalResult.incident.firstSeenAt, '2026-05-01T10:01:00.000Z');
  assert.equal(finalResult.incident.lastSeenAt, '2026-05-01T10:05:00.000Z');
  assert.equal(finalResult.incident.explanation.verifiedEvidence.length, 5);
});

