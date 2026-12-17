import crypto from 'node:crypto';

export function collectEvidence(incidentId, event, findings, store) {
  const existing = store
    .listEvidenceByIncident(incidentId)
    .find((item) => item.eventId === event.id);

  if (existing) {
    return existing;
  }

  const evidenceRecord = {
    id: `evd-${crypto.randomUUID()}`,
    incidentId,
    eventId: event.id,
    payloadHash: event.payloadHash,
    timestamp: event.timestamp,
    collectedAt: new Date().toISOString(),
    observedAttributes: {
      eventType: event.eventType,
      source: event.source,
      actor: event.actor,
      sourceIp: event.sourceIp,
      host: event.host,
      targetResource: event.targetResource,
      outcome: event.outcome,
      bytesOut: event.bytesOut
    },
    findings: findings.map((f) => ({
      ruleId: f.ruleId,
      ruleName: f.ruleName,
      category: f.category,
      severity: f.severity,
      confidence: f.confidence,
      summary: f.summary
    }))
  };

  return store.addEvidence(evidenceRecord);
}

