export function buildTimeline(events, evidenceList) {
  const evidenceByEventId = new Map(evidenceList.map((item) => [item.eventId, item]));

  return [...events]
    .sort((a, b) => {
      const timeDiff = new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
      if (timeDiff !== 0) return timeDiff;
      return String(a.id).localeCompare(String(b.id));
    })
    .map((evt) => {
      const evidence = evidenceByEventId.get(evt.id);
      return {
        timestamp: evt.timestamp,
        eventId: evt.id,
        evidenceId: evidence?.id ?? null,
        payloadHash: evt.payloadHash,
        eventType: evt.eventType,
        actor: evt.actor,
        sourceIp: evt.sourceIp,
        host: evt.host,
        targetResource: evt.targetResource,
        outcome: evt.outcome,
        ruleHits: (evidence?.findings ?? []).map((f) => `${f.ruleId}: ${f.ruleName}`)
      };
    });
}

