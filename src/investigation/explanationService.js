export function generateExplanation(incident, events, evidenceList, risk) {
  const verifiedEvidence = [];
  const rulesSeen = new Set();

  for (const evd of evidenceList) {
    for (const finding of evd.findings ?? []) {
      rulesSeen.add(`${finding.ruleId} (${finding.ruleName})`);
    }
    verifiedEvidence.push({
      evidenceId: evd.id,
      eventId: evd.eventId,
      payloadHash: evd.payloadHash,
      timestamp: evd.timestamp,
      eventType: evd.observedAttributes.eventType,
      actor: evd.observedAttributes.actor,
      sourceIp: evd.observedAttributes.sourceIp,
      host: evd.observedAttributes.host,
      targetResource: evd.observedAttributes.targetResource,
      matchedRules: (evd.findings ?? []).map((f) => ({
        ruleId: f.ruleId,
        ruleName: f.ruleName,
        summary: f.summary
      }))
    });
  }

  const actors = incident.correlationKeys?.actors ?? [];
  const sourceIps = incident.correlationKeys?.sourceIps ?? [];
  const hosts = incident.correlationKeys?.hosts ?? [];

  const summaryParts = [
    `Incident ${incident.id} encompasses ${events.length} correlated security event(s) between ${incident.firstSeenAt} and ${incident.lastSeenAt}.`,
    rulesSeen.size > 0
      ? `Triggered rules: ${Array.from(rulesSeen).join(', ')}.`
      : 'Flagged due to high/critical incoming event severity without a specialized correlation rule.',
    actors.length > 0 ? `Observed actor(s): ${actors.join(', ')}.` : null,
    sourceIps.length > 0 ? `Observed source IP(s): ${sourceIps.join(', ')}.` : null,
    hosts.length > 0 ? `Affected host(s): ${hosts.join(', ')}.` : null,
    `Calculated risk score is ${risk.riskScore}/100 (${risk.severity}).`
  ].filter(Boolean);

  return {
    provenanceMode: 'deterministic-evidence-grounded',
    verifiedEvidence,
    analyticalSummary: summaryParts.join(' ')
  };
}

