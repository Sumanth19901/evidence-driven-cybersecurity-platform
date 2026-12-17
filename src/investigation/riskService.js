const SEVERITY_BASE = {
  low: 15,
  medium: 35,
  high: 60,
  critical: 80
};

const CRITICALITY_BONUS = {
  low: 0,
  medium: 5,
  high: 10,
  critical: 15
};

function severityToLevel(score) {
  if (score >= 85) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 35) return 'medium';
  return 'low';
}

export function assessIncidentRisk(events, evidenceList) {
  let maxBase = 10;
  let maxCriticality = 0;
  const distinctRuleIds = new Set();
  const distinctHosts = new Set();
  const distinctActors = new Set();

  for (const evt of events) {
    maxBase = Math.max(maxBase, SEVERITY_BASE[evt.severity] ?? 15);
    maxCriticality = Math.max(maxCriticality, CRITICALITY_BONUS[evt.assetCriticality] ?? 5);
    if (evt.host) distinctHosts.add(evt.host);
    if (evt.actor && evt.actor !== 'unknown') distinctActors.add(evt.actor);
  }

  for (const evd of evidenceList) {
    for (const finding of evd.findings ?? []) {
      maxBase = Math.max(maxBase, SEVERITY_BASE[finding.severity] ?? 15);
      distinctRuleIds.add(finding.ruleId);
    }
  }

  const volumeBonus = Math.min(10, Math.max(0, events.length - 1) * 2);
  const multiRuleBonus = Math.min(10, Math.max(0, distinctRuleIds.size - 1) * 5);
  const spreadBonus = distinctHosts.size > 1 || distinctActors.size > 1 ? 5 : 0;

  const riskScore = Math.min(100, maxBase + maxCriticality + volumeBonus + multiRuleBonus + spreadBonus);
  const severity = severityToLevel(riskScore);

  const factors = [
    { name: 'base_severity', points: maxBase, detail: 'Highest observed event or rule severity' },
    { name: 'asset_criticality', points: maxCriticality, detail: 'Highest impacted asset criticality' },
    { name: 'event_volume', points: volumeBonus, detail: `${events.length} correlated event(s)` },
    { name: 'rule_diversity', points: multiRuleBonus, detail: `${distinctRuleIds.size} distinct detection rule(s)` },
    { name: 'entity_spread', points: spreadBonus, detail: `${distinctHosts.size} host(s), ${distinctActors.size} actor(s)` }
  ];

  return {
    riskScore,
    severity,
    factors
  };
}

