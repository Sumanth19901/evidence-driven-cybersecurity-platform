const CATEGORY_PLAYBOOKS = {
  brute_force_auth: (evidenceIds, keys) => ({
    priority: 'high',
    action: 'Block or rate-limit offending source IP and enforce MFA reset for targeted account',
    target: keys.sourceIps?.join(', ') || keys.actors?.join(', ') || 'authentication perimeter',
    rationale: 'Multiple failed authentication events detected within correlation window',
    evidenceIds
  }),
  privilege_escalation: (evidenceIds, keys) => ({
    priority: 'critical',
    action: 'Revoke elevated permissions, rotate session credentials, and audit IAM/sudo changes',
    target: keys.actors?.join(', ') || keys.hosts?.join(', ') || 'identity provider',
    rationale: 'Unauthorized or high-risk privilege escalation activity observed',
    evidenceIds
  }),
  suspicious_exfiltration: (evidenceIds, keys) => ({
    priority: 'critical',
    action: 'Isolate affected host egress, inspect destination endpoints, and preserve network logs',
    target: keys.hosts?.join(', ') || keys.sourceIps?.join(', ') || 'egress gateway',
    rationale: 'Anomalous outbound data volume or explicit exfiltration event recorded',
    evidenceIds
  }),
  malware_or_c2: (evidenceIds, keys) => ({
    priority: 'critical',
    action: 'Quarantine host, capture volatile memory/process tree, and block C2 indicators',
    target: keys.hosts?.join(', ') || 'endpoint host',
    rationale: 'Malicious command-line or C2 execution pattern matched',
    evidenceIds
  }),
  anomalous_access: (evidenceIds, keys) => ({
    priority: 'medium',
    action: 'Verify business justification with resource owner and review access control policies',
    target: keys.actors?.join(', ') || 'critical resource',
    rationale: 'Suspicious or denied access attempt against a critical asset',
    evidenceIds
  })
};

export function generateRecommendations(incident, evidenceList, risk) {
  const categoryEvidenceMap = new Map();

  for (const evd of evidenceList) {
    for (const finding of evd.findings ?? []) {
      const list = categoryEvidenceMap.get(finding.category) ?? [];
      list.push(evd.id);
      categoryEvidenceMap.set(finding.category, list);
    }
  }

  const recommendations = [];
  for (const [category, evdIds] of categoryEvidenceMap.entries()) {
    const builder = CATEGORY_PLAYBOOKS[category];
    if (builder) {
      recommendations.push(builder(Array.from(new Set(evdIds)), incident.correlationKeys ?? {}));
    }
  }

  if (recommendations.length === 0) {
    recommendations.push({
      priority: risk.severity === 'critical' ? 'high' : 'medium',
      action: 'Review raw correlated events and confirm whether activity matches authorized maintenance',
      target: incident.correlationKeys?.hosts?.join(', ') || 'correlated entities',
      rationale: 'High-severity event flagged without a specialized category playbook',
      evidenceIds: evidenceList.map((e) => e.id)
    });
  }

  return recommendations;
}

