const SUSPICIOUS_COMMAND_PATTERNS = [
  /\bpowershell(?:\.exe)?\s+-(?:e|enc|encodedcommand)\b/i,
  /mimikatz/i,
  /curl\s+.*\|\s*(sh|bash)/i,
  /\bnc\s+-e\b/i,
  /certutil\s+-urlcache/i
];

const BRUTE_FORCE_WINDOW_MS = 15 * 60 * 1000;
const BRUTE_FORCE_THRESHOLD = 5;
const EXFIL_BYTES_THRESHOLD = 10 * 1024 * 1024;

export function analyzeEvent(event, store) {
  const findings = [];
  const eventTime = new Date(event.timestamp).getTime();

  // RULE-001: Brute-force authentication attempts
  if (
    (event.eventType === 'auth_failure' ||
      (event.eventType.includes('auth') && (event.outcome === 'failure' || event.outcome === 'denied')))
  ) {
    const recentFailures = store.listEvents().filter((prev) => {
      const outcomeIndicatesFailure = prev.outcome === 'failure' || prev.outcome === 'denied';
      const typeIndicatesFailure = prev.eventType === 'auth_failure' && prev.outcome === 'unknown';
      if (!outcomeIndicatesFailure && !typeIndicatesFailure) return false;
      if (!prev.eventType.includes('auth')) return false;
      const diff = Math.abs(eventTime - new Date(prev.timestamp).getTime());
      if (diff > BRUTE_FORCE_WINDOW_MS) return false;
      return (
        (event.sourceIp && prev.sourceIp === event.sourceIp) ||
        (event.actor !== 'unknown' && prev.actor === event.actor)
      );
    });

    if (recentFailures.length >= BRUTE_FORCE_THRESHOLD) {
      findings.push({
        ruleId: 'RULE-001',
        ruleName: 'Brute-Force Authentication Burst',
        category: 'brute_force_auth',
        confidence: 0.9,
        severity: 'high',
        summary: `Observed ${recentFailures.length} failed authentication events within 15 minutes`,
        matchedFields: {
          failureCount: recentFailures.length,
          sourceIp: event.sourceIp,
          actor: event.actor,
          relatedEventIds: recentFailures.map((prev) => prev.id)
        }
      });
    }
  }

  // RULE-002: Privilege escalation
  if (
    event.eventType === 'privilege_escalation' ||
    event.eventType === 'role_grant' ||
    event.action === 'sudo_escalation'
  ) {
    findings.push({
      ruleId: 'RULE-002',
      ruleName: 'Privilege Escalation Activity',
      category: 'privilege_escalation',
      confidence: 0.85,
      severity: event.assetCriticality === 'critical' ? 'critical' : 'high',
      summary: `Privilege escalation action (${event.action}) targeting ${event.targetResource ?? event.host ?? 'system'}`,
      matchedFields: {
        actor: event.actor,
        action: event.action,
        targetResource: event.targetResource
      }
    });
  }

  // RULE-003: Suspicious data exfiltration
  if (event.bytesOut >= EXFIL_BYTES_THRESHOLD || event.eventType === 'data_exfiltration') {
    findings.push({
      ruleId: 'RULE-003',
      ruleName: 'Suspicious Outbound Data Transfer',
      category: 'suspicious_exfiltration',
      confidence: 0.8,
      severity: event.bytesOut >= 50 * 1024 * 1024 ? 'critical' : 'high',
      summary: `Large outbound transfer (${event.bytesOut} bytes) from ${event.host ?? event.sourceIp ?? 'unknown source'}`,
      matchedFields: {
        bytesOut: event.bytesOut,
        sourceIp: event.sourceIp,
        targetResource: event.targetResource
      }
    });
  }

  // RULE-004: Malicious command or C2 execution
  if (event.commandLine) {
    const matchedPattern = SUSPICIOUS_COMMAND_PATTERNS.find((re) => re.test(event.commandLine));
    if (matchedPattern) {
      findings.push({
        ruleId: 'RULE-004',
        ruleName: 'Suspicious Command Execution',
        category: 'malware_or_c2',
        confidence: 0.95,
        severity: 'critical',
        summary: `Suspicious command signature matched on host ${event.host ?? 'unknown'}`,
        matchedFields: {
          host: event.host,
          actor: event.actor,
          pattern: matchedPattern.source
        }
      });
    }
  }

  // RULE-005: Critical asset denied or high-severity access
  if (
    event.assetCriticality === 'critical' &&
    (event.outcome === 'denied' || event.severity === 'high' || event.severity === 'critical')
  ) {
    findings.push({
      ruleId: 'RULE-005',
      ruleName: 'Critical Asset Suspicious Access',
      category: 'anomalous_access',
      confidence: 0.75,
      severity: event.severity === 'critical' ? 'critical' : 'medium',
      summary: `Suspicious access (${event.outcome}) on critical resource ${event.targetResource ?? event.host ?? 'unknown'}`,
      matchedFields: {
        assetCriticality: event.assetCriticality,
        outcome: event.outcome,
        targetResource: event.targetResource
      }
    });
  }

  return findings;
}

