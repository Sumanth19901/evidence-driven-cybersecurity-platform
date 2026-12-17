import crypto from 'node:crypto';

const ACTIVE_STATUSES = new Set(['open', 'investigating']);

function sharesCorrelationEntity(incident, event) {
  const keys = incident.correlationKeys ?? {};
  if (event.sourceIp && keys.sourceIps?.includes(event.sourceIp)) return true;
  if (event.actor && event.actor !== 'unknown' && keys.actors?.includes(event.actor)) return true;
  if (event.host && keys.hosts?.includes(event.host)) return true;
  return false;
}

export function correlateEvent(event, findings, store, windowMs = 30 * 60 * 1000) {
  const eventTime = new Date(event.timestamp).getTime();
  const existingIncidents = store.listIncidents();

  const matchingIncident = existingIncidents.find((inc) => {
    if (!ACTIVE_STATUSES.has(inc.status)) return false;
    const lastSeenTime = new Date(inc.lastSeenAt).getTime();
    if (Math.abs(eventTime - lastSeenTime) > windowMs) return false;
    return sharesCorrelationEntity(inc, event);
  });

  if (matchingIncident) {
    const updatedKeys = {
      sourceIps: Array.from(
        new Set([...(matchingIncident.correlationKeys?.sourceIps ?? []), ...(event.sourceIp ? [event.sourceIp] : [])])
      ),
      actors: Array.from(
        new Set([
          ...(matchingIncident.correlationKeys?.actors ?? []),
          ...(event.actor && event.actor !== 'unknown' ? [event.actor] : [])
        ])
      ),
      hosts: Array.from(
        new Set([...(matchingIncident.correlationKeys?.hosts ?? []), ...(event.host ? [event.host] : [])])
      )
    };

    const eventIds = Array.from(new Set([...matchingIncident.eventIds, event.id]));
    const updated = {
      ...matchingIncident,
      eventIds,
      correlationKeys: updatedKeys,
      lastSeenAt:
        new Date(event.timestamp) > new Date(matchingIncident.lastSeenAt)
          ? event.timestamp
          : matchingIncident.lastSeenAt,
      firstSeenAt:
        new Date(event.timestamp) < new Date(matchingIncident.firstSeenAt)
          ? event.timestamp
          : matchingIncident.firstSeenAt,
      updatedAt: new Date().toISOString()
    };

    return { action: 'attached', incident: updated };
  }

  const shouldOpenIncident =
    findings.length > 0 || event.severity === 'high' || event.severity === 'critical';

  if (!shouldOpenIncident) {
    return { action: 'none', incident: null };
  }

  const primaryRule = findings[0]?.ruleName ?? `High-severity ${event.eventType}`;
  const now = new Date().toISOString();
  const newIncident = {
    id: `inc-${crypto.randomUUID()}`,
    title: `${primaryRule} (${event.actor !== 'unknown' ? event.actor : event.sourceIp ?? event.host ?? 'unknown'})`,
    status: 'open',
    severity: findings[0]?.severity ?? event.severity,
    riskScore: 0,
    eventIds: [event.id],
    correlationKeys: {
      sourceIps: event.sourceIp ? [event.sourceIp] : [],
      actors: event.actor && event.actor !== 'unknown' ? [event.actor] : [],
      hosts: event.host ? [event.host] : []
    },
    firstSeenAt: event.timestamp,
    lastSeenAt: event.timestamp,
    createdAt: now,
    updatedAt: now,
    assignedTo: null,
    analystNotes: [],
    timeline: [],
    riskFactors: [],
    explanation: null,
    recommendations: []
  };

  return { action: 'created', incident: newIncident };
}

