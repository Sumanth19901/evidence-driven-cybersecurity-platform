import crypto from 'node:crypto';
import { ingestEvent } from '../ingestion/ingestionService.js';
import { analyzeEvent } from '../detection/threatEngine.js';
import { correlateEvent } from '../correlation/correlationEngine.js';
import { collectEvidence } from './evidenceService.js';
import { buildTimeline } from './timelineService.js';
import { assessIncidentRisk } from './riskService.js';
import { generateExplanation } from './explanationService.js';
import { generateRecommendations } from './responseService.js';

function attachRelatedFindingEvents(incident, findings, store) {
  const relatedIds = new Set(incident.eventIds);
  for (const finding of findings) {
    for (const id of finding.matchedFields?.relatedEventIds ?? []) {
      relatedIds.add(id);
    }
  }

  const sourceIps = new Set(incident.correlationKeys?.sourceIps ?? []);
  const actors = new Set(incident.correlationKeys?.actors ?? []);
  const hosts = new Set(incident.correlationKeys?.hosts ?? []);
  let firstSeenAt = incident.firstSeenAt;
  let lastSeenAt = incident.lastSeenAt;

  for (const id of relatedIds) {
    const evt = store.getEventById(id);
    if (!evt) continue;
    collectEvidence(incident.id, evt, [], store);
    if (evt.sourceIp) sourceIps.add(evt.sourceIp);
    if (evt.actor && evt.actor !== 'unknown') actors.add(evt.actor);
    if (evt.host) hosts.add(evt.host);
    if (new Date(evt.timestamp) < new Date(firstSeenAt)) firstSeenAt = evt.timestamp;
    if (new Date(evt.timestamp) > new Date(lastSeenAt)) lastSeenAt = evt.timestamp;
  }

  return {
    ...incident,
    eventIds: Array.from(relatedIds),
    correlationKeys: {
      sourceIps: Array.from(sourceIps),
      actors: Array.from(actors),
      hosts: Array.from(hosts)
    },
    firstSeenAt,
    lastSeenAt
  };
}

function processSecurityEventWithinTransaction(rawEvent, store, config, actorContext) {
  const ingestionResult = ingestEvent(rawEvent, store, actorContext);
  if (ingestionResult.status === 'duplicate') {
    return {
      status: 'duplicate',
      event: ingestionResult.event,
      findings: [],
      incident: null
    };
  }

  const event = ingestionResult.event;
  const findings = analyzeEvent(event, store);
  const correlation = correlateEvent(event, findings, store, config.correlationWindowMs);

  if (!correlation.incident) {
    return {
      status: 'ingested',
      event,
      findings,
      incident: null
    };
  }

  collectEvidence(correlation.incident.id, event, findings, store);
  const incident = attachRelatedFindingEvents(correlation.incident, findings, store);

  const incidentEvents = incident.eventIds
    .map((id) => store.getEventById(id))
    .filter(Boolean);
  const evidenceList = store.listEvidenceByIncident(incident.id);

  const timeline = buildTimeline(incidentEvents, evidenceList);
  const risk = assessIncidentRisk(incidentEvents, evidenceList);
  const explanation = generateExplanation(incident, incidentEvents, evidenceList, risk);
  const recommendations = generateRecommendations(incident, evidenceList, risk);

  const finalizedIncident = {
    ...incident,
    riskScore: risk.riskScore,
    severity: risk.severity,
    riskFactors: risk.factors,
    timeline,
    explanation,
    recommendations,
    updatedAt: new Date().toISOString()
  };

  store.saveIncident(finalizedIncident);
  store.addAuditLog({
    id: `aud-${crypto.randomUUID()}`,
    timestamp: new Date().toISOString(),
    action: correlation.action === 'created' ? 'incident.created' : 'incident.updated',
    actor: actorContext?.username ?? 'system',
    targetId: finalizedIncident.id,
    details: {
      eventId: event.id,
      riskScore: finalizedIncident.riskScore,
      severity: finalizedIncident.severity
    }
  });

  return {
    status: 'ingested',
    event,
    findings,
    incident: finalizedIncident
  };
}

export function processSecurityEvent(rawEvent, store, config, actorContext = null) {
  return store.withTransaction(() =>
    processSecurityEventWithinTransaction(rawEvent, store, config, actorContext)
  );
}

