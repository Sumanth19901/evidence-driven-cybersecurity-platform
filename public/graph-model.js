export const SEVERITY_COLORS = Object.freeze({
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  low: '#22c55e',
  unknown: '#94a3b8'
});

const ENTITY_COLORS = Object.freeze({
  sourceIp: '#61e4dc',
  actor: '#b39cff',
  host: '#7dd3fc'
});

export const MAX_GRAPH_INCIDENTS = 40;

function entityValues(incident, type, keyName) {
  const fromKeys = incident.correlationKeys?.[keyName] ?? [];
  const fromTimeline = (incident.timeline ?? []).map((step) => step[type]);
  return [...new Set([...fromKeys, ...fromTimeline].filter((value) =>
    typeof value === 'string' && value.trim() && value.trim().toLowerCase() !== 'unknown'
  ).map((value) => value.trim()))];
}

export function buildGraphModel(incidents, { maxIncidents = MAX_GRAPH_INCIDENTS } = {}) {
  const ranked = [...(Array.isArray(incidents) ? incidents : [])]
    .sort((a, b) => (b.riskScore ?? 0) - (a.riskScore ?? 0));
  const visible = ranked.slice(0, Math.max(0, maxIncidents));
  const nodes = [];
  const edges = [];
  const entityNodes = new Map();

  for (const incident of visible) {
    if (typeof incident.id !== 'string' || !incident.id) continue;
    const incidentId = incident.id;
    const severity = Object.hasOwn(SEVERITY_COLORS, incident.severity) ? incident.severity : 'unknown';
    const incidentNodeId = `incident:${incidentId}`;
    nodes.push({
      id: incidentNodeId,
      kind: 'incident',
      incidentId,
      incidentIds: [incidentId],
      label: incident.title || incidentId,
      severity,
      riskScore: Number.isFinite(incident.riskScore) ? incident.riskScore : 0,
      color: SEVERITY_COLORS[severity]
    });

    for (const [type, keyName] of [['sourceIp', 'sourceIps'], ['actor', 'actors'], ['host', 'hosts']]) {
      for (const value of entityValues(incident, type, keyName)) {
        const entityId = `entity:${type}:${value}`;
        let entity = entityNodes.get(entityId);
        if (!entity) {
          entity = {
            id: entityId,
            kind: 'entity',
            entityType: type,
            incidentIds: [],
            label: value,
            color: ENTITY_COLORS[type]
          };
          entityNodes.set(entityId, entity);
        }
        if (!entity.incidentIds.includes(incidentId)) entity.incidentIds.push(incidentId);
        edges.push({ id: `${incidentNodeId}->${entityId}`, sourceId: incidentNodeId, targetId: entityId });
      }
    }
  }

  nodes.push(...entityNodes.values());
  return {
    nodes,
    edges,
    omittedIncidents: Math.max(0, ranked.length - visible.length)
  };
}

