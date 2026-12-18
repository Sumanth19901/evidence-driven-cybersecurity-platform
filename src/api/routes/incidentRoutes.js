import crypto from 'node:crypto';
import { paginationMetadata, parsePagination } from '../pagination.js';

const VALID_INCIDENT_STATUSES = new Set(['open', 'investigating', 'contained', 'resolved', 'false_positive']);

export function handleListIncidents(query, store) {
  const pagination = parsePagination(query);
  if (pagination.error) {
    return { statusCode: 400, body: { error: pagination.error } };
  }
  if (pagination.requested) {
    const result = store.listIncidentsPage({
      status: query.status || null,
      severity: query.severity || null,
      pageSize: pagination.pageSize,
      offset: pagination.offset
    });
    return {
      statusCode: 200,
      body: {
        incidents: result.incidents,
        pagination: paginationMetadata(pagination.page, pagination.pageSize, result.total)
      }
    };
  }

  let incidents = store.listIncidents();
  if (query.status) {
    incidents = incidents.filter((inc) => inc.status === query.status);
  }
  if (query.severity) {
    incidents = incidents.filter((inc) => inc.severity === query.severity);
  }
  incidents.sort((a, b) => b.riskScore - a.riskScore);
  return {
    statusCode: 200,
    body: { incidents }
  };
}

export function handleGetIncident(id, store) {
  const incident = store.getIncidentById(id);
  if (!incident) {
    return { statusCode: 404, body: { error: 'Incident not found' } };
  }
  const evidence = store.listEvidenceByIncident(incident.id);
  return {
    statusCode: 200,
    body: { incident, evidence }
  };
}

function handleUpdateIncidentWithinTransaction(id, body, store, user) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { statusCode: 400, body: { error: 'Request body must be a JSON object' } };
  }

  const incident = store.getIncidentById(id);
  if (!incident) {
    return { statusCode: 404, body: { error: 'Incident not found' } };
  }

  const updates = {};
  if (body.status !== undefined) {
    if (!VALID_INCIDENT_STATUSES.has(body.status)) {
      return {
        statusCode: 400,
        body: { error: `Invalid status. Allowed: ${Array.from(VALID_INCIDENT_STATUSES).join(', ')}` }
      };
    }
    updates.status = body.status;
  }

  if (body.assignedTo !== undefined) {
    updates.assignedTo = body.assignedTo ? String(body.assignedTo).trim() : null;
  }

  const analystNotes = [...(incident.analystNotes ?? [])];
  if (body.note !== undefined) {
    if (typeof body.note !== 'string') {
      return { statusCode: 400, body: { error: 'note must be a string' } };
    }
    const trimmedNote = body.note.trim();
    if (trimmedNote.length > 2000) {
      return { statusCode: 400, body: { error: 'note must not exceed 2000 characters' } };
    }
    if (trimmedNote.length > 0) {
      analystNotes.push({
        id: `note-${crypto.randomUUID()}`,
        author: user.username,
        timestamp: new Date().toISOString(),
        text: trimmedNote
      });
    }
  }

  const updated = {
    ...incident,
    ...updates,
    analystNotes,
    updatedAt: new Date().toISOString()
  };

  store.saveIncident(updated);
  store.addAuditLog({
    id: `aud-${crypto.randomUUID()}`,
    timestamp: new Date().toISOString(),
    action: 'incident.reviewed',
    actor: user.username,
    targetId: updated.id,
    details: { status: updated.status, assignedTo: updated.assignedTo }
  });

  return {
    statusCode: 200,
    body: { incident: updated }
  };
}

export function handleUpdateIncident(id, body, store, user) {
  return store.withTransaction(() => handleUpdateIncidentWithinTransaction(id, body, store, user));
}

