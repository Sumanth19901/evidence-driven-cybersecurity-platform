import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { hashPassword } from '../auth/authService.js';
import { verifyEventFingerprint, verifyEventPayloadHash } from '../ingestion/eventValidator.js';

export function createStore({
  filePath = null,
  bootstrapUsers = []
} = {}) {
  const state = {
    events: [],
    incidents: [],
    evidence: [],
    auditLogs: [],
    users: []
  };

  function seedBootstrapUsers() {
    if (state.users.length > 0 || !Array.isArray(bootstrapUsers) || bootstrapUsers.length === 0) return false;
    for (const user of bootstrapUsers) {
      state.users.push({
        id: `usr-${crypto.randomUUID()}`,
        username: user.username,
        role: user.role,
        passwordHash: hashPassword(user.password)
      });
    }
    return true;
  }

  function load() {
    if (!filePath || !fs.existsSync(filePath)) {
      if (seedBootstrapUsers()) save();
      return;
    }
    const raw = fs.readFileSync(filePath, 'utf8');
    if (!raw.trim()) {
      if (seedBootstrapUsers()) save();
      return;
    }
    const parsed = JSON.parse(raw);
    state.events = Array.isArray(parsed.events) ? parsed.events : [];
    const invalidEvent = state.events.find((event) => !verifyEventPayloadHash(event));
    if (invalidEvent) {
      throw new Error(`Stored event payload hash verification failed for ${invalidEvent.id ?? 'unknown event'}`);
    }
    const invalidFingerprint = state.events.find((event) => !verifyEventFingerprint(event));
    if (invalidFingerprint) {
      throw new Error(`Stored event fingerprint verification failed for ${invalidFingerprint.id ?? 'unknown event'}`);
    }
    state.incidents = Array.isArray(parsed.incidents) ? parsed.incidents : [];
    state.evidence = Array.isArray(parsed.evidence) ? parsed.evidence : [];
    state.auditLogs = Array.isArray(parsed.auditLogs) ? parsed.auditLogs : [];
    state.users = Array.isArray(parsed.users) ? parsed.users : [];
    if (seedBootstrapUsers()) save();
  }

  function save() {
    if (!filePath) return;
    const dir = path.dirname(filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(state, null, 2), 'utf8');
    fs.renameSync(tmpPath, filePath);
  }

  load();

  return {
    getSnapshot() {
      return {
        events: [...state.events],
        incidents: [...state.incidents],
        evidence: [...state.evidence],
        auditLogs: [...state.auditLogs]
      };
    },
    addEvent(event) {
      state.events.push(event);
      save();
      return event;
    },
    findEventByFingerprint(fingerprint) {
      return state.events.find((evt) => evt.fingerprint === fingerprint) ?? null;
    },
    getEventById(id) {
      return state.events.find((evt) => evt.id === id) ?? null;
    },
    listEvents() {
      return [...state.events];
    },
    saveIncident(incident) {
      const idx = state.incidents.findIndex((item) => item.id === incident.id);
      if (idx >= 0) {
        state.incidents[idx] = incident;
      } else {
        state.incidents.push(incident);
      }
      save();
      return incident;
    },
    getIncidentById(id) {
      return state.incidents.find((item) => item.id === id) ?? null;
    },
    listIncidents() {
      return [...state.incidents];
    },
    addEvidence(item) {
      state.evidence.push(item);
      save();
      return item;
    },
    listEvidenceByIncident(incidentId) {
      return state.evidence.filter((item) => item.incidentId === incidentId);
    },
    addAuditLog(entry) {
      state.auditLogs.push(entry);
      save();
      return entry;
    },
    listAuditLogs() {
      return [...state.auditLogs];
    },
    getUserByUsername(username) {
      return state.users.find((u) => u.username === username) ?? null;
    }
  };
}

