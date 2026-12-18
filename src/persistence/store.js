import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import { hashPassword } from '../auth/authService.js';
import { verifyEventFingerprint, verifyEventPayloadHash } from '../ingestion/eventValidator.js';

const SCHEMA_PATH = fileURLToPath(new URL('./schema.sql', import.meta.url));

function readPayload(row) {
  return JSON.parse(row.payload);
}

function assertStoredEventIntegrity(event) {
  if (!verifyEventPayloadHash(event)) {
    throw new Error(`Stored event payload hash verification failed for ${event.id ?? 'unknown event'}`);
  }
  if (!verifyEventFingerprint(event)) {
    throw new Error(`Stored event fingerprint verification failed for ${event.id ?? 'unknown event'}`);
  }
  return event;
}

export function createStore({
  databasePath = null,
  legacyJsonPath = null,
  filePath = null,
  bootstrapUsers = []
} = {}) {
  const resolvedDatabasePath = databasePath ?? filePath ?? ':memory:';
  if (resolvedDatabasePath !== ':memory:') {
    fs.mkdirSync(path.dirname(path.resolve(resolvedDatabasePath)), { recursive: true });
  }

  const database = new DatabaseSync(resolvedDatabasePath);
  database.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  database.exec(fs.readFileSync(SCHEMA_PATH, 'utf8'));

  function withTransaction(callback) {
    database.exec('BEGIN IMMEDIATE');
    try {
      const result = callback();
      database.exec('COMMIT');
      return result;
    } catch (error) {
      database.exec('ROLLBACK');
      throw error;
    }
  }

  const insertEvent = database.prepare(
    `INSERT INTO events (id, fingerprint, timestamp, event_type, severity, actor, source_ip, host, payload)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insertIncident = database.prepare(
    `INSERT INTO incidents (id, status, severity, risk_score, first_seen_at, payload)
     VALUES (?, ?, ?, ?, ?, ?)`
  );
  const upsertIncident = database.prepare(
    `INSERT INTO incidents (id, status, severity, risk_score, first_seen_at, payload)
     VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET status=excluded.status, severity=excluded.severity,
       risk_score=excluded.risk_score, first_seen_at=excluded.first_seen_at, payload=excluded.payload`
  );
  const insertEvidence = database.prepare(
    `INSERT INTO evidence (id, incident_id, event_id, timestamp, payload) VALUES (?, ?, ?, ?, ?)`
  );
  const insertAuditLog = database.prepare(
    `INSERT INTO audit_logs (id, timestamp, action, actor, target_id, payload) VALUES (?, ?, ?, ?, ?, ?)`
  );
  const insertUser = database.prepare(
    `INSERT INTO users (id, username, role, password_hash) VALUES (?, ?, ?, ?)`
  );

  function saveEvent(event) {
    assertStoredEventIntegrity(event);
    insertEvent.run(
      event.id,
      event.fingerprint,
      event.timestamp,
      event.eventType,
      event.severity,
      event.actor ?? null,
      event.sourceIp ?? null,
      event.host ?? null,
      JSON.stringify(event)
    );
  }

  function saveIncidentRecord(incident) {
    const params = [
      incident.id,
      incident.status ?? 'open',
      incident.severity ?? 'low',
      Number.isInteger(incident.riskScore) ? incident.riskScore : 0,
      incident.firstSeenAt ?? '',
      JSON.stringify(incident)
    ];
    insertIncident.run(...params);
  }

  function saveEvidenceRecord(item) {
    insertEvidence.run(
      item.id,
      item.incidentId,
      item.eventId,
      item.timestamp ?? '',
      JSON.stringify(item)
    );
  }

  function saveAuditRecord(entry) {
    insertAuditLog.run(
      entry.id,
      entry.timestamp ?? '',
      entry.action ?? 'unknown',
      entry.actor ?? 'unknown',
      entry.targetId ?? null,
      JSON.stringify(entry)
    );
  }

  function importLegacyStore(legacy) {
    for (const event of Array.isArray(legacy.events) ? legacy.events : []) saveEvent(event);
    for (const incident of Array.isArray(legacy.incidents) ? legacy.incidents : []) saveIncidentRecord(incident);
    for (const item of Array.isArray(legacy.evidence) ? legacy.evidence : []) saveEvidenceRecord(item);
    for (const entry of Array.isArray(legacy.auditLogs) ? legacy.auditLogs : []) saveAuditRecord(entry);
    for (const user of Array.isArray(legacy.users) ? legacy.users : []) {
      insertUser.run(user.id, user.username, user.role, user.passwordHash);
    }
  }

  function seedBootstrapUsers() {
    if (!Array.isArray(bootstrapUsers) || bootstrapUsers.length === 0) return;
    const count = database.prepare('SELECT COUNT(*) AS count FROM users').get().count;
    if (count > 0) return;
    for (const user of bootstrapUsers) {
      insertUser.run(`usr-${crypto.randomUUID()}`, user.username, user.role, hashPassword(user.password));
    }
  }

  function migrate() {
    const alreadyMigrated = database
      .prepare('SELECT version FROM schema_migrations WHERE version = ?')
      .get(1);
    if (alreadyMigrated) {
      if (database.prepare('SELECT COUNT(*) AS count FROM users').get().count === 0) {
        withTransaction(seedBootstrapUsers);
      }
      return;
    }

    let legacy = null;
    if (legacyJsonPath && fs.existsSync(legacyJsonPath)) {
      const legacyContents = fs.readFileSync(legacyJsonPath, 'utf8');
      legacy = legacyContents.trim() ? JSON.parse(legacyContents) : {};
      if (!legacy || typeof legacy !== 'object' || Array.isArray(legacy)) {
        throw new Error('Legacy JSON store must contain an object');
      }
    }

    withTransaction(() => {
      if (legacy) importLegacyStore(legacy);
      seedBootstrapUsers();
      database.prepare('INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)').run(
        1,
        new Date().toISOString()
      );
    });
  }

  try {
    migrate();
  } catch (error) {
    database.close();
    throw error;
  }

  return {
    getSnapshot() {
      return {
        events: this.listEvents(),
        incidents: this.listIncidents(),
        evidence: database.prepare('SELECT payload FROM evidence ORDER BY rowid').all().map(readPayload),
        auditLogs: this.listAuditLogs()
      };
    },
    withTransaction,
    addEvent(event) {
      saveEvent(event);
      return event;
    },
    findEventByFingerprint(fingerprint) {
      const row = database.prepare('SELECT payload FROM events WHERE fingerprint = ?').get(fingerprint);
      return row ? assertStoredEventIntegrity(readPayload(row)) : null;
    },
    getEventById(id) {
      const row = database.prepare('SELECT payload FROM events WHERE id = ?').get(id);
      return row ? assertStoredEventIntegrity(readPayload(row)) : null;
    },
    listEventsPage({ eventType = null, severity = null, pageSize, offset }) {
      const filters = [];
      const params = [];
      if (eventType) {
        filters.push('event_type = ?');
        params.push(eventType);
      }
      if (severity) {
        filters.push('severity = ?');
        params.push(severity);
      }
      const whereClause = filters.length > 0 ? ` WHERE ${filters.join(' AND ')}` : '';
      const total = database
        .prepare(`SELECT COUNT(*) AS total FROM events${whereClause}`)
        .get(...params).total;
      const events = database
        .prepare(`SELECT payload FROM events${whereClause} ORDER BY timestamp DESC, rowid ASC LIMIT ? OFFSET ?`)
        .all(...params, pageSize, offset)
        .map((row) => assertStoredEventIntegrity(readPayload(row)));
      return { events, total };
    },
    listEvents() {
      return database
        .prepare('SELECT payload FROM events ORDER BY rowid')
        .all()
        .map((row) => assertStoredEventIntegrity(readPayload(row)));
    },
    saveIncident(incident) {
      const params = [
        incident.id,
        incident.status ?? 'open',
        incident.severity ?? 'low',
        Number.isInteger(incident.riskScore) ? incident.riskScore : 0,
        incident.firstSeenAt ?? '',
        JSON.stringify(incident)
      ];
      upsertIncident.run(...params);
      return incident;
    },
    getIncidentById(id) {
      const row = database.prepare('SELECT payload FROM incidents WHERE id = ?').get(id);
      return row ? readPayload(row) : null;
    },
    listIncidents() {
      return database.prepare('SELECT payload FROM incidents ORDER BY rowid').all().map(readPayload);
    },
    listIncidentsPage({ status = null, severity = null, pageSize, offset }) {
      const filters = [];
      const params = [];
      if (status) {
        filters.push('status = ?');
        params.push(status);
      }
      if (severity) {
        filters.push('severity = ?');
        params.push(severity);
      }
      const whereClause = filters.length > 0 ? ` WHERE ${filters.join(' AND ')}` : '';
      const total = database
        .prepare(`SELECT COUNT(*) AS total FROM incidents${whereClause}`)
        .get(...params).total;
      const incidents = database
        .prepare(
          `SELECT payload FROM incidents${whereClause} ORDER BY risk_score DESC, rowid ASC LIMIT ? OFFSET ?`
        )
        .all(...params, pageSize, offset)
        .map(readPayload);
      return { incidents, total };
    },
    addEvidence(item) {
      saveEvidenceRecord(item);
      return item;
    },
    listEvidenceByIncident(incidentId) {
      return database
        .prepare('SELECT payload FROM evidence WHERE incident_id = ? ORDER BY rowid')
        .all(incidentId)
        .map(readPayload);
    },
    addAuditLog(entry) {
      saveAuditRecord(entry);
      return entry;
    },
    listAuditLogs() {
      return database.prepare('SELECT payload FROM audit_logs ORDER BY rowid').all().map(readPayload);
    },
    getUserByUsername(username) {
      const row = database
        .prepare('SELECT id, username, role, password_hash AS passwordHash FROM users WHERE username = ?')
        .get(username);
      return row ? { ...row } : null;
    },
    close() {
      database.close();
    }
  };
}

