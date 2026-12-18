import crypto from 'node:crypto';

const VALID_SEVERITIES = new Set(['low', 'medium', 'high', 'critical']);
const VALID_CRITICALITIES = new Set(['low', 'medium', 'high', 'critical']);
const VALID_OUTCOMES = new Set(['success', 'failure', 'denied', 'unknown']);

export class ValidationError extends Error {
  constructor(message, details = []) {
    super(message);
    this.name = 'ValidationError';
    this.statusCode = 400;
    this.details = details;
  }
}

function normalizeString(value, fallback = null) {
  if (typeof value !== 'string') return fallback;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : fallback;
}

function hashNormalizedEvent(normalized) {
  return crypto.createHash('sha256').update(JSON.stringify(normalized)).digest('hex');
}

export function verifyEventPayloadHash(event) {
  if (!event || typeof event !== 'object' || Array.isArray(event)) return false;
  if (typeof event.payloadHash !== 'string' || !/^[a-f0-9]{64}$/.test(event.payloadHash)) return false;

  const normalized = {
    externalId: event.externalId ?? null,
    eventType: event.eventType,
    source: event.source,
    timestamp: event.timestamp,
    actor: event.actor,
    sourceIp: event.sourceIp ?? null,
    host: event.host ?? null,
    targetResource: event.targetResource ?? null,
    action: event.action,
    outcome: event.outcome,
    severity: event.severity,
    assetCriticality: event.assetCriticality,
    bytesOut: event.bytesOut,
    commandLine: event.commandLine ?? null,
    details:
      event.details && typeof event.details === 'object' && !Array.isArray(event.details)
        ? event.details
        : {}
  };

  return hashNormalizedEvent(normalized) === event.payloadHash;
}

export function verifyEventFingerprint(event) {
  if (!event || typeof event !== 'object' || Array.isArray(event)) return false;
  if (typeof event.fingerprint !== 'string' || !/^[a-f0-9]{64}$/.test(event.fingerprint)) return false;

  const fingerprintSource = event.externalId
    ? `${event.source}:${event.externalId}`
    : `${event.source}:${event.eventType}:${event.timestamp}:${event.actor}:${event.sourceIp ?? ''}:${event.host ?? ''}:${event.targetResource ?? ''}:${event.action}:${event.outcome}:${event.bytesOut}:${event.commandLine ?? ''}`;
  const expected = crypto.createHash('sha256').update(fingerprintSource).digest('hex');
  return expected === event.fingerprint;
}

export function validateAndNormalizeEvent(rawEvent) {
  if (!rawEvent || typeof rawEvent !== 'object' || Array.isArray(rawEvent)) {
    throw new ValidationError('Event payload must be a JSON object');
  }

  const errors = [];
  const eventType = normalizeString(rawEvent.eventType);
  const source = normalizeString(rawEvent.source);
  const rawTimestamp = rawEvent.timestamp ?? new Date().toISOString();

  if (!eventType) errors.push('eventType is required');
  if (!source) errors.push('source is required');

  const parsedDate = new Date(rawTimestamp);
  if (Number.isNaN(parsedDate.getTime())) {
    errors.push('timestamp must be a valid ISO-8601 date string');
  }

  const normalizedSeverity = String(rawEvent.severity ?? 'low').toLowerCase();
  const normalizedCriticality = String(rawEvent.assetCriticality ?? 'medium').toLowerCase();
  const normalizedOutcome = String(rawEvent.outcome ?? 'unknown').toLowerCase();

  if (rawEvent.severity !== undefined && !VALID_SEVERITIES.has(normalizedSeverity)) {
    errors.push(`severity must be one of: ${Array.from(VALID_SEVERITIES).join(', ')}`);
  }
  if (rawEvent.assetCriticality !== undefined && !VALID_CRITICALITIES.has(normalizedCriticality)) {
    errors.push(`assetCriticality must be one of: ${Array.from(VALID_CRITICALITIES).join(', ')}`);
  }
  if (rawEvent.outcome !== undefined && !VALID_OUTCOMES.has(normalizedOutcome)) {
    errors.push(`outcome must be one of: ${Array.from(VALID_OUTCOMES).join(', ')}`);
  }

  const parsedBytesOut = rawEvent.bytesOut === undefined ? 0 : Number(rawEvent.bytesOut);
  if (!Number.isFinite(parsedBytesOut) || parsedBytesOut < 0) {
    errors.push('bytesOut must be a non-negative finite number');
  }

  if (errors.length > 0) {
    throw new ValidationError('Invalid security event payload', errors);
  }

  const normalized = {
    externalId: normalizeString(rawEvent.externalId),
    eventType: eventType.toLowerCase(),
    source: source.toLowerCase(),
    timestamp: parsedDate.toISOString(),
    actor: normalizeString(rawEvent.actor, 'unknown'),
    sourceIp: normalizeString(rawEvent.sourceIp),
    host: normalizeString(rawEvent.host),
    targetResource: normalizeString(rawEvent.targetResource),
    action: normalizeString(rawEvent.action, eventType.toLowerCase()),
    outcome: normalizedOutcome,
    severity: normalizedSeverity,
    assetCriticality: normalizedCriticality,
    bytesOut: parsedBytesOut,
    commandLine: normalizeString(rawEvent.commandLine),
    details:
      rawEvent.details && typeof rawEvent.details === 'object' && !Array.isArray(rawEvent.details)
        ? rawEvent.details
        : {}
  };

  const payloadHash = hashNormalizedEvent(normalized);

  const fingerprintSource = normalized.externalId
    ? `${normalized.source}:${normalized.externalId}`
    : `${normalized.source}:${normalized.eventType}:${normalized.timestamp}:${normalized.actor}:${normalized.sourceIp ?? ''}:${normalized.host ?? ''}:${normalized.targetResource ?? ''}:${normalized.action}:${normalized.outcome}:${normalized.bytesOut}:${normalized.commandLine ?? ''}`;

  const fingerprint = crypto.createHash('sha256').update(fingerprintSource).digest('hex');

  return {
    ...normalized,
    payloadHash,
    fingerprint
  };
}

