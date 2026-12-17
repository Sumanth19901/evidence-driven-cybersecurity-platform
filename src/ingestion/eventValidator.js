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

  const payloadHash = crypto
    .createHash('sha256')
    .update(JSON.stringify(normalized))
    .digest('hex');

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

