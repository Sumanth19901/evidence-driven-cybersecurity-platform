import crypto from 'node:crypto';
import { validateAndNormalizeEvent } from './eventValidator.js';

export function ingestEvent(rawEvent, store, actorContext = null) {
  const normalized = validateAndNormalizeEvent(rawEvent);
  const existing = store.findEventByFingerprint(normalized.fingerprint);

  if (existing) {
    return {
      status: 'duplicate',
      event: existing
    };
  }

  const event = {
    id: `evt-${crypto.randomUUID()}`,
    ...normalized,
    ingestedAt: new Date().toISOString(),
    ingestedBy: actorContext?.username ?? 'system'
  };

  store.addEvent(event);
  store.addAuditLog({
    id: `aud-${crypto.randomUUID()}`,
    timestamp: new Date().toISOString(),
    action: 'event.ingested',
    actor: actorContext?.username ?? 'system',
    targetId: event.id,
    details: { eventType: event.eventType, source: event.source, payloadHash: event.payloadHash }
  });

  return {
    status: 'ingested',
    event
  };
}

