import { processSecurityEvent } from '../../investigation/investigationPipeline.js';
import { paginationMetadata, parsePagination } from '../pagination.js';

export function handleIngestEvent(body, store, config, user) {
  const result = processSecurityEvent(body, store, config, user);
  const statusCode = result.status === 'duplicate' ? 200 : 201;
  if (user?.role === 'ingestor') {
    return {
      statusCode,
      body: { status: result.status, eventId: result.event.id }
    };
  }
  return {
    statusCode,
    body: result
  };
}

export function handleListEvents(query, store) {
  const pagination = parsePagination(query);
  if (pagination.error) {
    return { statusCode: 400, body: { error: pagination.error } };
  }
  if (pagination.requested) {
    const result = store.listEventsPage({
      eventType: query.eventType ? String(query.eventType).toLowerCase() : null,
      severity: query.severity ? String(query.severity).toLowerCase() : null,
      pageSize: pagination.pageSize,
      offset: pagination.offset
    });
    return {
      statusCode: 200,
      body: {
        events: result.events,
        pagination: paginationMetadata(pagination.page, pagination.pageSize, result.total)
      }
    };
  }

  let events = store.listEvents();
  if (query.eventType) {
    const target = String(query.eventType).toLowerCase();
    events = events.filter((e) => e.eventType === target);
  }
  if (query.severity) {
    const target = String(query.severity).toLowerCase();
    events = events.filter((e) => e.severity === target);
  }
  events.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
  return {
    statusCode: 200,
    body: { events }
  };
}

