export function handleHealth(req, res, store) {
  const snapshot = store.getSnapshot();
  return {
    statusCode: 200,
    body: {
      status: 'ok',
      timestamp: new Date().toISOString(),
      counts: {
        events: snapshot.events.length,
        incidents: snapshot.incidents.length,
        evidence: snapshot.evidence.length
      }
    }
  };
}

