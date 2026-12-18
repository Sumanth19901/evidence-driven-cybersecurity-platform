export function handleListAuditLogs(store) {
  return {
    statusCode: 200,
    body: { auditLogs: store.listAuditLogs() }
  };
}

