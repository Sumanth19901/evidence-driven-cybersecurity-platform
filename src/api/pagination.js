const DEFAULT_PAGE_SIZE = 50;
const MAX_PAGE_SIZE = 100;

export function parsePagination(query) {
  const requested = query.page !== undefined || query.pageSize !== undefined;
  if (!requested) return { requested: false };

  const page = Number(query.page ?? 1);
  const pageSize = Number(query.pageSize ?? DEFAULT_PAGE_SIZE);
  if (!Number.isSafeInteger(page) || page < 1) {
    return { requested: true, error: 'page must be a positive integer' };
  }
  if (!Number.isSafeInteger(pageSize) || pageSize < 1 || pageSize > MAX_PAGE_SIZE) {
    return { requested: true, error: `pageSize must be an integer between 1 and ${MAX_PAGE_SIZE}` };
  }

  const offset = (page - 1) * pageSize;
  if (!Number.isSafeInteger(offset)) {
    return { requested: true, error: 'page and pageSize exceed the supported range' };
  }
  return { requested: true, page, pageSize, offset };
}

export function paginationMetadata(page, pageSize, total) {
  return { page, pageSize, total, totalPages: Math.ceil(total / pageSize) };
}

