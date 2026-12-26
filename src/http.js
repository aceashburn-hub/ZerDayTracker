const LOCAL = /^(127\.0\.0\.1|localhost)(:\d+)?$/;
export const isLocal = req => LOCAL.test(req.headers.host ?? '');

export async function readJson(req, limit = 1_000_000) {
  let size = 0;
  const parts = [];
  for await (const part of req) { size += part.length; if (size > limit) throw Object.assign(new Error('Request is too large'), { status: 413 }); parts.push(part); }
  let value;
  try { value = JSON.parse(Buffer.concat(parts).toString() || '{}'); } catch { throw Object.assign(new Error('Request is not valid JSON'), { status: 400 }); }
  if (typeof value !== 'object' || value === null) throw Object.assign(new Error('Request must be a JSON object'), { status: 400 });
  return value;
}
