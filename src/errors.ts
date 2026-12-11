/** An error that maps directly to an HTTP status and a `{ "error": "…", "code"?: "…" }` body. */
export class HttpError extends Error {
  constructor(
    public readonly status: number,
    message: string,
    /** Optional machine-readable error code, sent as `code` next to `error`. */
    public readonly code?: string,
  ) {
    super(message);
    this.name = 'HttpError';
  }
}

export const badRequest = (message: string, code?: string): HttpError =>
  new HttpError(400, message, code);
export const unauthorized = (message = 'Missing or invalid token', code?: string): HttpError =>
  new HttpError(401, message, code);
export const forbidden = (message: string): HttpError => new HttpError(403, message);
export const notFound = (message: string, code?: string): HttpError =>
  new HttpError(404, message, code);
export const conflict = (message: string, code?: string): HttpError =>
  new HttpError(409, message, code);
export const gone = (message: string, code?: string): HttpError =>
  new HttpError(410, message, code);
