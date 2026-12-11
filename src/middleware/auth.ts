import { type NextFunction, type Request, type RequestHandler, type Response } from 'express';
import { forbidden, unauthorized } from '../errors.js';
import {
  type Auth,
  type DeviceAuth,
  type IdentityAuth,
  type ReaderAuth,
  type TokenAuthenticator,
} from '../services/auth.js';

const AUTH_KEY = 'auth';

function bearerToken(req: Request): string | undefined {
  const header = req.get('authorization');
  if (header === undefined) return undefined;
  const match = /^Bearer\s+(\S+)$/i.exec(header);
  return match?.[1];
}

function forbiddenMessage(auth: Auth, allowed: Auth['kind'][]): string {
  if (auth.kind === 'reader') return 'Reader tokens are read-only';
  if (allowed.includes('identity') && !allowed.includes('reader')) {
    return 'This endpoint needs an identity session';
  }
  return auth.kind === 'identity'
    ? 'Identity sessions are not accepted here'
    : 'This endpoint needs a reader token';
}

/**
 * Authenticates the bearer token and allows only the given token kinds.
 * A reader token on a write endpoint is rejected with 403.
 */
export function authenticate(
  authenticator: TokenAuthenticator,
  ...allowed: Auth['kind'][]
): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    const token = bearerToken(req);
    let auth: Auth | undefined;
    try {
      auth = token === undefined ? undefined : authenticator.authenticate(token);
    } catch (err) {
      next(err);
      return;
    }
    if (auth === undefined) {
      next(unauthorized());
      return;
    }
    if (!allowed.includes(auth.kind)) {
      next(forbidden(forbiddenMessage(auth, allowed)));
      return;
    }
    res.locals[AUTH_KEY] = auth;
    next();
  };
}

export function getAuth(res: Response): Auth {
  return res.locals[AUTH_KEY] as Auth;
}

export function getDeviceAuth(res: Response): DeviceAuth {
  return res.locals[AUTH_KEY] as DeviceAuth;
}

export function getReaderAuth(res: Response): ReaderAuth {
  return res.locals[AUTH_KEY] as ReaderAuth;
}

export function getIdentityAuth(res: Response): IdentityAuth {
  return res.locals[AUTH_KEY] as IdentityAuth;
}
