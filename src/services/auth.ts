import { SESSION_TOKEN_PREFIX } from '../secrets.js';

/** An owner device, authenticated with its device token. May write. */
export interface DeviceAuth {
  kind: 'device';
  ownerId: string;
  deviceId: string;
}

/** A friend, authenticated with a reader token. Read-only, one share. */
export interface ReaderAuth {
  kind: 'reader';
  readerId: string;
  shareId: string;
  /** Share key revision the token was issued for. */
  keyRevision: number;
}

/** A device identity, authenticated with a session token (`it_…`) from a challenge signature. */
export interface IdentityAuth {
  kind: 'identity';
  identityId: string;
  personId: string;
}

export type Auth = DeviceAuth | ReaderAuth | IdentityAuth;

/** Resolves a bearer token. Throws an `HttpError` for known-but-unusable tokens. */
export interface TokenAuthenticator {
  authenticate: (token: string) => Auth | undefined;
}

/** Routes a token to the service that issued it, by prefix. */
export function createAuthenticator(
  owners: TokenAuthenticator,
  identities: TokenAuthenticator,
): TokenAuthenticator {
  return {
    authenticate: (token) =>
      token.startsWith(SESSION_TOKEN_PREFIX)
        ? identities.authenticate(token)
        : owners.authenticate(token),
  };
}
