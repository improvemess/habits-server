import { randomBytes, randomUUID } from 'node:crypto';
import { type Clock } from '../clock.js';
import { type FriendsConfig } from '../config.js';
import {
  authMessage,
  decodeKey,
  endorsementMessage,
  fingerprint,
  isLowOrderEd25519,
  isLowOrderX25519,
  registrationMessage,
  verifySignature,
} from '../crypto/identity-crypto.js';
import { type Database, transaction } from '../db/database.js';
import { type HttpError, badRequest, conflict, gone, notFound, unauthorized } from '../errors.js';
import { SESSION_TOKEN_PREFIX, hashSecret, newToken } from '../secrets.js';
import { cancelPendingRequestsOfPerson, endFriendshipsOfPerson } from './friend-lifecycle.js';
import { type IdentityAuth, type TokenAuthenticator } from './auth.js';
import { type OwnerService } from './owner-service.js';

export interface IdentityRow {
  id: string;
  person_id: string;
  x25519_pub: string;
  ed25519_pub: string;
  fingerprint: string;
  name: string | null;
  owner_id: string | null;
  endorsed_by: string | null;
  endorsement: string | null;
  created_at: number;
  last_used_at: number;
  expired_at: number | null;
}

export interface RegisterInput {
  x25519PublicKey: string;
  ed25519PublicKey: string;
  signature: string;
  name?: string | undefined;
  deviceToken?: string | undefined;
  endorsement?: { endorserIdentityId: string; signature: string } | undefined;
}

export interface RegisteredIdentity {
  identityId: string;
  personId: string;
  fingerprint: string;
  ownerId: string | null;
  createdAt: number;
}

export interface IdentityView {
  identityId: string;
  personId: string;
  name: string | null;
  fingerprint: string;
  state: 'active' | 'expired';
  createdAt: number;
  lastUsedAt: number;
}

export interface CreatedChallenge {
  challengeId: string;
  nonce: string;
  expiresAt: number;
}

export interface CreatedSession {
  sessionToken: string;
  expiresAt: number;
}

interface ChallengeRow {
  id: string;
  identity_id: string;
  nonce: string;
  expires_at: number;
}

interface SessionRow {
  identity_id: string;
  expires_at: number;
}

const identityExpired = (): HttpError =>
  gone('This identity has expired or was removed', 'identity_expired');

/**
 * Identities (device key pairs), their challenge-signature login and sessions
 * (docs/link-less-sharing.md sections 3.5, 4 and 9.2). Holds public keys and
 * hashes only; private keys never reach the server.
 */
export class IdentityService implements TokenAuthenticator {
  constructor(
    private readonly db: Database,
    private readonly clock: Clock,
    private readonly config: FriendsConfig,
    private readonly owners: OwnerService,
  ) {}

  /** Registers a root identity, or an endorsed device of an existing person. */
  public register(serverUrl: string, input: RegisterInput): RegisteredIdentity {
    const x25519 = decodeKey(input.x25519PublicKey);
    const ed25519 = decodeKey(input.ed25519PublicKey);
    if (
      x25519 === undefined ||
      ed25519 === undefined ||
      isLowOrderX25519(x25519) ||
      isLowOrderEd25519(ed25519)
    ) {
      throw badRequest('Invalid public key', 'invalid_public_key');
    }
    const proof = registrationMessage(serverUrl, input.x25519PublicKey, input.ed25519PublicKey);
    if (!verifySignature(input.ed25519PublicKey, proof, input.signature)) {
      throw unauthorized('Registration signature does not verify', 'signature_invalid');
    }
    const print = fingerprint(x25519, ed25519);
    const bindTo =
      input.deviceToken === undefined ? undefined : this.ownerOfDeviceToken(input.deviceToken);

    return transaction(this.db, () => {
      const existing = this.db
        .prepare('SELECT id FROM identities WHERE x25519_pub = ? AND ed25519_pub = ?')
        .get(input.x25519PublicKey, input.ed25519PublicKey);
      if (existing !== undefined) {
        throw conflict('This key pair is already registered', 'identity_exists');
      }
      const id = randomUUID();
      const now = this.clock();
      let personId: string = id;
      let ownerId: string | null = bindTo ?? null;
      let endorsedBy: string | null = null;
      let endorsement: string | null = null;
      if (input.endorsement !== undefined) {
        const endorser = this.findActive(input.endorsement.endorserIdentityId);
        if (endorser === undefined) {
          throw badRequest('Endorsement is invalid', 'endorsement_invalid');
        }
        const message = endorsementMessage(serverUrl, endorser.fingerprint, print);
        if (!verifySignature(endorser.ed25519_pub, message, input.endorsement.signature)) {
          throw badRequest('Endorsement is invalid', 'endorsement_invalid');
        }
        const devices = this.db
          .prepare(
            'SELECT count(*) AS n FROM identities WHERE person_id = ? AND expired_at IS NULL',
          )
          .get(endorser.person_id) as { n: number };
        if (devices.n >= this.config.maxDevicesPerPerson) {
          throw conflict('Too many devices for this person', 'identity_limit_reached');
        }
        if (bindTo !== undefined && endorser.owner_id !== null && endorser.owner_id !== bindTo) {
          throw conflict('This person is bound to another owner', 'owner_not_bound');
        }
        personId = endorser.person_id;
        ownerId = endorser.owner_id ?? bindTo ?? null;
        endorsedBy = endorser.id;
        endorsement = input.endorsement.signature;
      }
      this.db
        .prepare(
          `INSERT INTO identities (id, person_id, x25519_pub, ed25519_pub, fingerprint, name,
             owner_id, endorsed_by, endorsement, created_at, last_used_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          id,
          personId,
          input.x25519PublicKey,
          input.ed25519PublicKey,
          print,
          input.name ?? null,
          ownerId,
          endorsedBy,
          endorsement,
          now,
          now,
        );
      if (input.endorsement !== undefined && ownerId !== null)
        this.setPersonOwner(personId, ownerId);
      return { identityId: id, personId, fingerprint: print, ownerId, createdAt: now };
    });
  }

  /** Issues a single-use challenge for the identity (spec 3.5). */
  public createChallenge(identityId: string): CreatedChallenge {
    const identity = this.findIdentity(identityId);
    if (identity === undefined) throw notFound('Identity not found', 'identity_not_found');
    if (identity.expired_at !== null) throw identityExpired();
    const challengeId = randomUUID();
    const nonce = randomBytes(32).toString('base64url');
    const expiresAt = this.clock() + this.config.challengeTtl;
    this.db
      .prepare('INSERT INTO challenges (id, identity_id, nonce, expires_at) VALUES (?, ?, ?, ?)')
      .run(challengeId, identityId, nonce, expiresAt);
    return { challengeId, nonce, expiresAt };
  }

  /**
   * Verifies the signature over the challenge and opens a session. The challenge
   * is deleted on the first attempt, successful or not.
   */
  public createSession(
    serverUrl: string,
    identityId: string,
    challengeId: string,
    signature: string,
  ): CreatedSession {
    const challenge = this.db
      .prepare('SELECT id, identity_id, nonce, expires_at FROM challenges WHERE id = ?')
      .get(challengeId) as ChallengeRow | undefined;
    if (challenge === undefined || challenge.identity_id !== identityId) {
      if (challenge !== undefined) this.deleteChallenge(challengeId);
      throw notFound('Challenge not found', 'challenge_not_found');
    }
    this.deleteChallenge(challengeId);
    const now = this.clock();
    if (challenge.expires_at <= now) throw gone('Challenge has expired', 'challenge_expired');
    const identity = this.findIdentity(identityId);
    if (identity === undefined) throw notFound('Identity not found', 'identity_not_found');
    if (identity.expired_at !== null) throw identityExpired();
    const message = authMessage(serverUrl, identityId, challengeId, challenge.nonce);
    if (!verifySignature(identity.ed25519_pub, message, signature)) {
      throw unauthorized('Signature does not verify', 'signature_invalid');
    }
    const sessionToken = newToken(SESSION_TOKEN_PREFIX);
    const expiresAt = now + this.config.sessionTtl;
    transaction(this.db, () => {
      this.db
        .prepare(
          'INSERT INTO sessions (token_hash, identity_id, created_at, expires_at) VALUES (?, ?, ?, ?)',
        )
        .run(hashSecret(sessionToken), identityId, now, expiresAt);
      this.touch(identityId, now);
    });
    return { sessionToken, expiresAt };
  }

  /** Resolves a session token and records the use of the identity. */
  public authenticate(token: string): IdentityAuth | undefined {
    const session = this.db
      .prepare('SELECT identity_id, expires_at FROM sessions WHERE token_hash = ?')
      .get(hashSecret(token)) as SessionRow | undefined;
    if (session === undefined) return undefined;
    const now = this.clock();
    if (session.expires_at <= now) {
      throw unauthorized('Session has expired', 'session_expired');
    }
    const identity = this.findActive(session.identity_id);
    if (identity === undefined) return undefined;
    this.touch(identity.id, now);
    return { kind: 'identity', identityId: identity.id, personId: identity.person_id };
  }

  /** All devices of the caller's person, removed and expired ones included. */
  public listDevices(auth: IdentityAuth): IdentityView[] {
    const rows = this.db
      .prepare('SELECT * FROM identities WHERE person_id = ? ORDER BY created_at, rowid')
      .all(auth.personId) as unknown as IdentityRow[];
    return rows.map((row) => ({
      identityId: row.id,
      personId: row.person_id,
      name: row.name,
      fingerprint: row.fingerprint,
      state: row.expired_at === null ? 'active' : 'expired',
      createdAt: row.created_at,
      lastUsedAt: row.last_used_at,
    }));
  }

  /**
   * Removes a device of the caller's person (or the caller itself): its
   * sessions, challenges and pending data go; the public key row stays, marked
   * expired, as long as friends may still need it to verify endorsements.
   */
  public removeDevice(auth: IdentityAuth, identityId: string): void {
    transaction(this.db, () => {
      const identity = this.findIdentity(identityId);
      if (identity?.person_id !== auth.personId) {
        throw notFound('Identity not found', 'identity_not_found');
      }
      if (identity.expired_at !== null) return;
      this.expireIdentity(identity.id, this.clock());
    });
  }

  /** Binds the caller's person to the owner of the device token (spec 4.3). */
  public bindOwner(auth: IdentityAuth, deviceToken: string): string {
    const ownerId = this.ownerOfDeviceToken(deviceToken);
    return transaction(this.db, () => {
      const root = this.findIdentity(auth.personId);
      if (root?.owner_id !== null && root?.owner_id !== undefined && root.owner_id !== ownerId) {
        throw conflict('This person is already bound to another owner', 'owner_not_bound');
      }
      this.setPersonOwner(auth.personId, ownerId);
      return ownerId;
    });
  }

  public findIdentity(identityId: string): IdentityRow | undefined {
    return this.db.prepare('SELECT * FROM identities WHERE id = ?').get(identityId) as
      IdentityRow | undefined;
  }

  /** The identity, if it exists and is not removed or expired. */
  public findActive(identityId: string): IdentityRow | undefined {
    const identity = this.findIdentity(identityId);
    return identity?.expired_at === null ? identity : undefined;
  }

  /** Marks an identity expired and drops everything that only makes sense while it is active. */
  public expireIdentity(identityId: string, now: number): void {
    this.db.prepare('UPDATE identities SET expired_at = ? WHERE id = ?').run(now, identityId);
    this.db.prepare('DELETE FROM sessions WHERE identity_id = ?').run(identityId);
    this.db.prepare('DELETE FROM challenges WHERE identity_id = ?').run(identityId);
    this.db.prepare('DELETE FROM friend_codes WHERE identity_id = ?').run(identityId);
    this.db.prepare('DELETE FROM grants WHERE recipient_identity_id = ?').run(identityId);
    const identity = this.findIdentity(identityId);
    if (identity === undefined) return;
    const active = this.db
      .prepare('SELECT 1 FROM identities WHERE person_id = ? AND expired_at IS NULL')
      .get(identity.person_id);
    if (active === undefined) {
      // the last device is gone: the person can neither confirm nor receive anything
      endFriendshipsOfPerson(this.db, identity.person_id, 'identity_expired', now);
      cancelPendingRequestsOfPerson(this.db, identity.person_id, now);
    }
  }

  private setPersonOwner(personId: string, ownerId: string): void {
    this.db
      .prepare('UPDATE identities SET owner_id = ? WHERE person_id = ?')
      .run(ownerId, personId);
  }

  private ownerOfDeviceToken(deviceToken: string): string {
    const auth = this.owners.authenticate(deviceToken);
    if (auth?.kind !== 'device') throw unauthorized('Invalid device token');
    return auth.ownerId;
  }

  private touch(identityId: string, now: number): void {
    this.db.prepare('UPDATE identities SET last_used_at = ? WHERE id = ?').run(now, identityId);
  }

  private deleteChallenge(challengeId: string): void {
    this.db.prepare('DELETE FROM challenges WHERE id = ?').run(challengeId);
  }
}
