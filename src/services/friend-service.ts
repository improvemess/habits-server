import { randomUUID } from 'node:crypto';
import { type Clock } from '../clock.js';
import { type FriendsConfig, type Retention } from '../config.js';
import { type Database, transaction } from '../db/database.js';
import { HttpError, conflict, gone, notFound } from '../errors.js';
import { hashSecret, newFriendCode } from '../secrets.js';
import { type IdentityAuth } from './auth.js';
import { endFriendship } from './friend-lifecycle.js';
import { type IdentityRow, type IdentityService } from './identity-service.js';

/** Public keys, fingerprint and label of an identity as friends see it. */
export interface PeerIdentity {
  identityId: string;
  x25519PublicKey: string;
  ed25519PublicKey: string;
  fingerprint: string;
  displayName: string | null;
}

export interface CreatedFriendCode {
  codeId: string;
  code: string;
  fingerprint: string;
  sasCommitment: string | null;
  expiresAt: number;
}

/** The values of the emoji verification (spec 3.8), relayed unchanged and never checked. */
export interface SasExchange {
  commitment: string;
  requesterNonce: string | null;
  issuerNonce: string | null;
}

export interface OpenFriendCode {
  codeId: string;
  displayName: string | null;
  createdAt: number;
  expiresAt: number;
}

export type RequestState = 'pending' | 'accepted' | 'declined' | 'cancelled' | 'expired';

export interface FriendRequestView {
  requestId: string;
  direction: 'incoming' | 'outgoing';
  state: RequestState;
  peer: PeerIdentity;
  sas: SasExchange | null;
  createdAt: number;
  expiresAt: number;
}

export interface FriendshipSummary {
  friendshipId: string;
  state: 'active' | 'ended';
  endedReason: 'removed' | 'identity_expired' | null;
  peer: { personId: string; displayName: string | null; fingerprint: string };
  createdAt: number;
  endedAt: number | null;
}

export interface FriendshipDetail {
  friendshipId: string;
  state: 'active';
  peer: {
    personId: string;
    displayName: string | null;
    devices: {
      identityId: string;
      x25519PublicKey: string;
      ed25519PublicKey: string;
      fingerprint: string;
      endorsement: { endorserIdentityId: string; signature: string } | null;
      state: 'active' | 'expired';
    }[];
  };
}

interface CodeRow {
  id: string;
  identity_id: string;
  display_name: string | null;
  sas_commitment: string | null;
  created_at: number;
  expires_at: number;
  used_at: number | null;
}

interface RequestRow {
  id: string;
  issuer_identity_id: string;
  issuer_person_id: string;
  issuer_display_name: string | null;
  requester_identity_id: string;
  requester_person_id: string;
  requester_display_name: string | null;
  sas_commitment: string | null;
  sas_requester_nonce: string | null;
  sas_issuer_nonce: string | null;
  state: string;
  created_at: number;
  expires_at: number;
  decided_at: number | null;
}

export interface FriendshipRow {
  id: string;
  person_a: string;
  person_b: string;
  name_a: string | null;
  name_b: string | null;
  state: 'active' | 'ended';
  ended_reason: 'removed' | 'identity_expired' | null;
  created_at: number;
  ended_at: number | null;
}

const peerOf = (identity: IdentityRow, displayName: string | null): PeerIdentity => ({
  identityId: identity.id,
  x25519PublicKey: identity.x25519_pub,
  ed25519PublicKey: identity.ed25519_pub,
  fingerprint: identity.fingerprint,
  displayName,
});

const sasOf = (
  commitment: string | null,
  requesterNonce: string | null,
  issuerNonce: string | null,
): SasExchange | null => (commitment === null ? null : { commitment, requesterNonce, issuerNonce });

const rateLimited = (): HttpError =>
  new HttpError(429, 'Too many requests, try again later', 'rate_limited');

/**
 * Friend codes, requests and friendships between persons (docs/link-less-sharing.md
 * section 5). The server relays public keys; humans confirm every request and
 * clients pin the keys.
 */
export class FriendService {
  constructor(
    private readonly db: Database,
    private readonly clock: Clock,
    private readonly retention: Retention,
    private readonly config: FriendsConfig,
    private readonly identities: IdentityService,
  ) {}

  // --- codes ---

  public createCode(
    auth: IdentityAuth,
    displayName: string | undefined,
    ttlHours: number | undefined,
    sasCommitment: string | undefined,
  ): CreatedFriendCode {
    return transaction(this.db, () => {
      const identity = this.activeIdentity(auth.identityId);
      const now = this.clock();
      const open = this.db
        .prepare(
          'SELECT count(*) AS n FROM friend_codes WHERE identity_id = ? AND used_at IS NULL AND expires_at > ?',
        )
        .get(auth.identityId, now) as { n: number };
      if (open.n >= this.config.maxFriendCodesPerIdentity) throw rateLimited();
      const code = newFriendCode();
      const codeId = randomUUID();
      const ttl = ttlHours === undefined ? this.retention.friendCodeTtl : ttlHours * 3_600_000;
      const expiresAt = now + ttl;
      this.db
        .prepare(
          `INSERT INTO friend_codes (id, code_hash, identity_id, display_name, sas_commitment,
             created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          codeId,
          hashSecret(code),
          auth.identityId,
          displayName ?? null,
          sasCommitment ?? null,
          now,
          expiresAt,
        );
      return {
        codeId,
        code,
        fingerprint: identity.fingerprint,
        sasCommitment: sasCommitment ?? null,
        expiresAt,
      };
    });
  }

  public listCodes(auth: IdentityAuth): OpenFriendCode[] {
    const rows = this.db
      .prepare(
        `SELECT id, display_name, created_at, expires_at FROM friend_codes
         WHERE identity_id = ? AND used_at IS NULL AND expires_at > ? ORDER BY created_at, rowid`,
      )
      .all(auth.identityId, this.clock()) as unknown as CodeRow[];
    return rows.map((row) => ({
      codeId: row.id,
      displayName: row.display_name,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
    }));
  }

  public deleteCode(auth: IdentityAuth, codeId: string): void {
    const result = this.db
      .prepare(
        'DELETE FROM friend_codes WHERE id = ? AND identity_id = ? AND used_at IS NULL AND expires_at > ?',
      )
      .run(codeId, auth.identityId, this.clock());
    if (result.changes === 0) throw notFound('Friend code not found', 'friend_code_not_found');
  }

  /** The issuer behind a code, without consuming it. */
  public resolveCode(code: string): {
    issuer: PeerIdentity;
    sasCommitment: string | null;
    expiresAt: number;
  } {
    const row = this.usableCode(code);
    return {
      issuer: peerOf(this.activeIdentity(row.identity_id), row.display_name),
      sasCommitment: row.sas_commitment,
      expiresAt: row.expires_at,
    };
  }

  /** What the landing page may show: the state of a code, derived from its hash. */
  public codeState(code: string): 'valid' | 'used' | 'expired' | 'unknown' {
    const row = this.findCode(code);
    if (row === undefined) return 'unknown';
    if (row.used_at !== null) return 'used';
    return row.expires_at <= this.clock() ? 'expired' : 'valid';
  }

  // --- requests ---

  /** Sends a friend request with a code. The code is single use and consumed here. */
  public createRequest(
    auth: IdentityAuth,
    code: string,
    displayName: string | undefined,
    sasNonce: string | undefined,
  ): { requestId: string; issuer: PeerIdentity; sas: SasExchange | null; expiresAt: number } {
    return transaction(this.db, () => {
      const row = this.usableCode(code);
      const issuer = this.activeIdentity(row.identity_id);
      const requester = this.activeIdentity(auth.identityId);
      if (issuer.person_id === requester.person_id) {
        throw conflict('You cannot befriend yourself', 'cannot_befriend_self');
      }
      if (this.activeFriendship(issuer.person_id, requester.person_id) !== undefined) {
        throw conflict('You are friends already', 'already_friends');
      }
      if (this.countFriends(requester.person_id) >= this.config.maxFriendsPerPerson) {
        throw conflict('Too many friends', 'friend_limit_reached');
      }
      const now = this.clock();
      if (this.countPending(issuer.person_id, now) >= this.config.maxPendingRequests) {
        throw rateLimited();
      }
      const requestId = randomUUID();
      const expiresAt = now + this.retention.friendRequestTtl;
      // Without a commitment there is nothing to verify, so a value is not kept.
      const requesterNonce = row.sas_commitment === null ? null : (sasNonce ?? null);
      this.db
        .prepare(
          `INSERT INTO friend_requests (id, issuer_identity_id, issuer_person_id, issuer_display_name,
             requester_identity_id, requester_person_id, requester_display_name, sas_commitment,
             sas_requester_nonce, state, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
        )
        .run(
          requestId,
          issuer.id,
          issuer.person_id,
          row.display_name,
          requester.id,
          requester.person_id,
          displayName ?? null,
          row.sas_commitment,
          requesterNonce,
          now,
          expiresAt,
        );
      this.db.prepare('UPDATE friend_codes SET used_at = ? WHERE id = ?').run(now, row.id);
      return {
        requestId,
        issuer: peerOf(issuer, row.display_name),
        sas: sasOf(row.sas_commitment, requesterNonce, null),
        expiresAt,
      };
    });
  }

  public listRequests(
    auth: IdentityAuth,
    direction: 'incoming' | 'outgoing' | undefined,
  ): FriendRequestView[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM friend_requests WHERE issuer_person_id = ? OR requester_person_id = ?
         ORDER BY created_at, rowid`,
      )
      .all(auth.personId, auth.personId) as unknown as RequestRow[];
    const views: FriendRequestView[] = [];
    for (const row of rows) {
      const incoming = row.issuer_person_id === auth.personId;
      const view: FriendRequestView['direction'] = incoming ? 'incoming' : 'outgoing';
      if (direction !== undefined && direction !== view) continue;
      const peerId = incoming ? row.requester_identity_id : row.issuer_identity_id;
      const peer = this.identities.findIdentity(peerId);
      if (peer === undefined) continue;
      views.push({
        requestId: row.id,
        direction: view,
        state: this.requestState(row),
        peer: peerOf(peer, incoming ? row.requester_display_name : row.issuer_display_name),
        sas: sasOf(row.sas_commitment, row.sas_requester_nonce, row.sas_issuer_nonce),
        createdAt: row.created_at,
        expiresAt: row.expires_at,
      });
    }
    return views;
  }

  /**
   * Stores the value the issuer reveals for the emoji verification. It can be set only once, and
   * only by the identity that created the code, because only that device committed to it. The
   * server does not check it against the commitment: clients do (spec 3.8).
   */
  public revealSas(auth: IdentityAuth, requestId: string, sasNonce: string): void {
    transaction(this.db, () => {
      const row = this.ownRequest(requestId, (r) => r.issuer_person_id === auth.personId);
      const state = this.requestState(row);
      if (state === 'expired') throw gone('Friend request has expired', 'friend_request_expired');
      // Also after accept, so that a requester is never left without the value.
      if (state !== 'pending' && state !== 'accepted') {
        throw conflict('Friend request is not pending', 'friend_request_not_pending');
      }
      if (
        row.issuer_identity_id !== auth.identityId ||
        row.sas_commitment === null ||
        row.sas_requester_nonce === null
      ) {
        throw conflict('No emoji verification for this request', 'sas_unavailable');
      }
      if (row.sas_issuer_nonce !== null && row.sas_issuer_nonce !== sasNonce) {
        throw conflict('Another value was revealed already', 'sas_already_revealed');
      }
      this.db
        .prepare('UPDATE friend_requests SET sas_issuer_nonce = ? WHERE id = ?')
        .run(sasNonce, row.id);
    });
  }

  /** The issuer confirms: the friendship becomes active. */
  public acceptRequest(
    auth: IdentityAuth,
    requestId: string,
  ): { friendshipId: string; peer: PeerIdentity } {
    return transaction(this.db, () => {
      const row = this.pendingRequest(requestId, (r) => r.issuer_person_id === auth.personId);
      const requester = this.identities.findIdentity(row.requester_identity_id);
      if (requester === undefined || this.identities.findActive(requester.id) === undefined) {
        throw gone('The requester identity has expired', 'identity_expired');
      }
      if (this.activeFriendship(row.issuer_person_id, row.requester_person_id) !== undefined) {
        throw conflict('You are friends already', 'already_friends');
      }
      if (
        this.countFriends(row.issuer_person_id) >= this.config.maxFriendsPerPerson ||
        this.countFriends(row.requester_person_id) >= this.config.maxFriendsPerPerson
      ) {
        throw conflict('Too many friends', 'friend_limit_reached');
      }
      const now = this.clock();
      const friendshipId = randomUUID();
      this.db
        .prepare(
          `INSERT INTO friendships (id, person_a, person_b, name_a, name_b, state, created_at)
           VALUES (?, ?, ?, ?, ?, 'active', ?)`,
        )
        .run(
          friendshipId,
          row.issuer_person_id,
          row.requester_person_id,
          row.issuer_display_name,
          row.requester_display_name,
          now,
        );
      this.decide(row.id, 'accepted', now);
      return { friendshipId, peer: peerOf(requester, row.requester_display_name) };
    });
  }

  public declineRequest(auth: IdentityAuth, requestId: string): void {
    transaction(this.db, () => {
      const row = this.pendingRequest(requestId, (r) => r.issuer_person_id === auth.personId);
      this.decide(row.id, 'declined', this.clock());
    });
  }

  public cancelRequest(auth: IdentityAuth, requestId: string): void {
    transaction(this.db, () => {
      const row = this.pendingRequest(requestId, (r) => r.requester_person_id === auth.personId);
      this.decide(row.id, 'cancelled', this.clock());
    });
  }

  // --- friendships ---

  public listFriendships(auth: IdentityAuth): FriendshipSummary[] {
    const rows = this.db
      .prepare(
        'SELECT * FROM friendships WHERE person_a = ? OR person_b = ? ORDER BY created_at, rowid',
      )
      .all(auth.personId, auth.personId) as unknown as FriendshipRow[];
    return rows.map((row) => {
      const peerPersonId = this.peerPerson(row, auth.personId);
      return {
        friendshipId: row.id,
        state: row.state,
        endedReason: row.ended_reason,
        peer: {
          personId: peerPersonId,
          displayName: this.peerName(row, auth.personId),
          fingerprint: this.identities.findIdentity(peerPersonId)?.fingerprint ?? '',
        },
        createdAt: row.created_at,
        endedAt: row.ended_at,
      };
    });
  }

  /** The peer person and its devices; `friendship_ended` once the friendship is over. */
  public getFriendship(auth: IdentityAuth, friendshipId: string): FriendshipDetail {
    const row = this.activeFriendshipOf(auth, friendshipId);
    const peerPersonId = this.peerPerson(row, auth.personId);
    const devices = this.db
      .prepare('SELECT * FROM identities WHERE person_id = ? ORDER BY created_at, rowid')
      .all(peerPersonId) as unknown as IdentityRow[];
    return {
      friendshipId: row.id,
      state: 'active',
      peer: {
        personId: peerPersonId,
        displayName: this.peerName(row, auth.personId),
        devices: devices.map((device) => ({
          identityId: device.id,
          x25519PublicKey: device.x25519_pub,
          ed25519PublicKey: device.ed25519_pub,
          fingerprint: device.fingerprint,
          endorsement:
            device.endorsed_by === null || device.endorsement === null
              ? null
              : { endorserIdentityId: device.endorsed_by, signature: device.endorsement },
          state: device.expired_at === null ? 'active' : 'expired',
        })),
      },
    };
  }

  /** Either person removes the friend. */
  public removeFriendship(auth: IdentityAuth, friendshipId: string): void {
    transaction(this.db, () => {
      const row = this.activeFriendshipOf(auth, friendshipId);
      endFriendship(this.db, row.id, 'removed', this.clock());
    });
  }

  // --- helpers ---

  /** The friendship if it exists, belongs to the caller's person and is active. */
  private activeFriendshipOf(auth: IdentityAuth, friendshipId: string): FriendshipRow {
    const row = this.db.prepare('SELECT * FROM friendships WHERE id = ?').get(friendshipId) as
      FriendshipRow | undefined;
    if (row === undefined || (row.person_a !== auth.personId && row.person_b !== auth.personId)) {
      throw notFound('Friendship not found', 'friendship_not_found');
    }
    if (row.state === 'ended') throw gone('This friendship has ended', 'friendship_ended');
    return row;
  }

  private peerPerson(row: FriendshipRow, personId: string): string {
    return row.person_a === personId ? row.person_b : row.person_a;
  }

  private peerName(row: FriendshipRow, personId: string): string | null {
    return row.person_a === personId ? row.name_b : row.name_a;
  }

  private activeFriendship(personA: string, personB: string): FriendshipRow | undefined {
    return this.db
      .prepare(
        `SELECT * FROM friendships WHERE state = 'active'
           AND ((person_a = ? AND person_b = ?) OR (person_a = ? AND person_b = ?))`,
      )
      .get(personA, personB, personB, personA) as FriendshipRow | undefined;
  }

  private countFriends(personId: string): number {
    const row = this.db
      .prepare(
        "SELECT count(*) AS n FROM friendships WHERE state = 'active' AND (person_a = ? OR person_b = ?)",
      )
      .get(personId, personId) as { n: number };
    return row.n;
  }

  private countPending(issuerPersonId: string, now: number): number {
    const row = this.db
      .prepare(
        "SELECT count(*) AS n FROM friend_requests WHERE issuer_person_id = ? AND state = 'pending' AND expires_at > ?",
      )
      .get(issuerPersonId, now) as { n: number };
    return row.n;
  }

  private findCode(code: string): CodeRow | undefined {
    return this.db
      .prepare('SELECT * FROM friend_codes WHERE code_hash = ?')
      .get(hashSecret(code)) as CodeRow | undefined;
  }

  /** The code if it exists, is unused and not expired; otherwise the matching error. */
  private usableCode(code: string): CodeRow {
    const row = this.findCode(code);
    if (row === undefined) throw notFound('Friend code not found', 'friend_code_not_found');
    if (row.used_at !== null) throw gone('Friend code was already used', 'friend_code_used');
    if (row.expires_at <= this.clock())
      throw gone('Friend code has expired', 'friend_code_expired');
    return row;
  }

  private activeIdentity(identityId: string): IdentityRow {
    const identity = this.identities.findActive(identityId);
    if (identity === undefined) throw gone('This identity has expired', 'identity_expired');
    return identity;
  }

  private requestState(row: RequestRow): RequestState {
    if (row.state === 'pending' && row.expires_at <= this.clock()) return 'expired';
    return row.state as RequestState;
  }

  /** A request of the caller; anybody else's is unknown. */
  private ownRequest(requestId: string, mine: (row: RequestRow) => boolean): RequestRow {
    const row = this.db.prepare('SELECT * FROM friend_requests WHERE id = ?').get(requestId) as
      RequestRow | undefined;
    if (row === undefined || !mine(row)) {
      throw notFound('Friend request not found', 'friend_request_not_found');
    }
    return row;
  }

  /** A request the caller may decide on, which is still pending. */
  private pendingRequest(requestId: string, mine: (row: RequestRow) => boolean): RequestRow {
    const row = this.ownRequest(requestId, mine);
    const state = this.requestState(row);
    if (state === 'expired') throw gone('Friend request has expired', 'friend_request_expired');
    if (state !== 'pending') {
      throw conflict('Friend request is not pending', 'friend_request_not_pending');
    }
    return row;
  }

  private decide(
    requestId: string,
    state: 'accepted' | 'declined' | 'cancelled',
    now: number,
  ): void {
    this.db
      .prepare('UPDATE friend_requests SET state = ?, decided_at = ? WHERE id = ?')
      .run(state, now, requestId);
  }
}
