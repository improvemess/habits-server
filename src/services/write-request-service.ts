import { randomUUID } from 'node:crypto';
import { type Clock } from '../clock.js';
import { type FriendsConfig } from '../config.js';
import {
  verifySignature,
  writeAckSignatureMessage,
  writeSignatureMessage,
} from '../crypto/identity-crypto.js';
import { type Database, transaction } from '../db/database.js';
import { HttpError, conflict, gone, notFound, unauthorized } from '../errors.js';
import { type DeviceAuth, type IdentityAuth } from './auth.js';
import { type IdentityRow, type IdentityService } from './identity-service.js';

/** Page size of the owner's list of pending requests. */
export const PENDING_LIMIT = 200;

const HOUR_MS = 60 * 60 * 1000;

export interface WriteRequestInput {
  requestId: string;
  keyRevision: number;
  payload: string;
  signature: string;
}

export interface WriteAckInput {
  signerIdentityId: string;
  keyRevision: number;
  payload: string;
  signature: string;
}

export interface WriteRequestView extends WriteRequestInput {
  writeRequestId: string;
  shareId: string;
  friendshipId: string;
  senderIdentityId: string;
  createdAt: number;
  ack: (WriteAckInput & { ackedAt: number }) | null;
}

interface WriteRequestRow {
  id: string;
  share_id: string;
  request_id: string;
  sender_identity_id: string;
  friendship_id: string;
  key_revision: number;
  payload: string;
  signature: string;
  created_at: number;
  ack_identity_id: string | null;
  ack_key_revision: number | null;
  ack_payload: string | null;
  ack_signature: string | null;
  acked_at: number | null;
}

interface ShareState {
  owner_id: string;
  key_revision: number;
  ended_at: number | null;
}

/** The reader of a friend's device that may write, with the persons of its friendship. */
interface Writer {
  friendship_id: string;
  key_revision: number;
  person_a: string;
  person_b: string;
}

/**
 * Relays write requests of friends to the owner's devices and their acknowledgements back
 * (docs/link-less-sharing.md section 17). Both are ciphertext to the server; it checks who may
 * send them and their signatures. The owner's device decides what is applied.
 */
export class WriteRequestService {
  constructor(
    private readonly db: Database,
    private readonly clock: Clock,
    private readonly limits: FriendsConfig,
    private readonly identities: IdentityService,
  ) {}

  /** Stores a request; repeating a `requestId` returns the stored one with `created: false`. */
  public submit(
    auth: IdentityAuth,
    serverUrl: string,
    shareId: string,
    input: WriteRequestInput,
  ): { created: boolean; request: WriteRequestView } {
    return transaction(this.db, () => {
      const stored = this.db
        .prepare('SELECT * FROM write_requests WHERE share_id = ? AND request_id = ?')
        .get(shareId, input.requestId) as WriteRequestRow | undefined;
      if (stored !== undefined) {
        if (stored.sender_identity_id !== auth.identityId) {
          throw conflict('This requestId is already used in this share', 'request_id_conflict');
        }
        return { created: false, request: view(stored) };
      }

      const share = this.findShare(shareId);
      if (share !== undefined && share.ended_at !== null) {
        throw gone('Share has ended', 'share_ended');
      }
      const writer = this.findWriter(auth, shareId);
      if (share === undefined || writer === undefined) {
        throw new HttpError(403, 'You may not write to this share', 'write_not_allowed');
      }
      if (writer.key_revision !== share.key_revision || input.keyRevision !== share.key_revision) {
        throw conflict('The share key was rotated', 'key_rotated');
      }

      const sender = this.identity(auth.identityId);
      const owner = this.identity(peerOf(writer, auth.personId));
      const message = writeSignatureMessage(
        serverUrl,
        shareId,
        input.keyRevision,
        sender.fingerprint,
        owner.fingerprint,
        input.requestId,
        input.payload,
      );
      if (!verifySignature(sender.ed25519_pub, message, input.signature)) {
        throw unauthorized('Write request signature does not verify', 'signature_invalid');
      }
      this.checkLimits(auth, shareId);

      const row: WriteRequestRow = {
        id: randomUUID(),
        share_id: shareId,
        request_id: input.requestId,
        sender_identity_id: auth.identityId,
        friendship_id: writer.friendship_id,
        key_revision: input.keyRevision,
        payload: input.payload,
        signature: input.signature,
        created_at: this.clock(),
        ack_identity_id: null,
        ack_key_revision: null,
        ack_payload: null,
        ack_signature: null,
        acked_at: null,
      };
      this.db
        .prepare(
          `INSERT INTO write_requests (id, share_id, request_id, sender_identity_id, friendship_id,
             key_revision, payload, signature, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          row.id,
          row.share_id,
          row.request_id,
          row.sender_identity_id,
          row.friendship_id,
          row.key_revision,
          row.payload,
          row.signature,
          row.created_at,
        );
      return { created: true, request: view(row) };
    });
  }

  /** The caller's own requests of a share with their answers, oldest first. */
  public listOwn(auth: IdentityAuth, shareId: string): WriteRequestView[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM write_requests WHERE share_id = ? AND sender_identity_id = ?
         ORDER BY created_at, rowid`,
      )
      .all(shareId, auth.identityId) as unknown as WriteRequestRow[];
    return rows.map(view);
  }

  /** The unanswered requests of all shares of the owner, oldest first. */
  public listPending(auth: DeviceAuth): WriteRequestView[] {
    const rows = this.db
      .prepare(
        `SELECT w.* FROM write_requests w JOIN shares s ON s.id = w.share_id
         WHERE s.owner_id = ? AND w.acked_at IS NULL
         ORDER BY w.created_at, w.rowid LIMIT ?`,
      )
      .all(auth.ownerId, PENDING_LIMIT) as unknown as WriteRequestRow[];
    return rows.map(view);
  }

  /**
   * Stores the answer of an owner device. The first one wins; only the identity that gave it
   * may replace it (that is how `undone` arrives).
   */
  public acknowledge(
    auth: DeviceAuth,
    serverUrl: string,
    writeRequestId: string,
    input: WriteAckInput,
  ): void {
    transaction(this.db, () => {
      const row = this.db
        .prepare('SELECT * FROM write_requests WHERE id = ?')
        .get(writeRequestId) as WriteRequestRow | undefined;
      const share = row === undefined ? undefined : this.findShare(row.share_id);
      if (row === undefined || share?.owner_id !== auth.ownerId) {
        throw notFound('Write request not found', 'write_request_not_found');
      }
      const sender = this.identity(row.sender_identity_id);
      const signer = this.identities.findActive(input.signerIdentityId);
      // the signer must be a device of the other person of the friendship, bound to this owner
      if (
        signer?.owner_id !== auth.ownerId ||
        signer.person_id !== this.peerInFriendship(row.friendship_id, sender.person_id)
      ) {
        throw conflict('The signing identity may not answer this request', 'owner_not_bound');
      }
      if (input.keyRevision !== share.key_revision) {
        throw conflict('The key revision is not the current one', 'key_revision_conflict');
      }
      const message = writeAckSignatureMessage(
        serverUrl,
        row.share_id,
        input.keyRevision,
        signer.fingerprint,
        sender.fingerprint,
        row.request_id,
        input.payload,
      );
      if (!verifySignature(signer.ed25519_pub, message, input.signature)) {
        throw unauthorized('Acknowledgement signature does not verify', 'signature_invalid');
      }
      if (row.ack_identity_id !== null && row.ack_identity_id !== signer.id) {
        throw conflict('Another device answered this request first', 'write_already_acked');
      }
      this.db
        .prepare(
          `UPDATE write_requests SET ack_identity_id = ?, ack_key_revision = ?, ack_payload = ?,
             ack_signature = ?, acked_at = ? WHERE id = ?`,
        )
        .run(signer.id, input.keyRevision, input.payload, input.signature, this.clock(), row.id);
    });
  }

  private checkLimits(auth: IdentityAuth, shareId: string): void {
    const count = (where: string, ...values: (string | number)[]): number =>
      (
        this.db
          .prepare(`SELECT count(*) AS n FROM write_requests WHERE share_id = ? AND ${where}`)
          .get(shareId, ...values) as { n: number }
      ).n;
    if (count('acked_at IS NULL') >= this.limits.maxPendingWriteRequests) {
      throw new HttpError(429, 'Too many pending write requests for this share', 'rate_limited');
    }
    const recent = count(
      'sender_identity_id = ? AND created_at > ?',
      auth.identityId,
      this.clock() - HOUR_MS,
    );
    if (recent >= this.limits.writesPerHour) {
      throw new HttpError(429, 'Too many write requests, try again later', 'rate_limited');
    }
  }

  private findShare(shareId: string): ShareState | undefined {
    return this.db
      .prepare('SELECT owner_id, key_revision, ended_at FROM shares WHERE id = ?')
      .get(shareId) as ShareState | undefined;
  }

  /**
   * The non-revoked grant reader of the calling device for the share, if its friendship is active
   * and has the write permission. The permission alone is not enough: it outlives key rotation,
   * reader expiry and unsubscribing.
   */
  private findWriter(auth: IdentityAuth, shareId: string): Writer | undefined {
    return this.db
      .prepare(
        `SELECT r.friendship_id, r.key_revision, f.person_a, f.person_b
         FROM readers r
         JOIN share_writers w ON w.share_id = r.share_id AND w.friendship_id = r.friendship_id
         JOIN friendships f ON f.id = r.friendship_id AND f.state = 'active'
         WHERE r.share_id = ? AND r.identity_id = ? AND r.revoked_at IS NULL`,
      )
      .get(shareId, auth.identityId) as Writer | undefined;
  }

  private peerInFriendship(friendshipId: string, personId: string): string {
    const persons = this.db
      .prepare('SELECT person_a, person_b FROM friendships WHERE id = ?')
      .get(friendshipId) as { person_a: string; person_b: string };
    return peerOf(persons, personId);
  }

  /** An identity that is referred to by a friendship or request, so its row exists. */
  private identity(identityId: string): IdentityRow {
    const identity = this.identities.findIdentity(identityId);
    if (identity === undefined) throw new Error(`Identity ${identityId} is missing`);
    return identity;
  }
}

const peerOf = (persons: { person_a: string; person_b: string }, personId: string): string =>
  persons.person_a === personId ? persons.person_b : persons.person_a;

function view(row: WriteRequestRow): WriteRequestView {
  return {
    writeRequestId: row.id,
    shareId: row.share_id,
    friendshipId: row.friendship_id,
    senderIdentityId: row.sender_identity_id,
    requestId: row.request_id,
    keyRevision: row.key_revision,
    payload: row.payload,
    signature: row.signature,
    createdAt: row.created_at,
    ack:
      row.acked_at === null
        ? null
        : {
            signerIdentityId: row.ack_identity_id ?? '',
            keyRevision: row.ack_key_revision ?? 0,
            payload: row.ack_payload ?? '',
            signature: row.ack_signature ?? '',
            ackedAt: row.acked_at,
          },
  };
}
