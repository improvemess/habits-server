import { randomUUID } from 'node:crypto';
import { type Clock } from '../clock.js';
import { type Retention } from '../config.js';
import {
  grantSignatureMessage,
  isGrantShape,
  isSignatureShape,
  verifySignature,
} from '../crypto/identity-crypto.js';
import { type Database, transaction } from '../db/database.js';
import { HttpError, badRequest, conflict, gone, notFound, unauthorized } from '../errors.js';
import { READER_TOKEN_PREFIX, hashSecret, newToken } from '../secrets.js';
import { type DeviceAuth, type IdentityAuth } from './auth.js';
import { revokeReaders } from './friend-lifecycle.js';
import { type FriendshipRow } from './friend-service.js';
import { type IdentityService } from './identity-service.js';
import { type ShareService } from './share-service.js';
import { type ShareStatus } from '../schemas.js';

/** At most this many undelivered grants wait for one device (also the page size of the inbox). */
export const INBOX_LIMIT = 200;

export interface GrantInput {
  identityId: string;
  grant: string;
  signature: string;
}

export interface CreatedGrant {
  grantId: string;
  identityId: string;
  expiresAt: number;
}

export interface ShareGrantView {
  grantId: string;
  friendshipId: string;
  identityId: string;
  keyRevision: number;
  createdAt: number;
  expiresAt: number;
}

export interface InboxItem {
  grantId: string;
  friendshipId: string;
  shareId: string;
  keyRevision: number;
  grant: string;
  senderIdentityId: string;
  senderSignature: string;
  createdAt: number;
  expiresAt: number;
}

export interface RedeemedGrant {
  shareId: string;
  readerId: string;
  readerToken: string;
  keyRevision: number;
  status: ShareStatus;
}

interface GrantRow {
  id: string;
  friendship_id: string;
  share_id: string;
  recipient_identity_id: string;
  sender_identity_id: string;
  key_revision: number;
  sealed: string;
  signature: string;
  created_at: number;
  expires_at: number;
  redeemed_at: number | null;
}

type RedeemOutcome = { rotated: true } | { rotated: false; redeemed: RedeemedGrant };

/**
 * Sealed share keys that a sharer uploads for a friend's device, and the redemption of
 * them into a reader token (docs/link-less-sharing.md section 6). A grant is opaque
 * ciphertext to the server; it checks who may send it, to whom and the sender signature.
 */
export class GrantService {
  constructor(
    private readonly db: Database,
    private readonly clock: Clock,
    private readonly retention: Retention,
    private readonly identities: IdentityService,
    private readonly shares: ShareService,
  ) {}

  /** Stores grants for the devices of a friend. A pending grant of the same share and device is replaced. */
  public createGrants(
    auth: DeviceAuth,
    serverUrl: string,
    friendshipId: string,
    input: {
      shareId: string;
      keyRevision: number;
      senderIdentityId: string;
      grants: GrantInput[];
    },
  ): CreatedGrant[] {
    for (const item of input.grants) {
      if (!isGrantShape(item.grant) || !isSignatureShape(item.signature)) {
        throw badRequest('A grant or signature has the wrong shape', 'grant_invalid');
      }
    }
    return transaction(this.db, () => {
      const share = this.shares.findOwnedOpenShare(auth, input.shareId);
      const sender = this.identities.findIdentity(input.senderIdentityId);
      if (sender === undefined) throw notFound('Identity not found', 'identity_not_found');
      if (sender.expired_at !== null) throw identityExpired();
      if (sender.owner_id !== auth.ownerId) {
        throw conflict('The sending identity is not bound to this owner', 'owner_not_bound');
      }
      const friendship = this.friendshipOf(friendshipId, sender.person_id);
      if (friendship.state === 'ended') {
        // the friend has no active device left: tell the sharer that the identity is gone
        throw friendship.ended_reason === 'identity_expired'
          ? identityExpired()
          : gone('This friendship has ended', 'friendship_ended');
      }
      if (input.keyRevision !== share.keyRevision) {
        throw conflict('The key revision is not the current one', 'key_revision_conflict');
      }
      const peerPerson =
        friendship.person_a === sender.person_id ? friendship.person_b : friendship.person_a;

      const now = this.clock();
      const expiresAt = now + this.retention.grant;
      const created: CreatedGrant[] = [];
      for (const item of input.grants) {
        const recipient = this.identities.findIdentity(item.identityId);
        if (recipient?.person_id !== peerPerson) {
          throw notFound('Identity not found', 'identity_not_found');
        }
        if (recipient.expired_at !== null) throw identityExpired();
        const message = grantSignatureMessage(
          serverUrl,
          share.id,
          input.keyRevision,
          sender.fingerprint,
          recipient.fingerprint,
          item.grant,
        );
        if (!verifySignature(sender.ed25519_pub, message, item.signature)) {
          throw unauthorized('Grant signature does not verify', 'signature_invalid');
        }
        this.db
          .prepare(
            'DELETE FROM grants WHERE share_id = ? AND recipient_identity_id = ? AND redeemed_at IS NULL',
          )
          .run(share.id, recipient.id);
        if (this.pendingCount(recipient.id, now) >= INBOX_LIMIT) {
          throw new HttpError(429, 'Too many pending grants for this device', 'rate_limited');
        }
        const grantId = randomUUID();
        this.db
          .prepare(
            `INSERT INTO grants (id, friendship_id, share_id, recipient_identity_id, sender_identity_id,
               key_revision, sealed, signature, created_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(
            grantId,
            friendship.id,
            share.id,
            recipient.id,
            sender.id,
            input.keyRevision,
            item.grant,
            item.signature,
            now,
            expiresAt,
          );
        created.push({ grantId, identityId: recipient.id, expiresAt });
      }
      return created;
    });
  }

  /** The owner's view of the pending grants of a share; the ciphertext is not returned. */
  public listShareGrants(auth: DeviceAuth, shareId: string): ShareGrantView[] {
    const share = this.shares.findOwnedOpenShare(auth, shareId);
    const rows = this.db
      .prepare(
        `SELECT * FROM grants WHERE share_id = ? AND redeemed_at IS NULL AND expires_at > ?
         ORDER BY created_at, rowid`,
      )
      .all(share.id, this.clock()) as unknown as GrantRow[];
    return rows.map((row) => ({
      grantId: row.id,
      friendshipId: row.friendship_id,
      identityId: row.recipient_identity_id,
      keyRevision: row.key_revision,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
    }));
  }

  /** The undelivered grants for the calling device, oldest first. */
  public inbox(auth: IdentityAuth): InboxItem[] {
    const rows = this.db
      .prepare(
        `SELECT g.* FROM grants g JOIN friendships f ON f.id = g.friendship_id
         WHERE g.recipient_identity_id = ? AND g.redeemed_at IS NULL AND g.expires_at > ?
           AND f.state = 'active'
         ORDER BY g.created_at, g.rowid LIMIT ?`,
      )
      .all(auth.identityId, this.clock(), INBOX_LIMIT) as unknown as GrantRow[];
    return rows.map((row) => ({
      grantId: row.id,
      friendshipId: row.friendship_id,
      shareId: row.share_id,
      keyRevision: row.key_revision,
      grant: row.sealed,
      senderIdentityId: row.sender_identity_id,
      senderSignature: row.signature,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
    }));
  }

  /**
   * Single use: deletes the ciphertext and issues a reader token for the device, bound to the
   * key revision of the grant. A reader the device already had for the share is replaced.
   */
  public redeem(
    auth: IdentityAuth,
    grantId: string,
    displayName: string | undefined,
  ): RedeemedGrant {
    const outcome = transaction(this.db, (): RedeemOutcome => {
      const row = this.ownGrant(auth, grantId);
      if (row.redeemed_at !== null) {
        throw gone('Grant was already redeemed', 'grant_already_redeemed');
      }
      const now = this.clock();
      if (row.expires_at <= now) throw gone('Grant has expired', 'grant_expired');
      const friendship = this.db
        .prepare('SELECT * FROM friendships WHERE id = ?')
        .get(row.friendship_id) as FriendshipRow | undefined;
      if (friendship?.state !== 'active') {
        throw gone('This friendship has ended', 'friendship_ended');
      }
      const share = this.shares.findOpenShare(row.share_id);
      if (share === undefined) throw gone('Share has ended', 'share_ended');
      if (share.keyRevision !== row.key_revision) {
        this.db.prepare('DELETE FROM grants WHERE id = ?').run(row.id);
        return { rotated: true };
      }
      const name =
        displayName ??
        (friendship.person_a === auth.personId ? friendship.name_a : friendship.name_b);
      const readerId = randomUUID();
      const readerToken = newToken(READER_TOKEN_PREFIX);
      // a re-grant replaces the reader token of the device; the old one answers `access_revoked`
      revokeReaders(
        this.db,
        { column: 'identity_id', value: auth.identityId, shareId: share.id },
        'regranted',
        now,
      );
      this.db
        .prepare(
          `INSERT INTO readers (id, share_id, token_hash, display_name, created_at, last_seen_at,
             identity_id, friendship_id, key_revision)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          readerId,
          share.id,
          hashSecret(readerToken),
          name ?? null,
          now,
          now,
          auth.identityId,
          friendship.id,
          row.key_revision,
        );
      this.db
        .prepare("UPDATE grants SET redeemed_at = ?, sealed = '', signature = '' WHERE id = ?")
        .run(now, row.id);
      return {
        rotated: false,
        redeemed: {
          shareId: share.id,
          readerId,
          readerToken,
          keyRevision: row.key_revision,
          status: share.status,
        },
      };
    });
    if (outcome.rotated) {
      throw conflict('The share moved to a newer key; wait for a new grant', 'key_rotated');
    }
    return outcome.redeemed;
  }

  /** The recipient throws away a grant it cannot or does not want to use. */
  public discard(auth: IdentityAuth, grantId: string): void {
    const row = this.ownGrant(auth, grantId);
    this.db.prepare('DELETE FROM grants WHERE id = ?').run(row.id);
  }

  private ownGrant(auth: IdentityAuth, grantId: string): GrantRow {
    const row = this.db.prepare('SELECT * FROM grants WHERE id = ?').get(grantId) as
      GrantRow | undefined;
    if (row?.recipient_identity_id !== auth.identityId) {
      throw notFound('Grant not found', 'grant_not_found');
    }
    return row;
  }

  /** The friendship if the person takes part in it; otherwise it does not exist for them. */
  private friendshipOf(friendshipId: string, personId: string): FriendshipRow {
    const row = this.db.prepare('SELECT * FROM friendships WHERE id = ?').get(friendshipId) as
      FriendshipRow | undefined;
    if (row === undefined || (row.person_a !== personId && row.person_b !== personId)) {
      throw notFound('Friendship not found', 'friendship_not_found');
    }
    return row;
  }

  private pendingCount(identityId: string, now: number): number {
    const row = this.db
      .prepare(
        `SELECT count(*) AS n FROM grants
         WHERE recipient_identity_id = ? AND redeemed_at IS NULL AND expires_at > ?`,
      )
      .get(identityId, now) as { n: number };
    return row.n;
  }
}

const identityExpired = (): HttpError =>
  gone('This identity has expired or was removed', 'identity_expired');
