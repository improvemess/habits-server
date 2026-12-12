import { randomUUID } from 'node:crypto';
import { type Clock } from '../clock.js';
import { type Retention } from '../config.js';
import { type Database, transaction } from '../db/database.js';
import { conflict, gone, notFound } from '../errors.js';
import { type EntryInput, type SharePermission, type ShareStatus } from '../schemas.js';
import { type Auth, type DeviceAuth, type ReaderAuth } from './auth.js';
import { dropPendingWriteRequests, revokeReaders } from './friend-lifecycle.js';

interface ShareRow {
  id: string;
  owner_id: string;
  meta: string | null;
  revision: number;
  key_revision: number;
  created_at: number;
  updated_at: number;
  ended_at: number | null;
  owner_last_seen_at: number;
}

interface EntryRow {
  date: string;
  data: string;
  updated_at: number;
  device_id: string;
  revision: number;
}

export interface ShareView {
  id: string;
  ownerId: string;
  status: ShareStatus;
  meta: string | null;
  revision: number;
  keyRevision: number;
  /** What the calling reader may do; null for the owner. */
  permissions: SharePermission[] | null;
  createdAt: number;
  updatedAt: number;
  endedAt: number | null;
  entries: {
    date: string;
    data: string;
    updatedAt: number;
    deviceId: string;
    revision: number;
  }[];
}

export interface ReaderView {
  readerId: string;
  displayName: string | null;
  createdAt: number;
  lastSeenAt: number;
  /** The friendship a grant reader belongs to; null for readers from earlier invite links. */
  friendshipId: string | null;
  identityId: string | null;
  keyRevision: number;
  source: 'invite' | 'grant';
}

const SHARE_SELECT = `
  SELECT s.id, s.owner_id, s.meta, s.revision, s.key_revision, s.created_at, s.updated_at, s.ended_at,
         o.last_seen_at AS owner_last_seen_at
  FROM shares s JOIN owners o ON o.id = s.owner_id`;

/** Shares, their entries and readers. Content is ciphertext only. */
export class ShareService {
  constructor(
    private readonly db: Database,
    private readonly clock: Clock,
    private readonly retention: Retention,
  ) {}

  public create(
    auth: DeviceAuth,
    meta: string,
  ): { id: string; status: ShareStatus; revision: number } {
    const id = randomUUID();
    const now = this.clock();
    this.db
      .prepare(
        `INSERT INTO shares (id, owner_id, meta, revision, created_at, updated_at)
         VALUES (?, ?, ?, 1, ?, ?)`,
      )
      .run(id, auth.ownerId, meta, now, now);
    return { id, status: 'active', revision: 1 };
  }

  public updateMeta(auth: DeviceAuth, shareId: string, meta: string): number {
    return transaction(this.db, () => {
      const share = this.ownedOpenShare(auth, shareId);
      const revision = share.revision + 1;
      this.db
        .prepare('UPDATE shares SET meta = ?, revision = ?, updated_at = ? WHERE id = ?')
        .run(meta, revision, this.clock(), shareId);
      return revision;
    });
  }

  /**
   * Stores entries with last writer wins per day: an entry replaces the stored
   * one only if its `updatedAt` is newer (ties are broken by `deviceId`).
   * Timestamps from the future are clamped to the server time, so a device
   * with a wrong clock cannot pin an entry forever.
   */
  public putEntries(
    auth: DeviceAuth,
    shareId: string,
    entries: EntryInput[],
  ): { accepted: number; ignored: number; revision: number } {
    return transaction(this.db, () => {
      const share = this.ownedOpenShare(auth, shareId);
      const now = this.clock();
      const revision = share.revision + 1;
      const upsert = this.db.prepare(
        `INSERT INTO entries (share_id, date, data, updated_at, device_id, revision)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT (share_id, date) DO UPDATE SET
           data = excluded.data,
           updated_at = excluded.updated_at,
           device_id = excluded.device_id,
           revision = excluded.revision
         WHERE excluded.updated_at > entries.updated_at
            OR (excluded.updated_at = entries.updated_at AND excluded.device_id > entries.device_id)`,
      );
      let accepted = 0;
      for (const entry of entries) {
        const updatedAt = Math.min(Date.parse(entry.updatedAt), now);
        const result = upsert.run(
          shareId,
          entry.date,
          entry.data,
          updatedAt,
          entry.deviceId,
          revision,
        );
        accepted += Number(result.changes);
      }
      if (accepted === 0) return { accepted, ignored: entries.length, revision: share.revision };
      this.db
        .prepare('UPDATE shares SET revision = ?, updated_at = ? WHERE id = ?')
        .run(revision, now, shareId);
      return { accepted, ignored: entries.length - accepted, revision };
    });
  }

  /**
   * Ends the share: meta, entries and pending grants are deleted at once; a tombstone
   * (id, end date) stays so friends learn that it ended. Readers keep their
   * token until the tombstone is cleaned up, but lose their display name.
   */
  public end(auth: DeviceAuth, shareId: string): void {
    transaction(this.db, () => {
      this.ownedOpenShare(auth, shareId);
      this.endShare(shareId, this.clock());
    });
  }

  public get(auth: Auth, shareId: string, since: number): ShareView {
    const share = this.findShare(shareId);
    if (share === undefined || !this.mayRead(auth, share)) throw notFound('Share not found');
    if (auth.kind === 'reader' && auth.keyRevision < share.key_revision) {
      throw conflict('The share key was rotated; wait for a new grant', 'key_rotated');
    }
    const entries =
      share.ended_at === null
        ? (this.db
            .prepare(
              `SELECT date, data, updated_at, device_id, revision FROM entries
               WHERE share_id = ? AND revision > ? ORDER BY date`,
            )
            .all(shareId, since) as unknown as EntryRow[])
        : [];
    return {
      id: share.id,
      ownerId: share.owner_id,
      status: this.status(share),
      meta: share.meta,
      revision: share.revision,
      keyRevision: share.key_revision,
      permissions: auth.kind === 'reader' ? this.readerPermissions(auth.readerId) : null,
      createdAt: share.created_at,
      updatedAt: share.updated_at,
      endedAt: share.ended_at,
      entries: entries.map((row) => ({
        date: row.date,
        data: row.data,
        updatedAt: row.updated_at,
        deviceId: row.device_id,
        revision: row.revision,
      })),
    };
  }

  public listReaders(auth: DeviceAuth, shareId: string): ReaderView[] {
    this.ownedOpenShare(auth, shareId);
    const rows = this.db
      .prepare(
        `SELECT id, display_name, created_at, last_seen_at, friendship_id, identity_id, key_revision
         FROM readers WHERE share_id = ? AND revoked_at IS NULL ORDER BY created_at, rowid`,
      )
      .all(shareId) as unknown as {
      id: string;
      display_name: string | null;
      created_at: number;
      last_seen_at: number;
      friendship_id: string | null;
      identity_id: string | null;
      key_revision: number;
    }[];
    return rows.map((row) => ({
      readerId: row.id,
      displayName: row.display_name,
      createdAt: row.created_at,
      lastSeenAt: row.last_seen_at,
      friendshipId: row.friendship_id,
      identityId: row.identity_id,
      keyRevision: row.key_revision,
      source: row.identity_id === null ? 'invite' : 'grant',
    }));
  }

  public removeReader(auth: DeviceAuth, shareId: string, readerId: string): void {
    transaction(this.db, () => {
      this.ownedOpenShare(auth, shareId);
      const revoked = revokeReaders(
        this.db,
        { column: 'id', value: readerId, shareId },
        'access_removed',
        this.clock(),
      );
      if (revoked === 0) throw notFound('Reader not found');
      // a friend whose last reader of the share was removed also loses the write permission
      this.db
        .prepare(
          `DELETE FROM share_writers
           WHERE share_id = ? AND friendship_id = (SELECT friendship_id FROM readers WHERE id = ?)
             AND NOT EXISTS (SELECT 1 FROM readers r WHERE r.share_id = share_writers.share_id
                             AND r.friendship_id = share_writers.friendship_id
                             AND r.revoked_at IS NULL)`,
        )
        .run(shareId, readerId);
      // neither the removed device nor a friend who lost the permission has pending requests
      this.db
        .prepare(
          `DELETE FROM write_requests
           WHERE share_id = ? AND acked_at IS NULL
             AND (sender_identity_id = (SELECT identity_id FROM readers WHERE id = ?)
               OR friendship_id NOT IN
                 (SELECT friendship_id FROM share_writers WHERE share_id = write_requests.share_id))`,
        )
        .run(shareId, readerId);
    });
  }

  /**
   * Removes the access of one friend to one share: the pending grants of the friend for
   * the share are deleted and its readers are revoked (spec 7.1). Idempotent.
   */
  public revokeFriend(auth: DeviceAuth, shareId: string, friendshipId: string): void {
    transaction(this.db, () => {
      const share = this.findOwnedOpenShare(auth, shareId);
      this.ownedFriendship(auth, friendshipId);
      this.deleteWriter(share.id, friendshipId);
      this.db
        .prepare('DELETE FROM grants WHERE share_id = ? AND friendship_id = ?')
        .run(share.id, friendshipId);
      revokeReaders(
        this.db,
        { column: 'friendship_id', value: friendshipId, shareId: share.id },
        'access_removed',
        this.clock(),
      );
    });
  }

  /** Lets a friend submit write requests for one share. Idempotent. */
  public allowWrite(auth: DeviceAuth, shareId: string, friendshipId: string): void {
    transaction(this.db, () => {
      const share = this.findOwnedOpenShare(auth, shareId);
      if (this.ownedFriendship(auth, friendshipId).state !== 'active') {
        throw gone('This friendship has ended', 'friendship_ended');
      }
      this.db
        .prepare(
          `INSERT INTO share_writers (share_id, friendship_id, created_at) VALUES (?, ?, ?)
           ON CONFLICT (share_id, friendship_id) DO NOTHING`,
        )
        .run(share.id, friendshipId, this.clock());
    });
  }

  /** Makes a friend read-only again for one share. Idempotent. */
  public disallowWrite(auth: DeviceAuth, shareId: string, friendshipId: string): void {
    transaction(this.db, () => {
      const share = this.findOwnedOpenShare(auth, shareId);
      this.ownedFriendship(auth, friendshipId);
      this.deleteWriter(share.id, friendshipId);
    });
  }

  /**
   * Starts key revision `keyRevision` (spec 7.3): replaces the master data, deletes all entries
   * and advances the sync revision. Readers of an older key revision get `key_rotated` from then
   * on; the owner uploads the entries again, encrypted with the new key.
   */
  public rotateKey(
    auth: DeviceAuth,
    shareId: string,
    keyRevision: number,
    meta: string,
  ): { keyRevision: number; revision: number } {
    return transaction(this.db, () => {
      const share = this.findOwnedOpenShare(auth, shareId);
      if (keyRevision !== share.keyRevision + 1) {
        throw conflict(
          'The key revision must be the current one plus one',
          'key_revision_conflict',
        );
      }
      const revision = this.syncRevision(shareId) + 1;
      this.db.prepare('DELETE FROM entries WHERE share_id = ?').run(shareId);
      dropPendingWriteRequests(this.db, { column: 'share_id', value: shareId });
      this.db
        .prepare(
          'UPDATE shares SET meta = ?, key_revision = ?, revision = ?, updated_at = ? WHERE id = ?',
        )
        .run(meta, keyRevision, revision, this.clock(), shareId);
      return { keyRevision, revision };
    });
  }

  /** The friend cancels their own subscription; the token stops working. */
  public unsubscribe(auth: ReaderAuth): void {
    transaction(this.db, () => {
      const reader = this.db
        .prepare('SELECT identity_id FROM readers WHERE id = ?')
        .get(auth.readerId) as { identity_id: string | null } | undefined;
      if (typeof reader?.identity_id === 'string') {
        dropPendingWriteRequests(this.db, {
          column: 'sender_identity_id',
          value: reader.identity_id,
          shareId: auth.shareId,
        });
      }
      this.db.prepare('DELETE FROM readers WHERE id = ?').run(auth.readerId);
    });
  }

  /** Turns a share into a tombstone. Used by `end` and by the cleanup job. */
  public endShare(shareId: string, now: number): void {
    this.db.prepare('DELETE FROM entries WHERE share_id = ?').run(shareId);
    this.db.prepare('DELETE FROM grants WHERE share_id = ?').run(shareId);
    this.db.prepare('DELETE FROM share_writers WHERE share_id = ?').run(shareId);
    this.db.prepare('DELETE FROM write_requests WHERE share_id = ?').run(shareId);
    this.db.prepare('UPDATE readers SET display_name = NULL WHERE share_id = ?').run(shareId);
    this.db
      .prepare(
        'UPDATE shares SET meta = NULL, ended_at = ?, updated_at = ?, revision = revision + 1 WHERE id = ?',
      )
      .run(now, now, shareId);
  }

  /**
   * Like `ownedOpenShare`, with the machine-readable codes of link-less sharing
   * (`share_not_found`, `share_ended`).
   */
  public findOwnedOpenShare(
    auth: DeviceAuth,
    shareId: string,
  ): { id: string; keyRevision: number } {
    const share = this.findShare(shareId);
    if (share?.owner_id !== auth.ownerId) throw notFound('Share not found', 'share_not_found');
    if (share.ended_at !== null) throw gone('Share has ended', 'share_ended');
    return { id: share.id, keyRevision: share.key_revision };
  }

  /** A share that exists and has not ended, for redeeming a grant. */
  public findOpenShare(
    shareId: string,
  ): { id: string; keyRevision: number; status: ShareStatus } | undefined {
    const share = this.findShare(shareId);
    if (share === undefined || share.ended_at !== null) return undefined;
    return { id: share.id, keyRevision: share.key_revision, status: this.status(share) };
  }

  /** The friendship, if a person bound to the owner of the device is part of it. */
  private ownedFriendship(auth: DeviceAuth, friendshipId: string): { state: string } {
    const friendship = this.db
      .prepare('SELECT person_a, person_b, state FROM friendships WHERE id = ?')
      .get(friendshipId) as { person_a: string; person_b: string; state: string } | undefined;
    if (friendship === undefined) {
      throw notFound('Friendship not found', 'friendship_not_found');
    }
    const bound = this.db
      .prepare(
        'SELECT 1 FROM identities WHERE person_id IN (?, ?) AND owner_id = ? AND id = person_id',
      )
      .get(friendship.person_a, friendship.person_b, auth.ownerId);
    if (bound === undefined) {
      throw conflict('Your owner is not part of this friendship', 'owner_not_bound');
    }
    return friendship;
  }

  private deleteWriter(shareId: string, friendshipId: string): void {
    this.db
      .prepare('DELETE FROM share_writers WHERE share_id = ? AND friendship_id = ?')
      .run(shareId, friendshipId);
    dropPendingWriteRequests(this.db, { column: 'friendship_id', value: friendshipId, shareId });
  }

  /** A hint for the client; invite readers have no friendship and can never write. */
  private readerPermissions(readerId: string): SharePermission[] {
    const writer = this.db
      .prepare(
        `SELECT 1 FROM readers r JOIN share_writers w
           ON w.share_id = r.share_id AND w.friendship_id = r.friendship_id
         WHERE r.id = ?`,
      )
      .get(readerId);
    return writer === undefined ? ['read'] : ['read', 'write'];
  }

  private syncRevision(shareId: string): number {
    const row = this.db.prepare('SELECT revision FROM shares WHERE id = ?').get(shareId) as {
      revision: number;
    };
    return row.revision;
  }

  private status(share: ShareRow): ShareStatus {
    if (share.ended_at !== null) return 'ended';
    const idleFor = this.clock() - share.owner_last_seen_at;
    return idleFor >= this.retention.shareInactiveAfter ? 'inactive' : 'active';
  }

  private mayRead(auth: Auth, share: ShareRow): boolean {
    switch (auth.kind) {
      case 'device':
        return share.owner_id === auth.ownerId;
      case 'reader':
        return share.id === auth.shareId;
      case 'identity':
        return false;
    }
  }

  /** The share, if it belongs to the device's owner and has not ended. */
  private ownedOpenShare(auth: DeviceAuth, shareId: string): ShareRow {
    const share = this.findShare(shareId);
    if (share?.owner_id !== auth.ownerId) throw notFound('Share not found');
    if (share.ended_at !== null) throw gone('Share has ended');
    return share;
  }

  private findShare(shareId: string): ShareRow | undefined {
    return this.db.prepare(`${SHARE_SELECT} WHERE s.id = ?`).get(shareId) as ShareRow | undefined;
  }
}
