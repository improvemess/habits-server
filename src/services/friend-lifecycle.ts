import { type Database } from '../db/database.js';

/** Why a reader token stopped working; kept next to the tombstone, never shown with content. */
export type RevokedReason =
  'friendship_removed' | 'identity_expired' | 'access_removed' | 'regranted';

/** Tombstone reason of a reader removed by retention; its token answers `reader_expired`. */
export const EXPIRED_REASON = 'expired';

/** What a revocation selects: the readers whose `column` equals `value`, optionally of one share. */
export interface ReaderSelector {
  column: 'friendship_id' | 'id' | 'identity_id';
  value: string;
  shareId?: string;
}

/**
 * Revokes the selected readers: the row stays as a tombstone with the token hash and the
 * reason only, so the token answers `access_revoked` until the tombstone is cleaned up.
 * Returns how many readers were revoked.
 */
export function revokeReaders(
  db: Database,
  selector: ReaderSelector,
  reason: RevokedReason,
  now: number,
): number {
  const result = db
    .prepare(
      `UPDATE readers SET revoked_at = ?, revoked_reason = ?, display_name = NULL
       WHERE revoked_at IS NULL AND ${selector.column} = ? AND (? IS NULL OR share_id = ?)`,
    )
    .run(now, reason, selector.value, selector.shareId ?? null, selector.shareId ?? null);
  return Number(result.changes);
}

/** Drops the unanswered write requests whose `column` equals `value`, optionally of one share. */
export function dropPendingWriteRequests(
  db: Database,
  selector: {
    column: 'share_id' | 'friendship_id' | 'sender_identity_id';
    value: string;
    shareId?: string;
  },
): void {
  db.prepare(
    `DELETE FROM write_requests
     WHERE acked_at IS NULL AND ${selector.column} = ? AND (? IS NULL OR share_id = ?)`,
  ).run(selector.value, selector.shareId ?? null, selector.shareId ?? null);
}

/**
 * Turns the readers that were not used since `unusedSince` into tombstones. A reader of a grant
 * counts as used while its device identity is used (spec section 11). Returns how many expired.
 */
export function expireUnusedReaders(db: Database, unusedSince: number, now: number): number {
  const result = db
    .prepare(
      `UPDATE readers SET revoked_at = ?, revoked_reason = ?, display_name = NULL
       WHERE revoked_at IS NULL AND last_seen_at <= ?
         AND NOT EXISTS (SELECT 1 FROM identities i
                         WHERE i.id = readers.identity_id AND i.last_used_at > ?)`,
    )
    .run(now, EXPIRED_REASON, unusedSince, unusedSince);
  return Number(result.changes);
}

export type EndedReason = 'removed' | 'identity_expired';

/**
 * Ends one active friendship. Both persons keep seeing it as a tombstone for
 * `TOMBSTONE_RETENTION_DAYS`. Returns false if it was not active.
 */
export function endFriendship(
  db: Database,
  friendshipId: string,
  reason: EndedReason,
  now: number,
): boolean {
  const result = db
    .prepare(
      `UPDATE friendships SET state = 'ended', ended_reason = ?, ended_at = ?
       WHERE id = ? AND state = 'active'`,
    )
    .run(reason, now, friendshipId);
  if (result.changes === 0) return false;
  // grants between the two persons must not be redeemable any more
  db.prepare('DELETE FROM grants WHERE friendship_id = ?').run(friendshipId);
  db.prepare('DELETE FROM share_writers WHERE friendship_id = ?').run(friendshipId);
  // the answered ones go too
  db.prepare('DELETE FROM write_requests WHERE friendship_id = ?').run(friendshipId);
  // an ended friendship takes the readers of both directions with it at once (spec 7.2)
  revokeReaders(
    db,
    { column: 'friendship_id', value: friendshipId },
    reason === 'removed' ? 'friendship_removed' : 'identity_expired',
    now,
  );
  return true;
}

/** Ends every active friendship of a person, e.g. when its last device is gone. */
function endFriendshipsOfPerson(
  db: Database,
  personId: string,
  reason: EndedReason,
  now: number,
): void {
  const rows = db
    .prepare("SELECT id FROM friendships WHERE state = 'active' AND (person_a = ? OR person_b = ?)")
    .all(personId, personId) as { id: string }[];
  for (const row of rows) endFriendship(db, row.id, reason, now);
}

/** Cancels the pending requests in which the person takes part, in either role. */
function cancelPendingRequestsOfPerson(db: Database, personId: string, now: number): void {
  db.prepare(
    `UPDATE friend_requests SET state = 'cancelled', decided_at = ?
     WHERE state = 'pending' AND (issuer_person_id = ? OR requester_person_id = ?)`,
  ).run(now, personId, personId);
}

/**
 * Marks an identity expired (removed by its person or unused for too long) and drops everything
 * that only makes sense while it is active: sessions, challenges, open friend codes and the
 * grants addressed to it. The row stays, because friends may still need its keys to verify
 * endorsements. When it was the last device of its person, all friendships of the person end
 * with `identity_expired` and its pending requests are cancelled.
 */
export function expireIdentity(db: Database, identityId: string, now: number): void {
  db.prepare('UPDATE identities SET expired_at = ? WHERE id = ?').run(now, identityId);
  db.prepare('DELETE FROM sessions WHERE identity_id = ?').run(identityId);
  db.prepare('DELETE FROM challenges WHERE identity_id = ?').run(identityId);
  db.prepare('DELETE FROM friend_codes WHERE identity_id = ?').run(identityId);
  db.prepare('DELETE FROM grants WHERE recipient_identity_id = ?').run(identityId);
  dropPendingWriteRequests(db, { column: 'sender_identity_id', value: identityId });
  const identity = db.prepare('SELECT person_id FROM identities WHERE id = ?').get(identityId) as
    { person_id: string } | undefined;
  if (identity === undefined) return;
  const active = db
    .prepare('SELECT 1 FROM identities WHERE person_id = ? AND expired_at IS NULL')
    .get(identity.person_id);
  if (active === undefined) {
    // the last device is gone: the person can neither confirm nor receive anything
    endFriendshipsOfPerson(db, identity.person_id, 'identity_expired', now);
    cancelPendingRequestsOfPerson(db, identity.person_id, now);
  }
}
