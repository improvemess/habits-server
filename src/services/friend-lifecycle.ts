import { type Database } from '../db/database.js';

/** Why a reader token stopped working; kept next to the tombstone, never shown with content. */
export type RevokedReason = 'friendship_removed' | 'access_removed' | 'regranted';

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
  // a removed friend loses the readers of both directions at once. A friendship that ended
  // because an identity expired leaves them to the retention of readers (spec 11)
  if (reason === 'removed') {
    revokeReaders(db, { column: 'friendship_id', value: friendshipId }, 'friendship_removed', now);
  }
  return true;
}

/** Ends every active friendship of a person, e.g. when its last device is gone. */
export function endFriendshipsOfPerson(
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
export function cancelPendingRequestsOfPerson(db: Database, personId: string, now: number): void {
  db.prepare(
    `UPDATE friend_requests SET state = 'cancelled', decided_at = ?
     WHERE state = 'pending' AND (issuer_person_id = ? OR requester_person_id = ?)`,
  ).run(now, personId, personId);
}
