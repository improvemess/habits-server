import { type Database } from '../db/database.js';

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
