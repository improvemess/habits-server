import { type Clock } from '../clock.js';
import { type Retention } from '../config.js';
import { type Database, transaction } from '../db/database.js';
import { type ShareService } from './share-service.js';

/** Grace period before an owner without devices and shares is removed. */
const OWNER_GRACE_MS = 24 * 60 * 60 * 1000;

/** How long an expired session still answers `session_expired` before it is forgotten. */
const SESSION_GRACE_MS = 24 * 60 * 60 * 1000;

/** How long an expired or used friend code still answers with its state before it is forgotten. */
const CODE_GRACE_MS = 24 * 60 * 60 * 1000;

export interface CleanupResult {
  tombstonesDeleted: number;
  sharesEnded: number;
  readersDeleted: number;
  invitesDeleted: number;
  devicesDeleted: number;
  challengesDeleted: number;
  sessionsDeleted: number;
  friendCodesDeleted: number;
  friendRequestsDeleted: number;
  friendshipsDeleted: number;
  grantsDeleted: number;
  ownersDeleted: number;
}

/**
 * Applies the retention rules. Decides only by timestamps, never by content:
 *
 * - ended shares: content is already gone; the tombstone goes after `tombstone`
 * - no heartbeat from any owner device for `shareDeleteAfter`: the share ends
 *   (status `inactive` already after `shareInactiveAfter`, computed on read)
 * - reader tokens not used for `reader`: deleted; revoked readers (tombstones that answer
 *   `access_revoked`) go after `tombstone`
 * - invites past their expiry: deleted
 * - device tokens not used for `device`: deleted
 * - owners with neither devices nor shares: deleted
 * - login challenges past their expiry: deleted; identity sessions a day after their expiry
 *   (until then an expired session answers `session_expired`)
 * - friend codes: deleted a day after their expiry (until then they answer `friend_code_used`
 *   or `friend_code_expired`)
 * - friend requests: decided or expired ones are deleted after `tombstone`
 * - ended friendships: deleted after `tombstone`
 * - grants not redeemed: expire after `grant` (until a day later they answer `grant_expired`),
 *   redeemed ones are kept as an empty marker for `tombstone`
 */
export function runCleanup(
  db: Database,
  shares: ShareService,
  retention: Retention,
  now: number,
): CleanupResult {
  return transaction(db, () => {
    const stale = db
      .prepare(
        `SELECT s.id FROM shares s JOIN owners o ON o.id = s.owner_id
         WHERE s.ended_at IS NULL AND o.last_seen_at <= ?`,
      )
      .all(now - retention.shareDeleteAfter) as { id: string }[];
    for (const share of stale) shares.endShare(share.id, now);

    const tombstones = db
      .prepare('DELETE FROM shares WHERE ended_at IS NOT NULL AND ended_at <= ?')
      .run(now - retention.tombstone);
    const readers = db
      .prepare(
        `DELETE FROM readers
         WHERE (revoked_at IS NULL AND last_seen_at <= ?) OR (revoked_at IS NOT NULL AND revoked_at <= ?)`,
      )
      .run(now - retention.reader, now - retention.tombstone);
    const invites = db.prepare('DELETE FROM invites WHERE expires_at <= ?').run(now);
    const devices = db
      .prepare('DELETE FROM devices WHERE last_seen_at <= ?')
      .run(now - retention.device);
    const challenges = db.prepare('DELETE FROM challenges WHERE expires_at <= ?').run(now);
    const sessions = db
      .prepare('DELETE FROM sessions WHERE expires_at <= ?')
      .run(now - SESSION_GRACE_MS);
    const friendCodes = db
      .prepare('DELETE FROM friend_codes WHERE expires_at <= ?')
      .run(now - CODE_GRACE_MS);
    const friendRequests = db
      .prepare(
        `DELETE FROM friend_requests
         WHERE (state = 'pending' AND expires_at <= ?) OR (state <> 'pending' AND decided_at <= ?)`,
      )
      .run(now - retention.tombstone, now - retention.tombstone);
    const friendships = db
      .prepare("DELETE FROM friendships WHERE state = 'ended' AND ended_at <= ?")
      .run(now - retention.tombstone);
    const grants = db
      .prepare(
        `DELETE FROM grants
         WHERE (redeemed_at IS NULL AND expires_at <= ?) OR (redeemed_at IS NOT NULL AND redeemed_at <= ?)`,
      )
      .run(now - CODE_GRACE_MS, now - retention.tombstone);
    const owners = db
      .prepare(
        `DELETE FROM owners
         WHERE created_at <= ?
           AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.owner_id = owners.id)
           AND NOT EXISTS (SELECT 1 FROM shares s WHERE s.owner_id = owners.id)`,
      )
      .run(now - OWNER_GRACE_MS);

    return {
      tombstonesDeleted: Number(tombstones.changes),
      sharesEnded: stale.length,
      readersDeleted: Number(readers.changes),
      invitesDeleted: Number(invites.changes),
      devicesDeleted: Number(devices.changes),
      challengesDeleted: Number(challenges.changes),
      sessionsDeleted: Number(sessions.changes),
      friendCodesDeleted: Number(friendCodes.changes),
      friendRequestsDeleted: Number(friendRequests.changes),
      friendshipsDeleted: Number(friendships.changes),
      grantsDeleted: Number(grants.changes),
      ownersDeleted: Number(owners.changes),
    };
  });
}

/** Runs the cleanup now and then every `interval` ms. Returns a stop function. */
export function scheduleCleanup(
  db: Database,
  shares: ShareService,
  retention: Retention,
  clock: Clock,
  interval: number,
): () => void {
  const run = (): void => {
    try {
      const result = runCleanup(db, shares, retention, clock());
      console.log('Cleanup finished', JSON.stringify(result));
    } catch (err) {
      console.error('Cleanup failed', err);
    }
  };
  run();
  const timer = setInterval(run, interval);
  timer.unref();
  return () => {
    clearInterval(timer);
  };
}
