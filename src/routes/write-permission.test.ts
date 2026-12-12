import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { addInviteReader, bearer, createHarness, type Harness } from '../__tests__/harness.js';
import { redeemGrant, sendGrant, setupSharer, type Sharer } from '../__tests__/grants.js';
import { TEST_SERVER, auth, registerIdentity, unknownId } from '../__tests__/identity.js';

const harness = (): Harness =>
  createHarness({ PUBLIC_URL: TEST_SERVER, RATE_LIMIT_IDENTITIES: '1000' });

type App = Harness['app'];

async function grantAccess(app: App, sharer: Sharer): Promise<string> {
  const redeemed = await redeemGrant(app, sharer.friend, await sendGrant(app, sharer)).expect(201);
  return redeemed.body.readerToken as string;
}

const writePath = (sharer: Sharer, friendshipId = sharer.friendship.friendshipId): string =>
  `/api/v1/shares/${sharer.shareId}/friends/${friendshipId}/write`;

const allow = (app: App, sharer: Sharer, friendshipId?: string): request.Test =>
  request(app)
    .put(writePath(sharer, friendshipId))
    .set('Authorization', bearer(sharer.owner.deviceToken));

const disallow = (app: App, sharer: Sharer): request.Test =>
  request(app).delete(writePath(sharer)).set('Authorization', bearer(sharer.owner.deviceToken));

async function permissions(app: App, sharer: Sharer, token: string): Promise<unknown> {
  const res = await request(app)
    .get(`/api/v1/shares/${sharer.shareId}`)
    .set('Authorization', bearer(token))
    .expect(200);
  return res.body.permissions;
}

const writers = ({ db }: Harness): unknown =>
  db.prepare('SELECT count(*) AS n FROM share_writers').get()?.['n'];

describe('write permission of a friend on a share', () => {
  it('is read-only by default and can be switched on and off', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const token = await grantAccess(app, sharer);
    expect(await permissions(app, sharer, token)).toEqual(['read']);

    await allow(app, sharer).expect(204);
    await allow(app, sharer).expect(204);
    expect(await permissions(app, sharer, token)).toEqual(['read', 'write']);
    expect(await permissions(app, sharer, sharer.owner.deviceToken)).toBeUndefined();

    await disallow(app, sharer).expect(204);
    await disallow(app, sharer).expect(204);
    expect(await permissions(app, sharer, token)).toEqual(['read']);
  });

  it('does not give invite readers the permission and keeps reader tokens read-only', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const token = await grantAccess(app, sharer);
    const invited = addInviteReader(app, sharer.shareId);
    await allow(app, sharer).expect(204);
    expect(await permissions(app, sharer, invited.readerToken)).toEqual(['read']);
    await request(app).put(writePath(sharer)).set('Authorization', bearer(token)).expect(403);
    await request(app).put(writePath(sharer)).expect(401);
  });

  it('is for the owner of the share and its own friendships only', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const other = await setupSharer(app);

    const foreignShare = await request(app)
      .put(writePath(sharer))
      .set('Authorization', bearer(other.owner.deviceToken))
      .expect(404);
    expect(foreignShare.body.code).toBe('share_not_found');
    expect((await allow(app, sharer, unknownId()).expect(404)).body.code).toBe(
      'friendship_not_found',
    );
    expect((await allow(app, sharer, other.friendship.friendshipId).expect(409)).body.code).toBe(
      'owner_not_bound',
    );
  });

  it('is removed with the access of the friend', async () => {
    const h = harness();
    const sharer = await setupSharer(h.app);
    await allow(h.app, sharer).expect(204);
    await request(h.app)
      .delete(`/api/v1/shares/${sharer.shareId}/friends/${sharer.friendship.friendshipId}`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .expect(204);
    expect(writers(h)).toBe(0);
  });

  it('is removed with the last reader of the friend, not before', async () => {
    const h = harness();
    const sharer = await setupSharer(h.app);
    await grantAccess(h.app, sharer);
    const second = await registerIdentity(h.app, { endorser: sharer.friend.identity });
    await allow(h.app, sharer).expect(204);
    const first = await request(h.app)
      .get(`/api/v1/shares/${sharer.shareId}/readers`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .expect(200);
    h.db
      .prepare(
        `INSERT INTO readers (id, share_id, token_hash, created_at, last_seen_at, identity_id, friendship_id)
         VALUES ('second', ?, 'hash', 1, 1, ?, ?)`,
      )
      .run(sharer.shareId, second.identityId, sharer.friendship.friendshipId);

    for (const [readerId, left] of [
      [first.body.readers[0].readerId as string, 1],
      ['second', 0],
    ] as const) {
      await request(h.app)
        .delete(`/api/v1/shares/${sharer.shareId}/readers/${readerId}`)
        .set('Authorization', bearer(sharer.owner.deviceToken))
        .expect(204);
      expect(writers(h)).toBe(left);
    }
  });

  it('is removed when the friendship ends and cannot be set again', async () => {
    const h = harness();
    const sharer = await setupSharer(h.app);
    await allow(h.app, sharer).expect(204);
    await request(h.app)
      .delete(`/api/v1/friendships/${sharer.friendship.friendshipId}`)
      .set(...auth(sharer.friend.token))
      .expect(204);
    expect(writers(h)).toBe(0);
    expect((await allow(h.app, sharer).expect(410)).body.code).toBe('friendship_ended');
  });

  it('is removed when the last identity of the friend is deleted', async () => {
    const h = harness();
    const sharer = await setupSharer(h.app);
    await allow(h.app, sharer).expect(204);
    await request(h.app)
      .delete(`/api/v1/identities/${sharer.friend.identity.identityId}`)
      .set(...auth(sharer.friend.token))
      .expect(204);
    expect(writers(h)).toBe(0);
  });

  it('is removed when the share ends', async () => {
    const h = harness();
    const sharer = await setupSharer(h.app);
    await allow(h.app, sharer).expect(204);
    await request(h.app)
      .delete(`/api/v1/shares/${sharer.shareId}`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .expect(204);
    expect(writers(h)).toBe(0);
    expect((await allow(h.app, sharer).expect(410)).body.code).toBe('share_ended');
  });
});
