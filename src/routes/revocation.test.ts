import request from 'supertest';
import { describe, expect, it } from 'vitest';
import {
  DAY,
  addReader,
  bearer,
  createHarness,
  createOwner,
  createShare,
} from '../__tests__/harness.js';
import {
  grantBody,
  redeemGrant,
  sendGrant,
  setupSharer,
  type Sharer,
} from '../__tests__/grants.js';
import { TEST_SERVER, auth, login, registerIdentity } from '../__tests__/identity.js';
import { runCleanup } from '../services/cleanup.js';

const harness = (env: Record<string, string> = {}): ReturnType<typeof createHarness> =>
  createHarness({ PUBLIC_URL: TEST_SERVER, RATE_LIMIT_IDENTITIES: '1000', ...env });

type App = ReturnType<typeof createHarness>['app'];

const readShare = (app: App, shareId: string, token: string, since = 0): request.Test =>
  request(app)
    .get(`/api/v1/shares/${shareId}?since=${String(since)}`)
    .set('Authorization', bearer(token));

/** The friend of the sharer holds a reader token for the sharer's share. */
async function grantAccess(app: App, sharer: Sharer): Promise<string> {
  const redeemed = await redeemGrant(app, sharer.friend, await sendGrant(app, sharer)).expect(201);
  return redeemed.body.readerToken as string;
}

const revokeFriend = (app: App, sharer: Sharer, shareId = sharer.shareId): request.Test =>
  request(app)
    .delete(`/api/v1/shares/${shareId}/friends/${sharer.friendship.friendshipId}`)
    .set('Authorization', bearer(sharer.owner.deviceToken));

describe('removing the access of a friend to one share', () => {
  it('revokes the reader token and answers access_revoked', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const token = await grantAccess(app, sharer);
    await readShare(app, sharer.shareId, token).expect(200);

    await revokeFriend(app, sharer).expect(204);
    const res = await readShare(app, sharer.shareId, token).expect(401);
    expect(res.body.code).toBe('access_revoked');
    // the unsubscribe call of a revoked reader answers the same
    expect(
      (
        await request(app)
          .delete('/api/v1/subscriptions/self')
          .set('Authorization', bearer(token))
          .expect(401)
      ).body.code,
    ).toBe('access_revoked');

    const readers = await request(app)
      .get(`/api/v1/shares/${sharer.shareId}/readers`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .expect(200);
    expect(readers.body.readers).toEqual([]);
  });

  it('deletes the pending grants of that friend for that share only', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const otherShare = await request(app)
      .post('/api/v1/shares')
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send({ meta: 'v1.bWV0YQ' })
      .expect(201);
    const kept = await request(app)
      .post(`/api/v1/friendships/${sharer.friendship.friendshipId}/grants`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(
        grantBody({
          shareId: otherShare.body.shareId as string,
          sender: sharer.person.identity,
          recipients: [sharer.friend.identity],
        }),
      )
      .expect(201);
    const removed = await sendGrant(app, sharer);

    await revokeFriend(app, sharer).expect(204);
    const inbox = await request(app)
      .get('/api/v1/inbox')
      .set(...auth(sharer.friend.token))
      .expect(200);
    expect(inbox.body.items.map((item: { grantId: string }) => item.grantId)).toEqual([
      kept.body.grants[0].grantId,
    ]);
    expect((await redeemGrant(app, sharer.friend, removed).expect(404)).body.code).toBe(
      'grant_not_found',
    );
  });

  it('leaves other shares, other readers and the friendship alone', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const token = await grantAccess(app, sharer);
    const second = await createShare(app, sharer.owner);
    const secondReader = await redeemGrant(
      app,
      sharer.friend,
      (
        await request(app)
          .post(`/api/v1/friendships/${sharer.friendship.friendshipId}/grants`)
          .set('Authorization', bearer(sharer.owner.deviceToken))
          .send(
            grantBody({
              shareId: second,
              sender: sharer.person.identity,
              recipients: [sharer.friend.identity],
            }),
          )
          .expect(201)
      ).body.grants[0].grantId as string,
    ).expect(201);
    const invited = await addReader(app, sharer.owner, sharer.shareId);

    await revokeFriend(app, sharer).expect(204);
    await readShare(app, second, secondReader.body.readerToken as string).expect(200);
    await readShare(app, sharer.shareId, invited.readerToken).expect(200);
    await readShare(app, sharer.shareId, token).expect(401);
    await request(app)
      .get(`/api/v1/friendships/${sharer.friendship.friendshipId}`)
      .set(...auth(sharer.friend.token))
      .expect(200);
    // calling it again is harmless
    await revokeFriend(app, sharer).expect(204);
  });

  it('lets the friend get access again with a new grant', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const old = await grantAccess(app, sharer);
    await revokeFriend(app, sharer).expect(204);
    const fresh = await grantAccess(app, sharer);
    await readShare(app, sharer.shareId, old).expect(401);
    await readShare(app, sharer.shareId, fresh).expect(200);
  });

  it('forgets the tombstone after the retention and keeps it until then', async () => {
    const { app, advance, db, config, now, services } = harness();
    const sharer = await setupSharer(app);
    const token = await grantAccess(app, sharer);
    await revokeFriend(app, sharer).expect(204);

    // even past the retention of unused readers the tombstone answers access_revoked
    advance(29 * DAY);
    expect(runCleanup(db, services.shares, config.retention, now()).readersDeleted).toBe(0);
    expect((await readShare(app, sharer.shareId, token).expect(401)).body.code).toBe(
      'access_revoked',
    );
    advance(DAY);
    expect(runCleanup(db, services.shares, config.retention, now()).readersDeleted).toBe(1);
    const gone = await readShare(app, sharer.shareId, token).expect(401);
    expect(gone.body.code).toBeUndefined();
  });

  it('checks share and friendship', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const stranger = await setupSharer(app);
    const unknown = '00000000-0000-4000-8000-000000000000';
    const owner = bearer(sharer.owner.deviceToken);

    expect((await revokeFriend(app, sharer, unknown).expect(404)).body.code).toBe(
      'share_not_found',
    );
    expect(
      (
        await request(app)
          .delete(`/api/v1/shares/${sharer.shareId}/friends/${unknown}`)
          .set('Authorization', owner)
          .expect(404)
      ).body.code,
    ).toBe('friendship_not_found');
    // a friendship of two other people
    expect(
      (
        await request(app)
          .delete(`/api/v1/shares/${sharer.shareId}/friends/${stranger.friendship.friendshipId}`)
          .set('Authorization', owner)
          .expect(409)
      ).body.code,
    ).toBe('owner_not_bound');
    await request(app)
      .delete(`/api/v1/shares/${sharer.shareId}/friends/${sharer.friendship.friendshipId}`)
      .set(...auth(sharer.friend.token))
      .expect(403);
    await request(app)
      .delete(`/api/v1/shares/${sharer.shareId}/friends/${sharer.friendship.friendshipId}`)
      .expect(401);

    await request(app)
      .delete(`/api/v1/shares/${sharer.shareId}`)
      .set('Authorization', owner)
      .expect(204);
    expect((await revokeFriend(app, sharer).expect(410)).body.code).toBe('share_ended');
  });

  it('also turns the removal of an invite reader into access_revoked', async () => {
    const { app } = harness();
    const owner = await createOwner(app);
    const shareId = await createShare(app, owner);
    const reader = await addReader(app, owner, shareId);
    await request(app)
      .delete(`/api/v1/shares/${shareId}/readers/${reader.readerId}`)
      .set('Authorization', bearer(owner.deviceToken))
      .expect(204);
    expect((await readShare(app, shareId, reader.readerToken).expect(401)).body.code).toBe(
      'access_revoked',
    );
    await request(app)
      .delete(`/api/v1/shares/${shareId}/readers/${reader.readerId}`)
      .set('Authorization', bearer(owner.deviceToken))
      .expect(404);
  });
});

describe('removing a friend', () => {
  it('revokes the readers of both directions and the grants', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    // the friend reads the share of the sharer
    const friendReads = await grantAccess(app, sharer);
    // the sharer reads a share of the friend
    const friendOwner = await createOwner(app);
    const friendShare = await createShare(app, friendOwner);
    const bound = await request(app)
      .put('/api/v1/identities/self/owner')
      .set(...auth(sharer.friend.token))
      .send({ deviceToken: friendOwner.deviceToken })
      .expect(200);
    expect(bound.body.ownerId).toBe(friendOwner.ownerId);
    const back = await request(app)
      .post(`/api/v1/friendships/${sharer.friendship.friendshipId}/grants`)
      .set('Authorization', bearer(friendOwner.deviceToken))
      .send(
        grantBody({
          shareId: friendShare,
          sender: sharer.friend.identity,
          recipients: [sharer.person.identity],
        }),
      )
      .expect(201);
    const sharerReads = await redeemGrant(
      app,
      sharer.person,
      back.body.grants[0].grantId as string,
    ).expect(201);
    await readShare(app, friendShare, sharerReads.body.readerToken as string).expect(200);
    const pending = await sendGrant(app, sharer);

    await request(app)
      .delete(`/api/v1/friendships/${sharer.friendship.friendshipId}`)
      .set(...auth(sharer.friend.token))
      .expect(204);

    expect((await readShare(app, sharer.shareId, friendReads).expect(401)).body.code).toBe(
      'access_revoked',
    );
    expect(
      (await readShare(app, friendShare, sharerReads.body.readerToken as string).expect(401)).body
        .code,
    ).toBe('access_revoked');
    expect((await redeemGrant(app, sharer.friend, pending).expect(404)).body.code).toBe(
      'grant_not_found',
    );
  });

  it('leaves invite readers and the readers of other friends alone', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const invited = await addReader(app, sharer.owner, sharer.shareId);
    await request(app)
      .delete(`/api/v1/friendships/${sharer.friendship.friendshipId}`)
      .set(...auth(sharer.person.token))
      .expect(204);
    await readShare(app, sharer.shareId, invited.readerToken).expect(200);
  });

  it('does not revoke readers when a friendship ends because an identity expired', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const token = await grantAccess(app, sharer);
    await request(app)
      .delete(`/api/v1/identities/${sharer.friend.identity.identityId}`)
      .set(...auth(sharer.friend.token))
      .expect(204);
    const friendships = await request(app)
      .get('/api/v1/friendships')
      .set(...auth(sharer.person.token))
      .expect(200);
    expect(friendships.body.friendships[0]).toMatchObject({
      state: 'ended',
      endedReason: 'identity_expired',
    });
    // left to the retention of unused readers (spec section 11)
    await readShare(app, sharer.shareId, token).expect(200);
  });
});

describe('key rotation', () => {
  const rotate = (app: App, sharer: Sharer, body: object): request.Test =>
    request(app)
      .post(`/api/v1/shares/${sharer.shareId}/key-rotation`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(body);

  const putEntry = (app: App, sharer: Sharer, date: string, data: string): request.Test =>
    request(app)
      .put(`/api/v1/shares/${sharer.shareId}/entries`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send({
        entries: [
          { date, data, updatedAt: '2026-01-01T10:00:00.000Z', deviceId: sharer.owner.deviceId },
        ],
      });

  it('replaces meta, deletes the entries and advances the revision', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    await putEntry(app, sharer, '2026-01-01', 'v1.b2xk').expect(200);
    const before = await readShare(app, sharer.shareId, sharer.owner.deviceToken).expect(200);
    expect(before.body).toMatchObject({ keyRevision: 1, revision: 2 });

    const res = await rotate(app, sharer, { keyRevision: 2, meta: 'v1.bmV3' }).expect(200);
    expect(res.body).toEqual({ keyRevision: 2, revision: 3 });
    const after = await readShare(app, sharer.shareId, sharer.owner.deviceToken).expect(200);
    expect(after.body).toMatchObject({ keyRevision: 2, revision: 3, meta: 'v1.bmV3', entries: [] });

    // the owner uploads the entries with the new key again
    await putEntry(app, sharer, '2026-01-01', 'v1.bmV3ZGF0YQ').expect(200);
    const again = await readShare(app, sharer.shareId, sharer.owner.deviceToken).expect(200);
    expect(again.body.entries).toHaveLength(1);
    expect(again.body.revision).toBe(4);
  });

  it('requires the current revision plus one', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    for (const keyRevision of [1, 3]) {
      const res = await rotate(app, sharer, { keyRevision, meta: 'v1.bmV3' }).expect(
        keyRevision === 1 ? 400 : 409,
      );
      if (keyRevision === 3) expect(res.body.code).toBe('key_revision_conflict');
    }
    await rotate(app, sharer, { keyRevision: 2, meta: 'v1.bmV3' }).expect(200);
    expect(
      (await rotate(app, sharer, { keyRevision: 2, meta: 'v1.bmV3' }).expect(409)).body.code,
    ).toBe('key_revision_conflict');
    await rotate(app, sharer, { keyRevision: 3, meta: 'plain text' }).expect(400);
    await rotate(app, sharer, {}).expect(400);
  });

  it('is for the owner of the share only', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const other = await setupSharer(app);
    await request(app)
      .post(`/api/v1/shares/${sharer.shareId}/key-rotation`)
      .set('Authorization', bearer(other.owner.deviceToken))
      .send({ keyRevision: 2, meta: 'v1.bmV3' })
      .expect(404);
    await request(app)
      .post(`/api/v1/shares/${sharer.shareId}/key-rotation`)
      .send({ keyRevision: 2, meta: 'v1.bmV3' })
      .expect(401);
    await request(app)
      .delete(`/api/v1/shares/${sharer.shareId}`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .expect(204);
    expect(
      (await rotate(app, sharer, { keyRevision: 2, meta: 'v1.bmV3' }).expect(410)).body.code,
    ).toBe('share_ended');
  });

  it('makes older readers stale, invite readers included, and the owner is unaffected', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const token = await grantAccess(app, sharer);
    const invited = await addReader(app, sharer.owner, sharer.shareId);
    await rotate(app, sharer, { keyRevision: 2, meta: 'v1.bmV3' }).expect(200);

    for (const stale of [token, invited.readerToken]) {
      const res = await readShare(app, sharer.shareId, stale).expect(409);
      expect(res.body).toEqual({
        error: expect.any(String) as string,
        code: 'key_rotated',
      });
      expect(JSON.stringify(res.body)).not.toContain('bmV3');
    }
    // a stale reader may still leave
    await request(app)
      .delete('/api/v1/subscriptions/self')
      .set('Authorization', bearer(invited.readerToken))
      .expect(204);
  });

  it('gives a friend access again with a grant of the new revision, read from the start', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const old = await grantAccess(app, sharer);
    await rotate(app, sharer, { keyRevision: 2, meta: 'v1.bmV3' }).expect(200);
    await putEntry(app, sharer, '2026-01-02', 'v1.bmV3ZGF0YQ').expect(200);
    await readShare(app, sharer.shareId, old).expect(409);

    const fresh = await redeemGrant(app, sharer.friend, await sendGrant(app, sharer, 2)).expect(
      201,
    );
    expect(fresh.body.keyRevision).toBe(2);
    const read = await readShare(app, sharer.shareId, fresh.body.readerToken as string).expect(200);
    expect(read.body).toMatchObject({ keyRevision: 2, meta: 'v1.bmV3' });
    expect(read.body.entries).toHaveLength(1);
    // the replaced token no longer works at all
    expect((await readShare(app, sharer.shareId, old).expect(401)).body.code).toBe(
      'access_revoked',
    );
  });

  it('keeps removed friends out: they have no reader and receive no new grant', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const token = await grantAccess(app, sharer);
    await revokeFriend(app, sharer).expect(204);
    await rotate(app, sharer, { keyRevision: 2, meta: 'v1.bmV3' }).expect(200);
    expect((await readShare(app, sharer.shareId, token).expect(401)).body.code).toBe(
      'access_revoked',
    );
  });

  it('answers key_rotated for a stale grant and deletes it, and rejects a stale upload', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const stale = await sendGrant(app, sharer);
    await rotate(app, sharer, { keyRevision: 2, meta: 'v1.bmV3' }).expect(200);
    // grants of the old revision are no longer accepted from the sharer
    const upload = await request(app)
      .post(`/api/v1/friendships/${sharer.friendship.friendshipId}/grants`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(
        grantBody({
          shareId: sharer.shareId,
          sender: sharer.person.identity,
          recipients: [sharer.friend.identity],
        }),
      )
      .expect(409);
    expect(upload.body.code).toBe('key_revision_conflict');
    expect((await redeemGrant(app, sharer.friend, stale).expect(409)).body.code).toBe(
      'key_rotated',
    );
    expect((await redeemGrant(app, sharer.friend, stale).expect(404)).body.code).toBe(
      'grant_not_found',
    );
  });

  it('replaces a stale pending grant when a newer one is uploaded', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    await sendGrant(app, sharer);
    await rotate(app, sharer, { keyRevision: 2, meta: 'v1.bmV3' }).expect(200);
    const fresh = await sendGrant(app, sharer, 2);
    const inbox = await request(app)
      .get('/api/v1/inbox')
      .set(...auth(sharer.friend.token))
      .expect(200);
    expect(inbox.body.items.map((item: { grantId: string }) => item.grantId)).toEqual([fresh]);
  });

  it('works for a second device of the friend as well', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const second = await registerIdentity(app, { endorser: sharer.friend.identity });
    const secondToken = await login(app, second);
    await request(app)
      .post(`/api/v1/friendships/${sharer.friendship.friendshipId}/grants`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(
        grantBody({
          shareId: sharer.shareId,
          sender: sharer.person.identity,
          recipients: [sharer.friend.identity, second],
        }),
      )
      .expect(201);
    const inbox = await request(app)
      .get('/api/v1/inbox')
      .set(...auth(secondToken))
      .expect(200);
    const redeemed = await request(app)
      .post(`/api/v1/inbox/${inbox.body.items[0].grantId as string}/redeem`)
      .set(...auth(secondToken))
      .send({})
      .expect(201);
    await readShare(app, sharer.shareId, redeemed.body.readerToken as string).expect(200);
    // revoking the friend revokes both devices
    await revokeFriend(app, sharer).expect(204);
    await readShare(app, sharer.shareId, redeemed.body.readerToken as string).expect(401);
  });
});
