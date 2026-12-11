import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { DAY, bearer, createHarness } from '../__tests__/harness.js';
import { newPerson } from '../__tests__/friends.js';
import { fakeGrant, grantBody, redeemGrant, sendGrant, setupSharer } from '../__tests__/grants.js';
import { TEST_SERVER, auth, registerIdentity, login } from '../__tests__/identity.js';
import { INBOX_LIMIT } from '../services/grant-service.js';
import { runCleanup } from '../services/cleanup.js';

const harness = (env: Record<string, string> = {}): ReturnType<typeof createHarness> =>
  createHarness({ PUBLIC_URL: TEST_SERVER, RATE_LIMIT_IDENTITIES: '1000', ...env });

const grantsUrl = (friendshipId: string): string => `/api/v1/friendships/${friendshipId}/grants`;

describe('uploading grants', () => {
  it('stores a grant for a device of the friend and shows it to the owner without ciphertext', async () => {
    const { app, now } = harness();
    const sharer = await setupSharer(app);
    const res = await request(app)
      .post(grantsUrl(sharer.friendship.friendshipId))
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(
        grantBody({
          shareId: sharer.shareId,
          sender: sharer.person.identity,
          recipients: [sharer.friend.identity],
        }),
      )
      .expect(201);
    expect(res.body.grants).toHaveLength(1);
    expect(res.body.grants[0]).toMatchObject({ identityId: sharer.friend.identity.identityId });
    expect(res.body.grants[0].expiresAt).toBe(new Date(now() + 90 * DAY).toISOString());

    const list = await request(app)
      .get(`/api/v1/shares/${sharer.shareId}/grants`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .expect(200);
    expect(list.body.grants).toEqual([
      {
        grantId: res.body.grants[0].grantId,
        friendshipId: sharer.friendship.friendshipId,
        identityId: sharer.friend.identity.identityId,
        keyRevision: 1,
        createdAt: new Date(now()).toISOString(),
        expiresAt: new Date(now() + 90 * DAY).toISOString(),
      },
    ]);
    expect(JSON.stringify(list.body)).not.toContain('g1.');
  });

  it('replaces a pending grant of the same share and device', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const first = await sendGrant(app, sharer);
    const second = await sendGrant(app, sharer);
    expect(second).not.toBe(first);
    const inbox = await request(app)
      .get('/api/v1/inbox')
      .set(...auth(sharer.friend.token))
      .expect(200);
    expect(inbox.body.items.map((item: { grantId: string }) => item.grantId)).toEqual([second]);
  });

  it('delivers to several devices of the friend at once', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const second = await registerIdentity(app, { endorser: sharer.friend.identity });
    const secondToken = await login(app, second);
    await request(app)
      .post(grantsUrl(sharer.friendship.friendshipId))
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(
        grantBody({
          shareId: sharer.shareId,
          sender: sharer.person.identity,
          recipients: [sharer.friend.identity, second],
        }),
      )
      .expect(201);
    for (const token of [sharer.friend.token, secondToken]) {
      const inbox = await request(app)
        .get('/api/v1/inbox')
        .set(...auth(token))
        .expect(200);
      expect(inbox.body.items).toHaveLength(1);
    }
  });

  it('rejects malformed grants and signatures with grant_invalid', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const send = (mutate: (grant: Record<string, string>) => void): request.Test => {
      const body = grantBody({
        shareId: sharer.shareId,
        sender: sharer.person.identity,
        recipients: [sharer.friend.identity],
      });
      mutate((body['grants'] as Record<string, string>[])[0] ?? {});
      return request(app)
        .post(grantsUrl(sharer.friendship.friendshipId))
        .set('Authorization', bearer(sharer.owner.deviceToken))
        .send(body);
    };
    for (const mutate of [
      (g: Record<string, string>): void => void (g['grant'] = 'g2.AAAA'),
      (g: Record<string, string>): void => void (g['grant'] = `g1.${'A'.repeat(122)}`),
      (g: Record<string, string>): void => void (g['grant'] = `g1.${'A'.repeat(123)}=`),
      (g: Record<string, string>): void => void (g['signature'] = 'short'),
    ]) {
      const res = await send(mutate).expect(400);
      expect(res.body.code).toBe('grant_invalid');
    }
    // the last base64url character of 92 bytes may only carry two bits
    const res = await send((g) => void (g['grant'] = `g1.${'A'.repeat(122)}B`)).expect(400);
    expect(res.body.code).toBe('grant_invalid');
  });

  it('rejects a grant whose signature does not verify', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const wrongServer = grantBody({
      shareId: sharer.shareId,
      sender: sharer.person.identity,
      recipients: [sharer.friend.identity],
      server: 'https://other.example.com',
    });
    const res = await request(app)
      .post(grantsUrl(sharer.friendship.friendshipId))
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(wrongServer)
      .expect(401);
    expect(res.body.code).toBe('signature_invalid');
    const wrongRevision = grantBody({
      shareId: sharer.shareId,
      sender: sharer.person.identity,
      recipients: [sharer.friend.identity],
    });
    (wrongRevision['grants'] as Record<string, string>[])[0]!['grant'] = fakeGrant();
    await request(app)
      .post(grantsUrl(sharer.friendship.friendshipId))
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(wrongRevision)
      .expect(401);
  });

  it('validates the request body', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const valid = grantBody({
      shareId: sharer.shareId,
      sender: sharer.person.identity,
      recipients: [sharer.friend.identity],
    });
    const post = (body: unknown): request.Test =>
      request(app)
        .post(grantsUrl(sharer.friendship.friendshipId))
        .set('Authorization', bearer(sharer.owner.deviceToken))
        .send(body as object);
    await post({ ...valid, grants: [] }).expect(400);
    await post({
      ...valid,
      grants: Array.from({ length: 11 }, () => (valid['grants'] as unknown[])[0]),
    }).expect(400);
    const one = (valid['grants'] as unknown[])[0];
    await post({ ...valid, grants: [one, one] }).expect(400);
    await post({ ...valid, keyRevision: 0 }).expect(400);
  });

  it('checks who sends to whom', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const stranger = await newPerson(app);
    const url = grantsUrl(sharer.friendship.friendshipId);
    const body = (recipient = sharer.friend.identity, sender = sharer.person.identity): object =>
      grantBody({ shareId: sharer.shareId, sender, recipients: [recipient] });
    const owner = (): string => bearer(sharer.owner.deviceToken);

    // a recipient that is not a device of the friend
    const unknownRecipient = await request(app)
      .post(url)
      .set('Authorization', owner())
      .send(body(stranger.identity))
      .expect(404);
    expect(unknownRecipient.body.code).toBe('identity_not_found');
    // a sender that is not part of the friendship
    const outsider = await request(app)
      .post(url)
      .set('Authorization', owner())
      .send(body(sharer.friend.identity, stranger.identity))
      .expect(409);
    expect(outsider.body.code).toBe('owner_not_bound');
    expect(
      (
        await request(app)
          .post(grantsUrl('00000000-0000-4000-8000-000000000000'))
          .set('Authorization', owner())
          .send(body())
          .expect(404)
      ).body.code,
    ).toBe('friendship_not_found');
  });

  it('answers friendship_not_found for a friendship of other persons', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const other = await setupSharer(app);
    const res = await request(app)
      .post(grantsUrl(other.friendship.friendshipId))
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(
        grantBody({
          shareId: sharer.shareId,
          sender: sharer.person.identity,
          recipients: [sharer.friend.identity],
        }),
      )
      .expect(404);
    expect(res.body.code).toBe('friendship_not_found');
  });

  it('needs the sender to be bound to the owner of the device token', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const other = await setupSharer(app);
    const res = await request(app)
      .post(grantsUrl(sharer.friendship.friendshipId))
      .set('Authorization', bearer(other.owner.deviceToken))
      .send(
        grantBody({
          shareId: other.shareId,
          sender: sharer.person.identity,
          recipients: [sharer.friend.identity],
        }),
      )
      .expect(409);
    expect(res.body.code).toBe('owner_not_bound');
  });

  it('only grants the current key revision of an existing, open share', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const send = (shareId: string, keyRevision: number): request.Test =>
      request(app)
        .post(grantsUrl(sharer.friendship.friendshipId))
        .set('Authorization', bearer(sharer.owner.deviceToken))
        .send(
          grantBody({
            shareId,
            keyRevision,
            sender: sharer.person.identity,
            recipients: [sharer.friend.identity],
          }),
        );
    expect((await send(sharer.shareId, 2).expect(409)).body.code).toBe('key_revision_conflict');
    expect((await send('00000000-0000-4000-8000-000000000000', 1).expect(404)).body.code).toBe(
      'share_not_found',
    );
    await request(app)
      .delete(`/api/v1/shares/${sharer.shareId}`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .expect(204);
    expect((await send(sharer.shareId, 1).expect(410)).body.code).toBe('share_ended');
  });

  it('refuses ended friendships and expired identities', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const second = await registerIdentity(app, { endorser: sharer.friend.identity });
    const secondToken = await login(app, second);
    await request(app)
      .delete(`/api/v1/identities/${second.identityId}`)
      .set(...auth(secondToken))
      .expect(204);
    const toExpired = await request(app)
      .post(grantsUrl(sharer.friendship.friendshipId))
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(
        grantBody({
          shareId: sharer.shareId,
          sender: sharer.person.identity,
          recipients: [second],
        }),
      )
      .expect(410);
    expect(toExpired.body.code).toBe('identity_expired');

    await request(app)
      .delete(`/api/v1/friendships/${sharer.friendship.friendshipId}`)
      .set(...auth(sharer.friend.token))
      .expect(204);
    const ended = await request(app)
      .post(grantsUrl(sharer.friendship.friendshipId))
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(
        grantBody({
          shareId: sharer.shareId,
          sender: sharer.person.identity,
          recipients: [sharer.friend.identity],
        }),
      )
      .expect(410);
    expect(ended.body.code).toBe('friendship_ended');
  });

  it('refuses a removed sender device', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const device = await registerIdentity(app, {
      endorser: sharer.person.identity,
      deviceToken: sharer.owner.deviceToken,
    });
    const deviceToken = await login(app, device);
    await request(app)
      .delete(`/api/v1/identities/${device.identityId}`)
      .set(...auth(deviceToken))
      .expect(204);
    const res = await request(app)
      .post(grantsUrl(sharer.friendship.friendshipId))
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(
        grantBody({
          shareId: sharer.shareId,
          sender: device,
          recipients: [sharer.friend.identity],
        }),
      )
      .expect(410);
    expect(res.body.code).toBe('identity_expired');
    await request(app)
      .post(grantsUrl(sharer.friendship.friendshipId))
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(
        grantBody({
          shareId: sharer.shareId,
          sender: { ...device, identityId: '00000000-0000-4000-8000-000000000000' },
          recipients: [sharer.friend.identity],
        }),
      )
      .expect(404);
  });

  it('limits the undelivered grants of one device', async () => {
    const { app, db } = harness();
    const sharer = await setupSharer(app);
    const insert = db.prepare(
      `INSERT INTO grants (id, friendship_id, share_id, recipient_identity_id, sender_identity_id,
         key_revision, sealed, signature, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, 1, 'x', 'y', 1, 99999999999999)`,
    );
    for (let i = 0; i < INBOX_LIMIT - 1; i += 1) {
      const shareId = `share-${String(i)}`;
      db.prepare(
        'INSERT INTO shares (id, owner_id, meta, revision, created_at, updated_at) VALUES (?, ?, ?, 1, 1, 1)',
      ).run(shareId, sharer.owner.ownerId, 'v1.x');
      insert.run(
        `grant-${String(i)}`,
        sharer.friendship.friendshipId,
        shareId,
        sharer.friend.identity.identityId,
        sharer.person.identity.identityId,
      );
    }
    await sendGrant(app, sharer);
    const res = await request(app)
      .post(grantsUrl(sharer.friendship.friendshipId))
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(
        grantBody({
          shareId: await createAnotherShare(app, sharer),
          sender: sharer.person.identity,
          recipients: [sharer.friend.identity],
        }),
      )
      .expect(429);
    expect(res.body.code).toBe('rate_limited');
  });

  it('is only for owner devices', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const body = grantBody({
      shareId: sharer.shareId,
      sender: sharer.person.identity,
      recipients: [sharer.friend.identity],
    });
    const url = grantsUrl(sharer.friendship.friendshipId);
    await request(app).post(url).send(body).expect(401);
    await request(app)
      .post(url)
      .set(...auth(sharer.friend.token))
      .send(body)
      .expect(403);
    await request(app)
      .get(`/api/v1/shares/${sharer.shareId}/grants`)
      .set(...auth(sharer.friend.token))
      .expect(403);
    await request(app)
      .get(`/api/v1/shares/${sharer.shareId}/grants`)
      .set('Authorization', bearer((await setupSharer(app)).owner.deviceToken))
      .expect(404);
  });
});

async function createAnotherShare(
  app: ReturnType<typeof createHarness>['app'],
  sharer: Awaited<ReturnType<typeof setupSharer>>,
): Promise<string> {
  const res = await request(app)
    .post('/api/v1/shares')
    .set('Authorization', bearer(sharer.owner.deviceToken))
    .send({ meta: 'v1.bWV0YQ' })
    .expect(201);
  return res.body.shareId as string;
}

describe('inbox and redeem', () => {
  it('turns a grant into a reader token for the share', async () => {
    const { app, now } = harness();
    const sharer = await setupSharer(app);
    const grantId = await sendGrant(app, sharer);

    const inbox = await request(app)
      .get('/api/v1/inbox')
      .set(...auth(sharer.friend.token))
      .expect(200);
    expect(inbox.body.items).toHaveLength(1);
    expect(inbox.body.items[0]).toMatchObject({
      grantId,
      friendshipId: sharer.friendship.friendshipId,
      shareId: sharer.shareId,
      keyRevision: 1,
      senderIdentityId: sharer.person.identity.identityId,
      createdAt: new Date(now()).toISOString(),
    });
    expect(inbox.body.items[0].grant).toMatch(/^g1\./);

    const redeemed = await redeemGrant(app, sharer.friend, grantId).expect(201);
    expect(redeemed.body).toMatchObject({
      shareId: sharer.shareId,
      keyRevision: 1,
      status: 'active',
    });
    expect(redeemed.body.readerToken).toMatch(/^rt_/);

    const read = await request(app)
      .get(`/api/v1/shares/${sharer.shareId}`)
      .set('Authorization', bearer(redeemed.body.readerToken as string))
      .expect(200);
    expect(read.body.keyRevision).toBe(1);

    const after = await request(app)
      .get('/api/v1/inbox')
      .set(...auth(sharer.friend.token))
      .expect(200);
    expect(after.body.items).toEqual([]);
    const pending = await request(app)
      .get(`/api/v1/shares/${sharer.shareId}/grants`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .expect(200);
    expect(pending.body.grants).toEqual([]);
  });

  it('lists the grant reader with its origin, named after the friend', async () => {
    const { app, db } = harness();
    const sharer = await setupSharer(app);
    const redeemed = await redeemGrant(app, sharer.friend, await sendGrant(app, sharer)).expect(
      201,
    );
    const readers = await request(app)
      .get(`/api/v1/shares/${sharer.shareId}/readers`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .expect(200);
    expect(readers.body.readers).toEqual([
      expect.objectContaining({
        readerId: redeemed.body.readerId,
        displayName: 'Bob',
        friendshipId: sharer.friendship.friendshipId,
        identityId: sharer.friend.identity.identityId,
        keyRevision: 1,
        source: 'grant',
      }),
    ]);
    const stored = db
      .prepare('SELECT sealed, signature FROM grants WHERE redeemed_at IS NOT NULL')
      .get();
    expect(stored).toEqual({ sealed: '', signature: '' });
  });

  it('prefers the name given at redeem and marks invite readers as such', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const grantId = await sendGrant(app, sharer);
    await request(app)
      .post(`/api/v1/inbox/${grantId}/redeem`)
      .set(...auth(sharer.friend.token))
      .send({ displayName: 'Robert' })
      .expect(201);
    const code = (
      await request(app)
        .post(`/api/v1/shares/${sharer.shareId}/invites`)
        .set('Authorization', bearer(sharer.owner.deviceToken))
        .expect(201)
    ).body.code as string;
    await request(app)
      .post(`/api/v1/invites/${code}/redeem`)
      .send({ displayName: 'Anna' })
      .expect(201);
    const readers = await request(app)
      .get(`/api/v1/shares/${sharer.shareId}/readers`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .expect(200);
    expect(
      readers.body.readers.map((r: { displayName: string; source: string }) => [
        r.displayName,
        r.source,
      ]),
    ).toEqual([
      ['Robert', 'grant'],
      ['Anna', 'invite'],
    ]);
  });

  it('is single use', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const grantId = await sendGrant(app, sharer);
    await redeemGrant(app, sharer.friend, grantId).expect(201);
    const again = await redeemGrant(app, sharer.friend, grantId).expect(410);
    expect(again.body.code).toBe('grant_already_redeemed');
    await request(app)
      .delete(`/api/v1/inbox/${grantId}`)
      .set(...auth(sharer.friend.token))
      .expect(204);
    expect((await redeemGrant(app, sharer.friend, grantId).expect(404)).body.code).toBe(
      'grant_not_found',
    );
  });

  it('replaces the reader token of a device on a re-grant', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const first = await redeemGrant(app, sharer.friend, await sendGrant(app, sharer)).expect(201);
    const second = await redeemGrant(app, sharer.friend, await sendGrant(app, sharer)).expect(201);
    expect(second.body.readerToken).not.toBe(first.body.readerToken);
    await request(app)
      .get(`/api/v1/shares/${sharer.shareId}`)
      .set('Authorization', bearer(first.body.readerToken as string))
      .expect(401);
    await request(app)
      .get(`/api/v1/shares/${sharer.shareId}`)
      .set('Authorization', bearer(second.body.readerToken as string))
      .expect(200);
  });

  it('shows a grant only to its recipient', async () => {
    const { app } = harness();
    const sharer = await setupSharer(app);
    const grantId = await sendGrant(app, sharer);
    const stranger = await newPerson(app);
    expect(
      (
        await request(app)
          .get('/api/v1/inbox')
          .set(...auth(stranger.token))
          .expect(200)
      ).body.items,
    ).toEqual([]);
    expect((await redeemGrant(app, stranger, grantId).expect(404)).body.code).toBe(
      'grant_not_found',
    );
    await request(app)
      .delete(`/api/v1/inbox/${grantId}`)
      .set(...auth(stranger.token))
      .expect(404);
    await request(app).get('/api/v1/inbox').expect(401);
    await request(app)
      .get('/api/v1/inbox')
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .expect(403);
  });

  it('expires a grant after the retention and keeps answering grant_expired for a day', async () => {
    const { app, advance, db, config, now, services } = harness();
    const sharer = await setupSharer(app);
    const grantId = await sendGrant(app, sharer);
    advance(90 * DAY);
    const token = await login(app, sharer.friend.identity);
    expect(
      (
        await request(app)
          .get('/api/v1/inbox')
          .set(...auth(token))
          .expect(200)
      ).body.items,
    ).toEqual([]);
    const res = await request(app)
      .post(`/api/v1/inbox/${grantId}/redeem`)
      .set(...auth(token))
      .send({})
      .expect(410);
    expect(res.body.code).toBe('grant_expired');
    expect(
      (
        await request(app)
          .get(`/api/v1/shares/${sharer.shareId}/grants`)
          .set('Authorization', bearer(sharer.owner.deviceToken))
          .expect(200)
      ).body.grants,
    ).toEqual([]);
    expect(runCleanup(db, services.shares, config.retention, now()).grantsDeleted).toBe(0);
    advance(DAY);
    expect(runCleanup(db, services.shares, config.retention, now()).grantsDeleted).toBe(1);
  });

  it('deletes the empty marker of a redeemed grant after the tombstone period', async () => {
    const { app, advance, db, config, now, services } = harness();
    const sharer = await setupSharer(app);
    await redeemGrant(app, sharer.friend, await sendGrant(app, sharer)).expect(201);
    advance(29 * DAY);
    expect(runCleanup(db, services.shares, config.retention, now()).grantsDeleted).toBe(0);
    advance(DAY);
    expect(runCleanup(db, services.shares, config.retention, now()).grantsDeleted).toBe(1);
  });

  it('honours GRANT_RETENTION_DAYS', async () => {
    const { app, now } = harness({ GRANT_RETENTION_DAYS: '3' });
    const sharer = await setupSharer(app);
    const res = await request(app)
      .post(grantsUrl(sharer.friendship.friendshipId))
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(
        grantBody({
          shareId: sharer.shareId,
          sender: sharer.person.identity,
          recipients: [sharer.friend.identity],
        }),
      )
      .expect(201);
    expect(res.body.grants[0].expiresAt).toBe(new Date(now() + 3 * DAY).toISOString());
  });

  it('answers key_rotated and deletes a stale grant', async () => {
    const { app, db } = harness();
    const sharer = await setupSharer(app);
    const grantId = await sendGrant(app, sharer);
    db.prepare('UPDATE shares SET key_revision = 2 WHERE id = ?').run(sharer.shareId);
    expect((await redeemGrant(app, sharer.friend, grantId).expect(409)).body.code).toBe(
      'key_rotated',
    );
    expect((await redeemGrant(app, sharer.friend, grantId).expect(404)).body.code).toBe(
      'grant_not_found',
    );
  });

  it('answers share_ended when the sharer ended the share', async () => {
    const { app, db } = harness();
    const sharer = await setupSharer(app);
    const grantId = await sendGrant(app, sharer);
    // a pending grant is deleted with the share ...
    await request(app)
      .delete(`/api/v1/shares/${sharer.shareId}`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .expect(204);
    expect((await redeemGrant(app, sharer.friend, grantId).expect(404)).body.code).toBe(
      'grant_not_found',
    );
    // ... and one that was somehow left behind still cannot be redeemed
    const other = await setupSharer(app);
    const left = await sendGrant(app, other);
    db.prepare('UPDATE shares SET ended_at = 1 WHERE id = ?').run(other.shareId);
    expect((await redeemGrant(app, other.friend, left).expect(410)).body.code).toBe('share_ended');
  });

  it('deletes the pending grants when the friendship ends', async () => {
    const { app, db } = harness();
    const sharer = await setupSharer(app);
    const grantId = await sendGrant(app, sharer);
    await request(app)
      .delete(`/api/v1/friendships/${sharer.friendship.friendshipId}`)
      .set(...auth(sharer.person.token))
      .expect(204);
    expect((await redeemGrant(app, sharer.friend, grantId).expect(404)).body.code).toBe(
      'grant_not_found',
    );
    // a grant left behind is not delivered and not redeemable
    const other = await setupSharer(app);
    const left = await sendGrant(app, other);
    db.prepare("UPDATE friendships SET state = 'ended' WHERE id = ?").run(
      other.friendship.friendshipId,
    );
    expect(
      (
        await request(app)
          .get('/api/v1/inbox')
          .set(...auth(other.friend.token))
          .expect(200)
      ).body.items,
    ).toEqual([]);
    expect((await redeemGrant(app, other.friend, left).expect(410)).body.code).toBe(
      'friendship_ended',
    );
  });

  it('deletes the grants of a removed device', async () => {
    const { app, db } = harness();
    const sharer = await setupSharer(app);
    const second = await registerIdentity(app, { endorser: sharer.friend.identity });
    const secondToken = await login(app, second);
    await request(app)
      .post(grantsUrl(sharer.friendship.friendshipId))
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(
        grantBody({
          shareId: sharer.shareId,
          sender: sharer.person.identity,
          recipients: [second],
        }),
      )
      .expect(201);
    await request(app)
      .delete(`/api/v1/identities/${second.identityId}`)
      .set(...auth(secondToken))
      .expect(204);
    expect(db.prepare('SELECT count(*) AS n FROM grants').get()).toEqual({ n: 0 });
  });
});
