import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { DAY, bearer, createHarness, type Harness } from '../__tests__/harness.js';
import { befriend, createCode, newPerson } from '../__tests__/friends.js';
import { grantBody, redeemGrant, sendGrant, setupSharer } from '../__tests__/grants.js';
import { TEST_SERVER, auth, login, registerIdentity } from '../__tests__/identity.js';
import { runCleanup } from './cleanup.js';

const harness = (env: Record<string, string> = {}): Harness =>
  createHarness({
    PUBLIC_URL: TEST_SERVER,
    RATE_LIMIT_IDENTITIES: '1000',
    // the owner devices and shares of the sharers must outlive the identities in these tests
    DEVICE_RETENTION_DAYS: '5000',
    SHARE_DELETE_AFTER_DAYS: '5000',
    SHARE_INACTIVE_AFTER_DAYS: '4000',
    ...env,
  });

const cleanup = (h: Harness) => runCleanup(h.db, h.services.shares, h.config.retention, h.now());
const count = (h: Harness, table: string): number =>
  (h.db.prepare(`SELECT count(*) AS n FROM ${table}`).get() as { n: number }).n;

describe('expiry of unused identities', () => {
  it('expires an identity that was not used for IDENTITY_RETENTION_DAYS', async () => {
    const h = harness();
    const alice = await newPerson(h.app);
    h.advance(365 * DAY - 1);
    expect(cleanup(h).identitiesExpired).toBe(0);
    h.advance(1);
    expect(cleanup(h).identitiesExpired).toBe(1);

    const challenge = await request(h.app)
      .post('/api/v1/identities/challenges')
      .send({ identityId: alice.identity.identityId })
      .expect(410);
    expect(challenge.body.code).toBe('identity_expired');
    await request(h.app)
      .get('/api/v1/friendships')
      .set(...auth(alice.token))
      .expect(401);
  });

  it('counts a login and every authenticated request as use', async () => {
    const h = harness({ SESSION_TTL_MINUTES: '1000000' });
    const loggedIn = await newPerson(h.app);
    const requesting = await newPerson(h.app);
    const unused = await newPerson(h.app);
    h.advance(200 * DAY);
    await login(h.app, loggedIn.identity);
    await request(h.app)
      .get('/api/v1/inbox')
      .set(...auth(requesting.token))
      .expect(200);
    h.advance(200 * DAY);
    expect(cleanup(h).identitiesExpired).toBe(1);
    await request(h.app)
      .post('/api/v1/identities/challenges')
      .send({ identityId: unused.identity.identityId })
      .expect(410);
    await request(h.app)
      .post('/api/v1/identities/challenges')
      .send({ identityId: requesting.identity.identityId })
      .expect(201);
  });

  it('honours IDENTITY_RETENTION_DAYS', async () => {
    const h = harness({ IDENTITY_RETENTION_DAYS: '10' });
    await newPerson(h.app);
    h.advance(10 * DAY);
    expect(cleanup(h).identitiesExpired).toBe(1);
  });

  it('ends the friendships of a person without active device and shows the identity as gone', async () => {
    const h = harness();
    const sharer = await setupSharer(h.app);
    const redeemed = await redeemGrant(h.app, sharer.friend, await sendGrant(h.app, sharer)).expect(
      201,
    );
    const readerAuth = bearer(redeemed.body.readerToken as string);
    // only the sharer stays in use
    h.advance(200 * DAY);
    await login(h.app, sharer.person.identity);
    h.advance(165 * DAY);
    const result = cleanup(h);
    expect(result.identitiesExpired).toBe(1);

    const list = await request(h.app)
      .get('/api/v1/friendships')
      .set(...auth(await login(h.app, sharer.person.identity)))
      .expect(200);
    expect(list.body.friendships).toEqual([
      expect.objectContaining({ state: 'ended', endedReason: 'identity_expired' }),
    ]);
    // the sharer trying to grant learns that the identity is gone
    const res = await request(h.app)
      .post(`/api/v1/friendships/${sharer.friendship.friendshipId}/grants`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .send(
        grantBody({
          shareId: sharer.shareId,
          sender: sharer.person.identity,
          recipients: [sharer.friend.identity],
        }),
      )
      .expect(410);
    expect(res.body.code).toBe('identity_expired');
    await request(h.app)
      .get(`/api/v1/friendships/${sharer.friendship.friendshipId}`)
      .set(...auth(await login(h.app, sharer.person.identity)))
      .expect(410);
    // grants for the expired device are gone
    expect(count(h, 'grants')).toBe(0);
    // and the reader of the friendship is revoked at once
    const read = await request(h.app)
      .get(`/api/v1/shares/${sharer.shareId}`)
      .set('Authorization', readerAuth)
      .expect(401);
    expect(read.body.code).toBe('access_revoked');
  });

  it('revokes the readers when the last device of a person is removed', async () => {
    const h = harness();
    const sharer = await setupSharer(h.app);
    const redeemed = await redeemGrant(h.app, sharer.friend, await sendGrant(h.app, sharer)).expect(
      201,
    );
    await request(h.app)
      .delete(`/api/v1/identities/${sharer.person.identity.identityId}`)
      .set(...auth(sharer.person.token))
      .expect(204);
    const read = await request(h.app)
      .get(`/api/v1/shares/${sharer.shareId}`)
      .set('Authorization', bearer(redeemed.body.readerToken as string))
      .expect(401);
    expect(read.body.code).toBe('access_revoked');
  });

  it('keeps a person alive while one of its devices is active', async () => {
    const h = harness();
    const alice = await newPerson(h.app);
    const bob = await newPerson(h.app);
    const { friendshipId } = await befriend(h.app, alice, bob);
    const tablet = await registerIdentity(h.app, { endorser: bob.identity });
    h.advance(200 * DAY);
    await login(h.app, tablet);
    await login(h.app, alice.identity);
    h.advance(200 * DAY);
    expect(cleanup(h).identitiesExpired).toBe(1);

    const aliceToken = await login(h.app, alice.identity);
    const friend = await request(h.app)
      .get(`/api/v1/friendships/${friendshipId}`)
      .set(...auth(aliceToken))
      .expect(200);
    expect(friend.body.peer.devices.map((d: { state: string }) => d.state)).toEqual([
      'expired',
      'active',
    ]);
  });

  it('deletes the open codes and cancels the requests of an expired identity', async () => {
    const h = harness();
    const alice = await newPerson(h.app);
    const bob = await newPerson(h.app);
    const code = await createCode(h.app, alice);
    const other = await createCode(h.app, alice);
    await request(h.app)
      .post(`/api/v1/friend-codes/${other}/requests`)
      .set(...auth(bob.token))
      .expect(201);
    h.advance(200 * DAY);
    await login(h.app, bob.identity);
    h.advance(200 * DAY);
    expect(cleanup(h).identitiesExpired).toBe(1);
    await request(h.app).get(`/api/v1/friend-codes/${code}`).expect(404);
    const requests = await request(h.app)
      .get('/api/v1/friend-requests')
      .set(...auth(await login(h.app, bob.identity)))
      .expect(200);
    expect(requests.body.requests[0].state).toBe('cancelled');
  });

  it('keeps an unredeemed grant for a rarely used identity until the grant retention ends', async () => {
    const h = harness();
    const sharer = await setupSharer(h.app);
    const grantId = await sendGrant(h.app, sharer);
    // the friend only looks at its inbox every few months
    for (let i = 0; i < 2; i += 1) {
      h.advance(40 * DAY);
      cleanup(h);
      await login(h.app, sharer.friend.identity);
    }
    const token = await login(h.app, sharer.friend.identity);
    const inbox = await request(h.app)
      .get('/api/v1/inbox')
      .set(...auth(token))
      .expect(200);
    expect(inbox.body.items).toHaveLength(1);
    await request(h.app)
      .post(`/api/v1/inbox/${grantId}/redeem`)
      .set(...auth(token))
      .send({})
      .expect(201);
  });

  it('removes the rows of a gone person after the tombstones are gone', async () => {
    const h = harness();
    const alice = await newPerson(h.app);
    const bob = await newPerson(h.app);
    await befriend(h.app, alice, bob);
    h.advance(200 * DAY);
    await login(h.app, alice.identity);
    h.advance(165 * DAY);
    // bob expires; alice keeps the tombstone of the friendship for 30 days
    const first = cleanup(h);
    expect(first.identitiesExpired).toBe(1);
    expect(first.identitiesDeleted).toBe(0);
    expect(count(h, 'identities')).toBe(2);
    h.advance(30 * DAY);
    await login(h.app, alice.identity);
    const second = cleanup(h);
    expect(second.friendshipsDeleted).toBe(1);
    expect(second.identitiesDeleted).toBe(1);
    expect(count(h, 'identities')).toBe(1);
  });

  it('keeps the identity row while a reader still refers to it', async () => {
    const h = harness({ READER_RETENTION_DAYS: '400' });
    const sharer = await setupSharer(h.app);
    await redeemGrant(h.app, sharer.friend, await sendGrant(h.app, sharer)).expect(201);
    // a second device keeps the friend, and so the friendship, alive
    const tablet = await registerIdentity(h.app, { endorser: sharer.friend.identity });
    h.advance(200 * DAY);
    await login(h.app, sharer.person.identity);
    await login(h.app, tablet);
    h.advance(165 * DAY);
    expect(cleanup(h).identitiesExpired).toBe(1);
    h.advance(31 * DAY);
    await login(h.app, tablet);
    await login(h.app, sharer.person.identity);
    cleanup(h);
    const readers = await request(h.app)
      .get(`/api/v1/shares/${sharer.shareId}/readers`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .expect(200);
    expect(readers.body.readers[0]).toMatchObject({
      source: 'grant',
      identityId: sharer.friend.identity.identityId,
    });
  });
});

describe('readers of a grant and the use of their identity', () => {
  it('counts the use of the identity as use of the reader', async () => {
    const h = harness();
    const sharer = await setupSharer(h.app);
    await redeemGrant(h.app, sharer.friend, await sendGrant(h.app, sharer)).expect(201);
    const invited = await request(h.app)
      .post(`/api/v1/shares/${sharer.shareId}/invites`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .expect(201);
    await request(h.app)
      .post(`/api/v1/invites/${invited.body.code as string}/redeem`)
      .send({})
      .expect(201);

    h.advance(170 * DAY);
    await login(h.app, sharer.friend.identity);
    h.advance(20 * DAY);
    // the invite reader was not used for 190 days, the grant reader's device was used 20 days ago
    expect(cleanup(h).readersDeleted).toBe(1);
    const readers = await request(h.app)
      .get(`/api/v1/shares/${sharer.shareId}/readers`)
      .set('Authorization', bearer(sharer.owner.deviceToken))
      .expect(200);
    expect(readers.body.readers.map((r: { source: string }) => r.source)).toEqual(['grant']);

    h.advance(170 * DAY);
    expect(cleanup(h).readersDeleted).toBe(1);
  });
});
