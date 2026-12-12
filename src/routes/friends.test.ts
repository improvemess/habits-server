import { type Application } from 'express';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { DAY, createHarness } from '../__tests__/harness.js';
import { befriend, createCode, newPerson, type TestPerson } from '../__tests__/friends.js';
import {
  TEST_SERVER,
  auth,
  login,
  registerIdentity,
  registrationBody,
  newKeys,
} from '../__tests__/identity.js';
import { runCleanup } from '../services/cleanup.js';

const harness = (env: Record<string, string> = {}): ReturnType<typeof createHarness> =>
  createHarness({ PUBLIC_URL: TEST_SERVER, RATE_LIMIT_IDENTITIES: '1000', ...env });

describe('friend codes', () => {
  it('creates a single-use code with a friends link url and the issuer fingerprint', async () => {
    const { app, now } = harness();
    const alice = await newPerson(app);
    const res = await request(app)
      .post('/api/v1/friend-codes')
      .set(...auth(alice.token))
      .send({ displayName: 'Alice' })
      .expect(201);
    expect(res.body.code).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(res.body.url).toBe(`${TEST_SERVER}/friend/${res.body.code as string}`);
    expect(res.body.fingerprint).toBe(alice.identity.fingerprint);
    expect(res.body.expiresAt).toBe(new Date(now() + DAY).toISOString());
  });

  it('accepts an empty body and a custom ttl, and rejects ttl above 168 hours', async () => {
    const { app, now } = harness();
    const alice = await newPerson(app);
    const res = await request(app)
      .post('/api/v1/friend-codes')
      .set(...auth(alice.token))
      .expect(201);
    expect(res.body.expiresAt).toBe(new Date(now() + DAY).toISOString());
    const long = await request(app)
      .post('/api/v1/friend-codes')
      .set(...auth(alice.token))
      .send({ ttlHours: 168 })
      .expect(201);
    expect(long.body.expiresAt).toBe(new Date(now() + 7 * DAY).toISOString());
    await request(app)
      .post('/api/v1/friend-codes')
      .set(...auth(alice.token))
      .send({ ttlHours: 169 })
      .expect(400);
  });

  it('limits the open codes per identity', async () => {
    const { app } = harness({ MAX_FRIEND_CODES_PER_IDENTITY: '2' });
    const alice = await newPerson(app);
    await createCode(app, alice);
    await createCode(app, alice);
    const res = await request(app)
      .post('/api/v1/friend-codes')
      .set(...auth(alice.token))
      .expect(429);
    expect(res.body.code).toBe('rate_limited');
  });

  it('lists and deletes open codes', async () => {
    const { app, now } = harness();
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const code = await createCode(app, alice, { displayName: 'Alice' });
    await createCode(app, bob);
    const list = await request(app)
      .get('/api/v1/friend-codes')
      .set(...auth(alice.token))
      .expect(200);
    expect(list.body.codes).toHaveLength(1);
    expect(list.body.codes[0]).toMatchObject({
      displayName: 'Alice',
      createdAt: new Date(now()).toISOString(),
    });
    expect(JSON.stringify(list.body)).not.toContain(code);
    const codeId = list.body.codes[0].codeId as string;
    await request(app)
      .delete(`/api/v1/friend-codes/${codeId}`)
      .set(...auth(bob.token))
      .expect(404);
    await request(app)
      .delete(`/api/v1/friend-codes/${codeId}`)
      .set(...auth(alice.token))
      .expect(204);
    const gone = await request(app).get(`/api/v1/friend-codes/${code}`).expect(404);
    expect(gone.body.code).toBe('friend_code_not_found');
    const again = await request(app)
      .delete(`/api/v1/friend-codes/${codeId}`)
      .set(...auth(alice.token))
      .expect(404);
    expect(again.body.code).toBe('friend_code_not_found');
  });

  it('resolves a code without a session and without consuming it', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    const code = await createCode(app, alice, { displayName: 'Alice' });
    const res = await request(app).get(`/api/v1/friend-codes/${code}`).expect(200);
    expect(res.body.issuer).toEqual({
      identityId: alice.identity.identityId,
      x25519PublicKey: alice.identity.keys.x25519PublicKey,
      ed25519PublicKey: alice.identity.keys.ed25519PublicKey,
      fingerprint: alice.identity.fingerprint,
      displayName: 'Alice',
    });
    await request(app).get(`/api/v1/friend-codes/${code}`).expect(200);
  });

  it('tells apart unknown, expired and used codes', async () => {
    const { app, advance } = harness();
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const unknown = await request(app).get('/api/v1/friend-codes/nope').expect(404);
    expect(unknown.body.code).toBe('friend_code_not_found');
    const used = await createCode(app, alice);
    await request(app)
      .post(`/api/v1/friend-codes/${used}/requests`)
      .set(...auth(bob.token))
      .expect(201);
    const usedRes = await request(app).get(`/api/v1/friend-codes/${used}`).expect(410);
    expect(usedRes.body.code).toBe('friend_code_used');
    const expiring = await createCode(app, alice);
    advance(DAY);
    const expired = await request(app).get(`/api/v1/friend-codes/${expiring}`).expect(410);
    expect(expired.body.code).toBe('friend_code_expired');
    const late = await newPerson(app);
    const res = await request(app)
      .post(`/api/v1/friend-codes/${expiring}/requests`)
      .set(...auth(late.token))
      .expect(410);
    expect(res.body.code).toBe('friend_code_expired');
  });

  it('stores only a hash of the code', async () => {
    const { app, db } = harness();
    const alice = await newPerson(app);
    const code = await createCode(app, alice);
    const rows = db.prepare('SELECT * FROM friend_codes').all();
    expect(JSON.stringify(rows)).not.toContain(code);
  });

  it('requires an identity session', async () => {
    const { app } = harness();
    await request(app).post('/api/v1/friend-codes').expect(401);
    await request(app).get('/api/v1/friend-codes').expect(401);
  });
});

describe('friend requests', () => {
  it('creates a pending request that the issuer sees, consuming the code', async () => {
    const { app, now } = harness();
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const code = await createCode(app, alice, { displayName: 'Alice' });
    const sent = await request(app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth(bob.token))
      .send({ displayName: 'Bob' })
      .expect(201);
    expect(sent.body).toMatchObject({
      state: 'pending',
      issuer: { fingerprint: alice.identity.fingerprint, displayName: 'Alice' },
      expiresAt: new Date(now() + 7 * DAY).toISOString(),
    });
    const incoming = await request(app)
      .get('/api/v1/friend-requests?direction=incoming')
      .set(...auth(alice.token))
      .expect(200);
    expect(incoming.body.requests).toEqual([
      {
        requestId: sent.body.requestId,
        direction: 'incoming',
        state: 'pending',
        peer: {
          identityId: bob.identity.identityId,
          x25519PublicKey: bob.identity.keys.x25519PublicKey,
          ed25519PublicKey: bob.identity.keys.ed25519PublicKey,
          fingerprint: bob.identity.fingerprint,
          displayName: 'Bob',
        },
        sas: null,
        createdAt: new Date(now()).toISOString(),
        expiresAt: new Date(now() + 7 * DAY).toISOString(),
      },
    ]);
    const outgoing = await request(app)
      .get('/api/v1/friend-requests?direction=outgoing')
      .set(...auth(bob.token))
      .expect(200);
    expect(outgoing.body.requests[0]).toMatchObject({
      direction: 'outgoing',
      peer: { fingerprint: alice.identity.fingerprint, displayName: 'Alice' },
    });
    const none = await request(app)
      .get('/api/v1/friend-requests?direction=outgoing')
      .set(...auth(alice.token))
      .expect(200);
    expect(none.body.requests).toEqual([]);
    const both = await request(app)
      .get('/api/v1/friend-requests')
      .set(...auth(alice.token))
      .expect(200);
    expect(both.body.requests).toHaveLength(1);
    await request(app)
      .get('/api/v1/friend-requests?direction=sideways')
      .set(...auth(alice.token))
      .expect(400);
    // no friendship until the issuer confirms
    const friendships = await request(app)
      .get('/api/v1/friendships')
      .set(...auth(bob.token))
      .expect(200);
    expect(friendships.body.friendships).toEqual([]);
  });

  it('refuses your own code and a second request with the same code', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const code = await createCode(app, alice);
    const self = await request(app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth(alice.token))
      .expect(409);
    expect(self.body.code).toBe('cannot_befriend_self');
    // a failed check does not consume the code
    await request(app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth(bob.token))
      .expect(201);
    const carol = await newPerson(app);
    const second = await request(app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth(carol.token))
      .expect(410);
    expect(second.body.code).toBe('friend_code_used');
  });

  it('treats another device of the issuer as the same person', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    const tablet = await registerIdentity(app, { endorser: alice.identity });
    const code = await createCode(app, alice);
    const res = await request(app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth(await login(app, tablet)))
      .expect(409);
    expect(res.body.code).toBe('cannot_befriend_self');
  });

  it('refuses a request between friends', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    await befriend(app, alice, bob);
    const code = await createCode(app, bob);
    const res = await request(app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth(alice.token))
      .expect(409);
    expect(res.body.code).toBe('already_friends');
  });

  it('caps pending requests per issuer and frees the slot when one is declined', async () => {
    const { app } = harness({ MAX_PENDING_REQUESTS: '2' });
    const alice = await newPerson(app);
    const requests: string[] = [];
    for (let i = 0; i < 2; i += 1) {
      const code = await createCode(app, alice);
      const sender = await newPerson(app);
      const res = await request(app)
        .post(`/api/v1/friend-codes/${code}/requests`)
        .set(...auth(sender.token))
        .expect(201);
      requests.push(res.body.requestId as string);
    }
    const code = await createCode(app, alice);
    const third = await newPerson(app);
    const blocked = await request(app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth(third.token))
      .expect(429);
    expect(blocked.body.code).toBe('rate_limited');
    await request(app)
      .post(`/api/v1/friend-requests/${requests[0] as string}/decline`)
      .set(...auth(alice.token))
      .expect(204);
    await request(app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth(third.token))
      .expect(201);
  });

  it('limits the friends of a person', async () => {
    const { app } = harness({ MAX_FRIENDS_PER_PERSON: '1' });
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const carol = await newPerson(app);
    await befriend(app, alice, bob);
    // carol asks alice: alice is at the limit, so accept fails
    const code = await createCode(app, alice);
    const sent = await request(app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth(carol.token))
      .expect(201);
    const accept = await request(app)
      .post(`/api/v1/friend-requests/${sent.body.requestId as string}/accept`)
      .set(...auth(alice.token))
      .expect(409);
    expect(accept.body.code).toBe('friend_limit_reached');
    // bob is at the limit as requester
    const carolCode = await createCode(app, carol);
    const res = await request(app)
      .post(`/api/v1/friend-codes/${carolCode}/requests`)
      .set(...auth(bob.token))
      .expect(409);
    expect(res.body.code).toBe('friend_limit_reached');
  });

  it('rate limits requests per IP', async () => {
    const { app } = harness({ RATE_LIMIT_FRIEND_REQUESTS: '1' });
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const code = await createCode(app, alice);
    await request(app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth(bob.token))
      .expect(201);
    const second = await createCode(app, alice);
    const res = await request(app)
      .post(`/api/v1/friend-codes/${second}/requests`)
      .set(...auth(bob.token))
      .expect(429);
    expect(res.body.code).toBe('rate_limited');
  });

  it('expires pending requests after FRIEND_REQUEST_TTL_DAYS', async () => {
    const { app, advance } = harness();
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const code = await createCode(app, alice);
    const sent = await request(app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth(bob.token))
      .expect(201);
    advance(7 * DAY);
    const token = await login(app, alice.identity);
    const list = await request(app)
      .get('/api/v1/friend-requests')
      .set(...auth(token))
      .expect(200);
    expect(list.body.requests[0].state).toBe('expired');
    const res = await request(app)
      .post(`/api/v1/friend-requests/${sent.body.requestId as string}/accept`)
      .set(...auth(token))
      .expect(410);
    expect(res.body.code).toBe('friend_request_expired');
  });
});

describe('deciding on requests', () => {
  async function pending(app: Parameters<typeof befriend>[0]): Promise<{
    alice: Awaited<ReturnType<typeof newPerson>>;
    bob: Awaited<ReturnType<typeof newPerson>>;
    requestId: string;
  }> {
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const code = await createCode(app, alice, { displayName: 'Alice' });
    const sent = await request(app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth(bob.token))
      .send({ displayName: 'Bob' })
      .expect(201);
    return { alice, bob, requestId: sent.body.requestId as string };
  }

  it('accepts: both persons see the active friendship', async () => {
    const { app } = harness();
    const { alice, bob, requestId } = await pending(app);
    const accepted = await request(app)
      .post(`/api/v1/friend-requests/${requestId}/accept`)
      .set(...auth(alice.token))
      .expect(200);
    expect(accepted.body.peer).toMatchObject({
      identityId: bob.identity.identityId,
      fingerprint: bob.identity.fingerprint,
      displayName: 'Bob',
    });
    const mine = await request(app)
      .get('/api/v1/friendships')
      .set(...auth(alice.token))
      .expect(200);
    expect(mine.body.friendships).toMatchObject([
      {
        friendshipId: accepted.body.friendshipId,
        state: 'active',
        endedReason: null,
        endedAt: null,
        peer: {
          personId: bob.identity.personId,
          displayName: 'Bob',
          fingerprint: bob.identity.fingerprint,
        },
      },
    ]);
    const theirs = await request(app)
      .get('/api/v1/friendships')
      .set(...auth(bob.token))
      .expect(200);
    expect(theirs.body.friendships[0].peer).toEqual({
      personId: alice.identity.personId,
      displayName: 'Alice',
      fingerprint: alice.identity.fingerprint,
    });
    const outgoing = await request(app)
      .get('/api/v1/friend-requests?direction=outgoing')
      .set(...auth(bob.token))
      .expect(200);
    expect(outgoing.body.requests[0].state).toBe('accepted');
    const again = await request(app)
      .post(`/api/v1/friend-requests/${requestId}/accept`)
      .set(...auth(alice.token))
      .expect(409);
    expect(again.body.code).toBe('friend_request_not_pending');
  });

  it('only the issuer decides, only the requester cancels', async () => {
    const { app } = harness();
    const { alice, bob, requestId } = await pending(app);
    const carol = await newPerson(app);
    for (const who of [bob, carol]) {
      const res = await request(app)
        .post(`/api/v1/friend-requests/${requestId}/accept`)
        .set(...auth(who.token))
        .expect(404);
      expect(res.body.code).toBe('friend_request_not_found');
      await request(app)
        .post(`/api/v1/friend-requests/${requestId}/decline`)
        .set(...auth(who.token))
        .expect(404);
    }
    await request(app)
      .delete(`/api/v1/friend-requests/${requestId}`)
      .set(...auth(alice.token))
      .expect(404);
    await request(app)
      .delete(`/api/v1/friend-requests/${requestId}`)
      .set(...auth(carol.token))
      .expect(404);
  });

  it('declines and cancels', async () => {
    const { app } = harness();
    const { alice, bob, requestId } = await pending(app);
    await request(app)
      .post(`/api/v1/friend-requests/${requestId}/decline`)
      .set(...auth(alice.token))
      .expect(204);
    const outgoing = await request(app)
      .get('/api/v1/friend-requests?direction=outgoing')
      .set(...auth(bob.token))
      .expect(200);
    expect(outgoing.body.requests[0].state).toBe('declined');
    const res = await request(app)
      .delete(`/api/v1/friend-requests/${requestId}`)
      .set(...auth(bob.token))
      .expect(409);
    expect(res.body.code).toBe('friend_request_not_pending');

    const second = await pending(app);
    await request(app)
      .delete(`/api/v1/friend-requests/${second.requestId}`)
      .set(...auth(second.bob.token))
      .expect(204);
    const list = await request(app)
      .get('/api/v1/friend-requests?direction=incoming')
      .set(...auth(second.alice.token))
      .expect(200);
    expect(list.body.requests[0].state).toBe('cancelled');
    await request(app)
      .post(`/api/v1/friend-requests/${second.requestId}/accept`)
      .set(...auth(second.alice.token))
      .expect(409);
  });

  it('answers unknown requests', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    const res = await request(app)
      .post('/api/v1/friend-requests/00000000-0000-4000-8000-000000000000/accept')
      .set(...auth(alice.token))
      .expect(404);
    expect(res.body.code).toBe('friend_request_not_found');
  });

  it('cannot accept once the requester identity is gone', async () => {
    const { app } = harness();
    const { alice, bob, requestId } = await pending(app);
    await request(app)
      .delete(`/api/v1/identities/${bob.identity.identityId}`)
      .set(...auth(bob.token))
      .expect(204);
    // removing the last device cancels its pending requests
    const res = await request(app)
      .post(`/api/v1/friend-requests/${requestId}/accept`)
      .set(...auth(alice.token))
      .expect(409);
    expect(res.body.code).toBe('friend_request_not_pending');
  });
});

describe('friendships', () => {
  it('shows the peer devices with keys and endorsements', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const { friendshipId } = await befriend(app, alice, bob);
    const tablet = await registerIdentity(app, { endorser: bob.identity });
    const res = await request(app)
      .get(`/api/v1/friendships/${friendshipId}`)
      .set(...auth(alice.token))
      .expect(200);
    expect(res.body).toMatchObject({
      friendshipId,
      state: 'active',
      peer: { personId: bob.identity.personId, displayName: 'Bob' },
    });
    const devices = res.body.peer.devices as Record<string, unknown>[];
    expect(devices.map((d) => d['identityId'])).toEqual([
      bob.identity.identityId,
      tablet.identityId,
    ]);
    expect(devices[0]).toMatchObject({ endorsement: null, state: 'active' });
    expect(devices[1]).toMatchObject({
      endorsement: { endorserIdentityId: bob.identity.identityId },
      state: 'active',
      fingerprint: tablet.fingerprint,
    });
    const signature = (devices[1]?.['endorsement'] as { signature: string }).signature;
    expect(signature).toHaveLength(86);
  });

  it('marks removed devices as expired', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const { friendshipId } = await befriend(app, alice, bob);
    const tablet = await registerIdentity(app, { endorser: bob.identity });
    await request(app)
      .delete(`/api/v1/identities/${tablet.identityId}`)
      .set(...auth(bob.token))
      .expect(204);
    const res = await request(app)
      .get(`/api/v1/friendships/${friendshipId}`)
      .set(...auth(alice.token))
      .expect(200);
    expect(res.body.peer.devices.map((d: { state: string }) => d.state)).toEqual([
      'active',
      'expired',
    ]);
  });

  it('hides friendships from other persons', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const carol = await newPerson(app);
    const { friendshipId } = await befriend(app, alice, bob);
    const res = await request(app)
      .get(`/api/v1/friendships/${friendshipId}`)
      .set(...auth(carol.token))
      .expect(404);
    expect(res.body.code).toBe('friendship_not_found');
    await request(app)
      .delete(`/api/v1/friendships/${friendshipId}`)
      .set(...auth(carol.token))
      .expect(404);
  });

  it('lets either person remove the friend; the other sees it ended', async () => {
    const { app, now } = harness();
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const { friendshipId } = await befriend(app, alice, bob);
    await request(app)
      .delete(`/api/v1/friendships/${friendshipId}`)
      .set(...auth(bob.token))
      .expect(204);
    for (const who of [alice, bob]) {
      const res = await request(app)
        .get(`/api/v1/friendships/${friendshipId}`)
        .set(...auth(who.token))
        .expect(410);
      expect(res.body.code).toBe('friendship_ended');
      const list = await request(app)
        .get('/api/v1/friendships')
        .set(...auth(who.token))
        .expect(200);
      expect(list.body.friendships[0]).toMatchObject({
        state: 'ended',
        endedReason: 'removed',
        endedAt: new Date(now()).toISOString(),
      });
    }
    const again = await request(app)
      .delete(`/api/v1/friendships/${friendshipId}`)
      .set(...auth(alice.token))
      .expect(410);
    expect(again.body.code).toBe('friendship_ended');
  });

  it('allows a new friendship after one ended', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const first = await befriend(app, alice, bob);
    await request(app)
      .delete(`/api/v1/friendships/${first.friendshipId}`)
      .set(...auth(alice.token))
      .expect(204);
    const second = await befriend(app, bob, alice);
    expect(second.friendshipId).not.toBe(first.friendshipId);
  });

  it('ends friendships and cancels requests when the last device is removed', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const { friendshipId } = await befriend(app, alice, bob);
    await request(app)
      .delete(`/api/v1/identities/${bob.identity.identityId}`)
      .set(...auth(bob.token))
      .expect(204);
    const res = await request(app)
      .get(`/api/v1/friendships/${friendshipId}`)
      .set(...auth(alice.token))
      .expect(410);
    expect(res.body.code).toBe('friendship_ended');
    const list = await request(app)
      .get('/api/v1/friendships')
      .set(...auth(alice.token))
      .expect(200);
    expect(list.body.friendships[0]).toMatchObject({
      state: 'ended',
      endedReason: 'identity_expired',
    });
  });

  it('keeps the friendship while another device of the person is active', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const { friendshipId } = await befriend(app, alice, bob);
    const tablet = await registerIdentity(app, { endorser: bob.identity });
    await request(app)
      .delete(`/api/v1/identities/${bob.identity.identityId}`)
      .set(...auth(await login(app, tablet)))
      .expect(204);
    await request(app)
      .get(`/api/v1/friendships/${friendshipId}`)
      .set(...auth(alice.token))
      .expect(200);
    // the removed root can no longer act, the tablet takes over
    const tabletToken = await login(app, tablet);
    const list = await request(app)
      .get('/api/v1/friendships')
      .set(...auth(tabletToken))
      .expect(200);
    expect(list.body.friendships).toHaveLength(1);
  });

  it('removes open codes of a removed device', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    const code = await createCode(app, alice);
    await request(app)
      .delete(`/api/v1/identities/${alice.identity.identityId}`)
      .set(...auth(alice.token))
      .expect(204);
    await request(app).get(`/api/v1/friend-codes/${code}`).expect(404);
  });
});

describe('requests of removed devices', () => {
  it('cannot be accepted when the requesting device is gone but the person is not', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const code = await createCode(app, alice);
    const sent = await request(app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth(bob.token))
      .expect(201);
    const tablet = await registerIdentity(app, { endorser: bob.identity });
    await request(app)
      .delete(`/api/v1/identities/${bob.identity.identityId}`)
      .set(...auth(await login(app, tablet)))
      .expect(204);
    const res = await request(app)
      .post(`/api/v1/friend-requests/${sent.body.requestId as string}/accept`)
      .set(...auth(alice.token))
      .expect(410);
    expect(res.body.code).toBe('identity_expired');
  });
});

describe('registration still works after friends exist', () => {
  it('registers other keys', async () => {
    const { app } = harness();
    await request(app).post('/api/v1/identities').send(registrationBody(newKeys())).expect(201);
  });
});

describe('emoji verification', () => {
  const COMMITMENT = 'c'.repeat(43);
  const REQUESTER = 'r'.repeat(43);
  const ISSUER = 'i'.repeat(43);

  const setup = async (
    codeBody: Record<string, unknown> = { sasCommitment: COMMITMENT },
    requestBody: Record<string, unknown> = { sasNonce: REQUESTER },
  ): Promise<
    ReturnType<typeof createHarness> & {
      alice: TestPerson;
      bob: TestPerson;
      requestId: string;
    }
  > => {
    const h = harness();
    const alice = await newPerson(h.app);
    const bob = await newPerson(h.app);
    const code = await createCode(h.app, alice, codeBody);
    const sent = await request(h.app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth(bob.token))
      .send(requestBody)
      .expect(201);
    return { ...h, alice, bob, requestId: sent.body.requestId as string };
  };

  const reveal = (
    app: Application,
    person: TestPerson,
    requestId: string,
    body: Record<string, unknown> = { sasNonce: ISSUER },
  ): request.Test =>
    request(app)
      .post(`/api/v1/friend-requests/${requestId}/reveal`)
      .set(...auth(person.token))
      .send(body);

  const sasSeenBy = async (app: Application, person: TestPerson): Promise<unknown> => {
    const res = await request(app)
      .get('/api/v1/friend-requests')
      .set(...auth(person.token))
      .expect(200);
    return res.body.requests[0].sas;
  };

  it('relays commitment, requester value and reveal to both persons', async () => {
    const h = harness();
    const alice = await newPerson(h.app);
    const bob = await newPerson(h.app);
    const created = await request(h.app)
      .post('/api/v1/friend-codes')
      .set(...auth(alice.token))
      .send({ sasCommitment: COMMITMENT })
      .expect(201);
    expect(created.body.sasCommitment).toBe(COMMITMENT);
    const code = created.body.code as string;
    const resolved = await request(h.app).get(`/api/v1/friend-codes/${code}`).expect(200);
    expect(resolved.body.sasCommitment).toBe(COMMITMENT);
    const sent = await request(h.app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth(bob.token))
      .send({ sasNonce: REQUESTER })
      .expect(201);
    const before = { commitment: COMMITMENT, requesterNonce: REQUESTER, issuerNonce: null };
    expect(sent.body.sas).toEqual(before);
    expect(await sasSeenBy(h.app, alice)).toEqual(before);

    await reveal(h.app, alice, sent.body.requestId as string).expect(204);
    const after = { ...before, issuerNonce: ISSUER };
    expect(await sasSeenBy(h.app, alice)).toEqual(after);
    expect(await sasSeenBy(h.app, bob)).toEqual(after);
  });

  it('sets the revealed value only once', async () => {
    const { app, alice, bob, requestId } = await setup();
    await reveal(app, alice, requestId).expect(204);
    await reveal(app, alice, requestId).expect(204);
    const other = await reveal(app, alice, requestId, { sasNonce: 'x'.repeat(43) }).expect(409);
    expect(other.body.code).toBe('sas_already_revealed');
    expect(await sasSeenBy(app, bob)).toMatchObject({ issuerNonce: ISSUER });
  });

  it('allows the reveal after accept, so the requester still gets it', async () => {
    const { app, alice, bob, requestId } = await setup();
    await request(app)
      .post(`/api/v1/friend-requests/${requestId}/accept`)
      .set(...auth(alice.token))
      .expect(200);
    await reveal(app, alice, requestId).expect(204);
    expect(await sasSeenBy(app, bob)).toMatchObject({ issuerNonce: ISSUER });
  });

  it('lets only the identity that created the code reveal', async () => {
    const { app, alice, bob, requestId } = await setup();
    const byRequester = await reveal(app, bob, requestId).expect(404);
    expect(byRequester.body.code).toBe('friend_request_not_found');
    const stranger = await newPerson(app);
    await reveal(app, stranger, requestId).expect(404);
    const second = await registerIdentity(app, { endorser: alice.identity });
    const otherDevice = { identity: second, token: await login(app, second) };
    const res = await reveal(app, otherDevice, requestId).expect(409);
    expect(res.body.code).toBe('sas_unavailable');
    expect(await sasSeenBy(app, bob)).toMatchObject({ issuerNonce: null });
  });

  it('rejects a reveal for declined and expired requests and malformed values', async () => {
    const declined = await setup();
    await request(declined.app)
      .post(`/api/v1/friend-requests/${declined.requestId}/decline`)
      .set(...auth(declined.alice.token))
      .expect(204);
    const res = await reveal(declined.app, declined.alice, declined.requestId).expect(409);
    expect(res.body.code).toBe('friend_request_not_pending');

    const expired = await setup();
    await reveal(expired.app, expired.alice, expired.requestId, {}).expect(400);
    await reveal(expired.app, expired.alice, expired.requestId, { sasNonce: 'short' }).expect(400);
    expired.advance(7 * DAY);
    const token = await login(expired.app, expired.alice.identity);
    const late = await reveal(
      expired.app,
      { identity: expired.alice.identity, token },
      expired.requestId,
    ).expect(410);
    expect(late.body.code).toBe('friend_request_expired');
  });

  it('keeps clients without the feature working', async () => {
    // old issuer, new requester: nothing to verify, the value is not kept
    const oldIssuer = await setup({});
    expect(await sasSeenBy(oldIssuer.app, oldIssuer.alice)).toBeNull();
    const none = await reveal(oldIssuer.app, oldIssuer.alice, oldIssuer.requestId).expect(409);
    expect(none.body.code).toBe('sas_unavailable');

    // new issuer, old requester: the issuer sees that no value came and cannot reveal
    const oldRequester = await setup({ sasCommitment: COMMITMENT }, {});
    expect(await sasSeenBy(oldRequester.app, oldRequester.alice)).toEqual({
      commitment: COMMITMENT,
      requesterNonce: null,
      issuerNonce: null,
    });
    const missing = await reveal(
      oldRequester.app,
      oldRequester.alice,
      oldRequester.requestId,
    ).expect(409);
    expect(missing.body.code).toBe('sas_unavailable');
    await request(oldRequester.app)
      .post(`/api/v1/friend-requests/${oldRequester.requestId}/accept`)
      .set(...auth(oldRequester.alice.token))
      .expect(200);
  });

  it('rejects malformed commitments and values', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    await request(app)
      .post('/api/v1/friend-codes')
      .set(...auth(alice.token))
      .send({ sasCommitment: 'c'.repeat(44) })
      .expect(400);
    const code = await createCode(app, alice);
    await request(app)
      .post(`/api/v1/friend-codes/${code}/requests`)
      .set(...auth((await newPerson(app)).token))
      .send({ sasNonce: 'not base64url!' })
      .expect(400);
  });

  it('deletes the values together with the code and the request', async () => {
    const h = await setup();
    await reveal(h.app, h.alice, h.requestId).expect(204);
    h.advance(40 * DAY);
    runCleanup(h.db, h.services.shares, h.config.retention, h.now());
    for (const table of ['friend_codes', 'friend_requests']) {
      expect(h.db.prepare(`SELECT count(*) AS n FROM ${table}`).get()).toEqual({ n: 0 });
    }
  });
});
