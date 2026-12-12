import { randomUUID } from 'node:crypto';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { writeAckSignatureMessage, writeSignatureMessage } from '../crypto/identity-crypto.js';
import { redeemGrant, sendGrant, setupSharer, type Sharer } from '../__tests__/grants.js';
import { befriend, type TestPerson } from '../__tests__/friends.js';
import {
  DAY,
  addInviteReader,
  bearer,
  createOwner,
  createShare,
  type Harness,
  createHarness,
} from '../__tests__/harness.js';
import {
  TEST_SERVER,
  auth,
  login,
  registerIdentity,
  signText,
  unknownId,
  type TestIdentity,
} from '../__tests__/identity.js';
import { runCleanup } from '../services/cleanup.js';

const harness = (env: Record<string, string> = {}): Harness =>
  createHarness({ PUBLIC_URL: TEST_SERVER, RATE_LIMIT_IDENTITIES: '1000', ...env });

const HOUR = 60 * 60 * 1000;

type App = Harness['app'];

/** A sharer whose friend redeemed a grant and may write. */
interface Writing extends Sharer {
  readerToken: string;
}

async function grantAccess(app: App, sharer: Sharer, keyRevision = 1): Promise<string> {
  const grantId = await sendGrant(app, sharer, keyRevision);
  const redeemed = await redeemGrant(app, sharer.friend, grantId).expect(201);
  return redeemed.body.readerToken as string;
}

const permissionPath = (sharer: Sharer): string =>
  `/api/v1/shares/${sharer.shareId}/friends/${sharer.friendship.friendshipId}/write`;

async function allow(app: App, sharer: Sharer): Promise<void> {
  await request(app)
    .put(permissionPath(sharer))
    .set('Authorization', bearer(sharer.owner.deviceToken))
    .expect(204);
}

async function setup(app: App): Promise<Writing> {
  const sharer = await setupSharer(app);
  const readerToken = await grantAccess(app, sharer);
  await allow(app, sharer);
  return { ...sharer, readerToken };
}

/** Another device of a person, endorsed by the first one. */
async function addDevice(app: App, person: TestPerson): Promise<TestPerson> {
  const identity = await registerIdentity(app, { endorser: person.identity });
  return { identity, token: await login(app, identity) };
}

/** Another friend of the sharer who can read the share. */
async function addFriend(app: App, sharer: Sharer): Promise<Sharer> {
  const identity = await registerIdentity(app);
  const friend = { identity, token: await login(app, identity) };
  const other = { ...sharer, friend, friendship: await befriend(app, sharer.person, friend) };
  await grantAccess(app, other);
  return other;
}

interface Body {
  requestId: string;
  keyRevision: number;
  payload: string;
  signature: string;
}

interface SignOptions {
  server?: string;
  shareId?: string;
  keyRevision?: number;
  signer?: TestIdentity;
  owner?: TestIdentity;
  requestId?: string;
  payload?: string;
}

/** A request body signed like the friend's device would; `signed` overrides what is signed. */
function body(sharer: Sharer, values: Partial<Body> = {}, signed: SignOptions = {}): Body {
  const requestId = values.requestId ?? randomUUID();
  const keyRevision = values.keyRevision ?? 1;
  const payload = values.payload ?? 'v1.cmVxdWVzdA';
  const signer = signed.signer ?? sharer.friend.identity;
  const message = writeSignatureMessage(
    signed.server ?? TEST_SERVER,
    signed.shareId ?? sharer.shareId,
    signed.keyRevision ?? keyRevision,
    signer.fingerprint,
    (signed.owner ?? sharer.person.identity).fingerprint,
    signed.requestId ?? requestId,
    signed.payload ?? payload,
  );
  return {
    requestId,
    keyRevision,
    payload,
    signature: values.signature ?? signText(signer.keys, message),
  };
}

const submitPath = (shareId: string): string => `/api/v1/shares/${shareId}/write-requests`;

const submit = (app: App, sharer: Sharer, send: object = body(sharer)): request.Test =>
  request(app)
    .post(submitPath(sharer.shareId))
    .set(...auth(sharer.friend.token))
    .send(send);

interface Sent {
  writeRequestId: string;
  requestId: string;
}

async function submitted(app: App, sharer: Sharer, send = body(sharer)): Promise<Sent> {
  const res = await submit(app, sharer, send).expect(201);
  return res.body as Sent;
}

interface AckOptions {
  signer?: TestIdentity;
  keyRevision?: number;
  payload?: string;
  server?: string;
  shareId?: string;
  senderFingerprint?: string;
  requestId?: string;
  signedBy?: TestIdentity;
}

function ackBody(sharer: Sharer, sent: Sent, options: AckOptions = {}): Record<string, unknown> {
  const signer = options.signer ?? sharer.person.identity;
  const keyRevision = options.keyRevision ?? 1;
  const payload = options.payload ?? 'v1.YWNr';
  const message = writeAckSignatureMessage(
    options.server ?? TEST_SERVER,
    options.shareId ?? sharer.shareId,
    keyRevision,
    signer.fingerprint,
    options.senderFingerprint ?? sharer.friend.identity.fingerprint,
    options.requestId ?? sent.requestId,
    payload,
  );
  return {
    signerIdentityId: signer.identityId,
    keyRevision,
    payload,
    signature: signText((options.signedBy ?? signer).keys, message),
  };
}

const ack = (
  app: App,
  sharer: Sharer,
  sent: Sent,
  options: AckOptions = {},
  deviceToken = sharer.owner.deviceToken,
): request.Test =>
  request(app)
    .post(`/api/v1/write-requests/${sent.writeRequestId}/ack`)
    .set('Authorization', bearer(deviceToken))
    .send(ackBody(sharer, sent, options));

async function own(app: App, sharer: Sharer): Promise<Record<string, unknown>[]> {
  const res = await request(app)
    .get(submitPath(sharer.shareId))
    .set(...auth(sharer.friend.token))
    .expect(200);
  return res.body.writeRequests as Record<string, unknown>[];
}

async function pending(app: App, deviceToken: string): Promise<Record<string, unknown>[]> {
  const res = await request(app)
    .get('/api/v1/write-requests?state=pending')
    .set('Authorization', bearer(deviceToken))
    .expect(200);
  return res.body.writeRequests as Record<string, unknown>[];
}

const stored = ({ db }: Harness): number =>
  Number(db.prepare('SELECT count(*) AS n FROM write_requests').get()?.['n']);

const byOwner = (sharer: Sharer): [string, string] => auth(sharer.owner.deviceToken);

describe('relaying write requests', () => {
  it('passes a request to the owner and the answer back', async () => {
    const { app } = harness();
    const sharer = await setup(app);
    const send = body(sharer);
    const created = await submit(app, sharer, send).expect(201);
    expect(created.body).toEqual({
      ...send,
      writeRequestId: expect.any(String),
      shareId: sharer.shareId,
      state: 'pending',
      createdAt: '2026-01-01T12:00:00.000Z',
      ack: null,
    });
    const sent = created.body as Sent;

    // a retry returns the stored request and changes nothing
    const retry = await submit(
      app,
      sharer,
      body(sharer, { requestId: send.requestId, payload: 'v1.b3RoZXI' }),
    ).expect(200);
    expect(retry.body).toEqual(created.body);

    expect(await pending(app, sharer.owner.deviceToken)).toEqual([
      {
        ...send,
        writeRequestId: sent.writeRequestId,
        shareId: sharer.shareId,
        friendshipId: sharer.friendship.friendshipId,
        senderIdentityId: sharer.friend.identity.identityId,
        createdAt: '2026-01-01T12:00:00.000Z',
      },
    ]);

    await ack(app, sharer, sent).expect(204);
    expect(await pending(app, sharer.owner.deviceToken)).toEqual([]);
    const answered = ackBody(sharer, sent);
    expect(await own(app, sharer)).toEqual([
      {
        ...created.body,
        state: 'acked',
        ack: { ...answered, ackedAt: '2026-01-01T12:00:00.000Z' },
      },
    ]);
  });

  it('lets the first answer win; only its identity may replace it', async () => {
    const { app } = harness();
    const sharer = await setup(app);
    const tablet = await addDevice(app, sharer.person);
    const sent = await submitted(app, sharer);
    await ack(app, sharer, sent).expect(204);
    const late = await ack(app, sharer, sent, { signer: tablet.identity }).expect(409);
    expect(late.body.code).toBe('write_already_acked');
    await ack(app, sharer, sent, { payload: 'v1.dW5kb25l' }).expect(204);
    expect(await own(app, sharer)).toMatchObject([
      { ack: { signerIdentityId: sharer.person.identity.identityId, payload: 'v1.dW5kb25l' } },
    ]);
  });

  it('accepts an answer of another device of the owner', async () => {
    const { app } = harness();
    const sharer = await setup(app);
    const tablet = await addDevice(app, sharer.person);
    const sent = await submitted(app, sharer);
    await ack(app, sharer, sent, { signer: tablet.identity }).expect(204);
  });

  it('shows a sender only its own requests', async () => {
    const { app } = harness();
    const sharer = await setup(app);
    const other = await addFriend(app, sharer);
    await allow(app, other);
    await submitted(app, sharer);
    expect(await own(app, sharer)).toHaveLength(1);
    expect(await own(app, other)).toEqual([]);
    expect(await own(app, { ...sharer, shareId: unknownId() })).toEqual([]);
  });

  it('shows an owner only the requests for its own shares, oldest first', async () => {
    const h = harness();
    const sharer = await setup(h.app);
    const other = await setup(h.app);
    const first = await submitted(h.app, sharer);
    h.advance(1000);
    const second = await submitted(h.app, sharer);
    await submitted(h.app, other);
    const list = await pending(h.app, sharer.owner.deviceToken);
    expect(list.map((item) => item['writeRequestId'])).toEqual([
      first.writeRequestId,
      second.writeRequestId,
    ]);
    await request(h.app)
      .get('/api/v1/write-requests')
      .set(...byOwner(sharer))
      .expect(200);
    await request(h.app)
      .get('/api/v1/write-requests?state=acked')
      .set(...byOwner(sharer))
      .expect(400);
  });

  it('lists at most 200 pending requests', async () => {
    const h = harness({ MAX_PENDING_WRITE_REQUESTS: '500', RATE_LIMIT_WRITES: '500' });
    const sharer = await setup(h.app);
    for (let i = 0; i < 201; i += 1) await submitted(h.app, sharer);
    expect(await pending(h.app, sharer.owner.deviceToken)).toHaveLength(200);
  });
});

describe('who may submit a write request', () => {
  const notAllowed = async (app: App, sharer: Sharer): Promise<void> => {
    const res = await submit(app, sharer).expect(403);
    expect(res.body.code).toBe('write_not_allowed');
  };

  it('accepts only identity sessions', async () => {
    const { app } = harness();
    const sharer = await setup(app);
    const path = submitPath(sharer.shareId);
    const invited = addInviteReader(app, sharer.shareId);
    for (const token of [sharer.readerToken, invited.readerToken, sharer.owner.deviceToken]) {
      await request(app)
        .post(path)
        .set(...auth(token))
        .send(body(sharer))
        .expect(403);
      await request(app)
        .get(path)
        .set(...auth(token))
        .expect(403);
    }
    await request(app).post(path).send(body(sharer)).expect(401);
    await request(app).get(path).expect(401);
  });

  it('accepts only device tokens for the owner side', async () => {
    const { app } = harness();
    const sharer = await setup(app);
    const sent = await submitted(app, sharer);
    for (const token of [sharer.readerToken, sharer.friend.token, sharer.person.token]) {
      await request(app)
        .get('/api/v1/write-requests')
        .set(...auth(token))
        .expect(403);
      await ack(app, sharer, sent, {}, token).expect(403);
    }
    await request(app).get('/api/v1/write-requests').expect(401);
  });

  it('needs the write permission of the friendship', async () => {
    const h = harness();
    const sharer = await setupSharer(h.app);
    await grantAccess(h.app, sharer);
    await notAllowed(h.app, sharer);

    await allow(h.app, sharer);
    const other = await addFriend(h.app, sharer);
    await notAllowed(h.app, other);
    expect(stored(h)).toBe(0);
  });

  it('needs a reader of this share for the calling device', async () => {
    const h = harness();
    const sharer = await setupSharer(h.app);
    await allow(h.app, sharer);
    await notAllowed(h.app, sharer);

    await grantAccess(h.app, sharer);
    const laptop = await addDevice(h.app, sharer.friend);
    await notAllowed(h.app, { ...sharer, friend: laptop });
    const stranger = await registerIdentity(h.app);
    await notAllowed(h.app, {
      ...sharer,
      friend: { identity: stranger, token: await login(h.app, stranger) },
    });
    await notAllowed(h.app, { ...sharer, shareId: unknownId() });
    await notAllowed(h.app, { ...sharer, shareId: await createShare(h.app, sharer.owner) });
    expect(stored(h)).toBe(0);
  });

  it('is refused after the friend unsubscribed, although the permission stays', async () => {
    const h = harness();
    const sharer = await setup(h.app);
    await request(h.app)
      .delete('/api/v1/subscriptions/self')
      .set(...auth(sharer.readerToken))
      .expect(204);
    await notAllowed(h.app, sharer);
  });

  it('is refused once the reader expired, although the permission stays', async () => {
    const h = harness();
    const sharer = await setup(h.app);
    h.advance(181 * DAY);
    runCleanup(h.db, h.services.shares, h.config.retention, h.now());
    sharer.friend.token = await login(h.app, sharer.friend.identity);
    await notAllowed(h.app, sharer);
  });

  it('is refused after the access, the permission or the friendship was removed', async () => {
    for (const path of [
      (s: Sharer) => permissionPath(s),
      (s: Sharer) => `/api/v1/shares/${s.shareId}/friends/${s.friendship.friendshipId}`,
    ]) {
      const { app } = harness();
      const sharer = await setup(app);
      await request(app)
        .delete(path(sharer))
        .set(...byOwner(sharer))
        .expect(204);
      await notAllowed(app, sharer);
    }
    const { app } = harness();
    const sharer = await setup(app);
    await request(app)
      .delete(`/api/v1/friendships/${sharer.friendship.friendshipId}`)
      .set(...auth(sharer.friend.token))
      .expect(204);
    await notAllowed(app, sharer);
  });

  it('answers key_rotated until the friend holds the current key', async () => {
    const h = harness();
    const sharer = await setup(h.app);
    const first = body(sharer);
    await submitted(h.app, sharer, first);
    await request(h.app)
      .post(`/api/v1/shares/${sharer.shareId}/key-rotation`)
      .set(...byOwner(sharer))
      .send({ keyRevision: 2, meta: 'v1.bmV3' })
      .expect(200);

    // the old reader, with the old or even the new revision in the body
    for (const keyRevision of [1, 2]) {
      const res = await submit(h.app, sharer, body(sharer, { keyRevision })).expect(409);
      expect(res.body.code).toBe('key_rotated');
    }

    await grantAccess(h.app, sharer, 2);
    const stale = await submit(h.app, sharer).expect(409);
    expect(stale.body.code).toBe('key_rotated');
    // the dropped request may be sent again with the same requestId
    await submitted(h.app, sharer, body(sharer, { requestId: first.requestId, keyRevision: 2 }));
  });

  it('answers share_ended', async () => {
    const { app } = harness();
    const sharer = await setup(app);
    await request(app)
      .delete(`/api/v1/shares/${sharer.shareId}`)
      .set(...byOwner(sharer))
      .expect(204);
    const res = await submit(app, sharer).expect(410);
    expect(res.body.code).toBe('share_ended');
  });

  it('refuses a requestId another identity used in the share', async () => {
    const { app } = harness();
    const sharer = await setup(app);
    const other = await addFriend(app, sharer);
    await allow(app, other);
    const { requestId } = await submitted(app, sharer);
    const res = await submit(app, other, body(other, { requestId })).expect(409);
    expect(res.body.code).toBe('request_id_conflict');
    expect(res.body.payload).toBeUndefined();
  });

  it('verifies the signature over everything outside the ciphertext', async () => {
    const h = harness();
    const sharer = await setup(h.app);
    const wrong: SignOptions[] = [
      { server: 'https://other.example.com' },
      { shareId: unknownId() },
      { keyRevision: 2 },
      { signer: sharer.person.identity },
      { owner: sharer.friend.identity },
      { requestId: unknownId() },
      { payload: 'v1.b3RoZXI' },
    ];
    for (const signed of wrong) {
      const res = await submit(h.app, sharer, body(sharer, {}, signed)).expect(401);
      expect(res.body.code, Object.keys(signed)[0]).toBe('signature_invalid');
    }
    expect(stored(h)).toBe(0);
  });

  it('checks the shape of the body', async () => {
    const { app } = harness();
    const sharer = await setup(app);
    const payload = `v1.${'A'.repeat(1021)}`;
    for (const values of [
      { requestId: 'nope' },
      { keyRevision: 0 },
      { payload: `${payload}A` },
      { payload: 'plain' },
      { signature: 'short' },
    ]) {
      await submit(app, sharer, body(sharer, values)).expect(400);
    }
    await submit(app, sharer, body(sharer, { payload })).expect(201);
  });

  it('limits the pending requests of a share', async () => {
    const { app } = harness({ MAX_PENDING_WRITE_REQUESTS: '2' });
    const sharer = await setup(app);
    const other = await addFriend(app, sharer);
    await allow(app, other);
    const send = body(sharer);
    const sent = await submitted(app, sharer, send);
    await submitted(app, other);
    const res = await submit(app, sharer).expect(429);
    expect(res.body.code).toBe('rate_limited');
    await submit(app, sharer, send).expect(200);
    await ack(app, sharer, sent).expect(204);
    await submitted(app, sharer);
  });

  it('limits the requests per hour, identity and share', async () => {
    const h = harness({ RATE_LIMIT_WRITES: '2' });
    const sharer = await setup(h.app);
    const other = await addFriend(h.app, sharer);
    await allow(h.app, other);
    await ack(h.app, sharer, await submitted(h.app, sharer)).expect(204);
    await submitted(h.app, sharer);
    const res = await submit(h.app, sharer).expect(429);
    expect(res.body.code).toBe('rate_limited');
    await submitted(h.app, other);

    h.advance(HOUR);
    sharer.friend.token = await login(h.app, sharer.friend.identity);
    await submitted(h.app, sharer);
  });
});

describe('who may answer a write request', () => {
  it('is only the owner of the share', async () => {
    const { app } = harness();
    const sharer = await setup(app);
    const sent = await submitted(app, sharer);
    const stranger = await createOwner(app);
    for (const res of [
      await ack(app, sharer, sent, {}, stranger.deviceToken).expect(404),
      await ack(app, sharer, { ...sent, writeRequestId: unknownId() }).expect(404),
    ]) {
      expect(res.body.code).toBe('write_request_not_found');
    }
  });

  it('needs an active identity of the owner person', async () => {
    const h = harness();
    const sharer = await setup(h.app);
    const sent = await submitted(h.app, sharer);
    const tablet = await addDevice(h.app, sharer.person);
    await request(h.app)
      .delete(`/api/v1/identities/${tablet.identity.identityId}`)
      .set(...auth(sharer.person.token))
      .expect(204);
    // another person bound to the same owner, but not part of the friendship
    const roommate = await registerIdentity(h.app, { deviceToken: sharer.owner.deviceToken });
    const elsewhere = await setupSharer(h.app);

    for (const signer of [
      sharer.friend.identity,
      tablet.identity,
      roommate,
      elsewhere.person.identity,
      { ...roommate, identityId: unknownId() },
    ]) {
      const res = await ack(h.app, sharer, sent, { signer }).expect(409);
      expect(res.body.code).toBe('owner_not_bound');
    }
    expect(await own(h.app, sharer)).toMatchObject([{ state: 'pending' }]);
  });

  it('needs the current key revision and a valid signature', async () => {
    const { app } = harness();
    const sharer = await setup(app);
    const sent = await submitted(app, sharer);
    const rotated = await ack(app, sharer, sent, { keyRevision: 2 }).expect(409);
    expect(rotated.body.code).toBe('key_revision_conflict');

    const wrong: AckOptions[] = [
      { server: 'https://other.example.com' },
      { shareId: unknownId() },
      { senderFingerprint: sharer.person.identity.fingerprint },
      { requestId: unknownId() },
      { signedBy: sharer.friend.identity },
    ];
    for (const options of wrong) {
      const res = await ack(app, sharer, sent, options).expect(401);
      expect(res.body.code, Object.keys(options)[0]).toBe('signature_invalid');
    }
    await request(app)
      .post(`/api/v1/write-requests/${sent.writeRequestId}/ack`)
      .set(...byOwner(sharer))
      .send({})
      .expect(400);
    expect(await own(app, sharer)).toMatchObject([{ state: 'pending' }]);
  });
});

describe('dropping write requests', () => {
  const cases: [string, (app: App, sharer: Writing) => request.Test, number][] = [
    [
      'the permission is removed',
      (app, s) =>
        request(app)
          .delete(permissionPath(s))
          .set(...byOwner(s)),
      1,
    ],
    [
      'the access of the friend is removed',
      (app, s) =>
        request(app)
          .delete(`/api/v1/shares/${s.shareId}/friends/${s.friendship.friendshipId}`)
          .set(...byOwner(s)),
      1,
    ],
    [
      'the friend unsubscribes',
      (app, s) =>
        request(app)
          .delete('/api/v1/subscriptions/self')
          .set(...auth(s.readerToken)),
      1,
    ],
    [
      'the sending identity is removed',
      (app, s) =>
        request(app)
          .delete(`/api/v1/identities/${s.friend.identity.identityId}`)
          .set(...auth(s.friend.token)),
      0,
    ],
    [
      'the friendship ends',
      (app, s) =>
        request(app)
          .delete(`/api/v1/friendships/${s.friendship.friendshipId}`)
          .set(...auth(s.friend.token)),
      0,
    ],
    [
      'the share ends',
      (app, s) =>
        request(app)
          .delete(`/api/v1/shares/${s.shareId}`)
          .set(...byOwner(s)),
      0,
    ],
  ];

  // the last number is how many answered requests stay
  it.each(cases)('drops them when %s', async (name, act, answered) => {
    const h = harness();
    const sharer = await setup(h.app);
    await ack(h.app, sharer, await submitted(h.app, sharer)).expect(204);
    await submitted(h.app, sharer);
    await act(h.app, sharer).expect(204);
    // ending the friendship or the share takes the answered request along; removing the last
    // identity of the friend ends the friendship
    expect(stored(h), name).toBe(answered);
    expect(await pending(h.app, sharer.owner.deviceToken)).toEqual([]);
  });

  it('drops only the pending ones at a key rotation', async () => {
    const h = harness();
    const sharer = await setup(h.app);
    await ack(h.app, sharer, await submitted(h.app, sharer)).expect(204);
    await submitted(h.app, sharer);
    await request(h.app)
      .post(`/api/v1/shares/${sharer.shareId}/key-rotation`)
      .set(...byOwner(sharer))
      .send({ keyRevision: 2, meta: 'v1.bmV3' })
      .expect(200);
    expect(stored(h)).toBe(1);
    expect(await pending(h.app, sharer.owner.deviceToken)).toEqual([]);
  });

  it.each([
    ['removing its reader', 'reader'],
    ['removing the identity', 'identity'],
    ['unsubscribing', 'self'],
  ])('keeps the requests of the other device of a friend when %s', async (_name, how) => {
    const h = harness();
    const sharer = await setup(h.app);
    const laptop = { ...sharer, friend: await addDevice(h.app, sharer.friend) };
    const laptopToken = await grantAccess(h.app, laptop);
    await submitted(h.app, sharer);
    await submitted(h.app, laptop);

    if (how === 'reader') {
      const readers = await request(h.app)
        .get(`/api/v1/shares/${sharer.shareId}/readers`)
        .set(...byOwner(sharer))
        .expect(200);
      const reader = (readers.body.readers as { readerId: string; identityId: string }[]).find(
        (item) => item.identityId === laptop.friend.identity.identityId,
      );
      await request(h.app)
        .delete(`/api/v1/shares/${sharer.shareId}/readers/${reader?.readerId ?? ''}`)
        .set(...byOwner(sharer))
        .expect(204);
    } else if (how === 'identity') {
      await request(h.app)
        .delete(`/api/v1/identities/${laptop.friend.identity.identityId}`)
        .set(...auth(sharer.friend.token))
        .expect(204);
    } else {
      await request(h.app)
        .delete('/api/v1/subscriptions/self')
        .set(...auth(laptopToken))
        .expect(204);
    }
    expect(await pending(h.app, sharer.owner.deviceToken)).toMatchObject([
      { senderIdentityId: sharer.friend.identity.identityId },
    ]);
  });

  it('cleans up pending requests after 14 days and answered ones 7 days after the answer', async () => {
    const h = harness();
    const sharer = await setup(h.app);
    const cleanup = (): number =>
      runCleanup(h.db, h.services.shares, h.config.retention, h.now()).writeRequestsDeleted;
    const sent = await submitted(h.app, sharer);
    await submitted(h.app, sharer);
    h.advance(5 * DAY);
    await ack(h.app, sharer, sent).expect(204);
    h.advance(5 * DAY);
    await ack(h.app, sharer, sent, { payload: 'v1.dW5kb25l' }).expect(204);
    h.advance(4 * DAY - 1);
    expect(cleanup()).toBe(0);
    h.advance(1);
    expect(cleanup()).toBe(1);
    h.advance(3 * DAY - 1);
    expect(cleanup()).toBe(0);
    h.advance(1);
    expect(cleanup()).toBe(1);
    expect(stored(h)).toBe(0);
  });
});
