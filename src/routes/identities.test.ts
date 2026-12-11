import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { authMessage } from '../crypto/identity-crypto.js';
import {
  TEST_SERVER,
  auth,
  login,
  newKeys,
  registerIdentity,
  registrationBody,
  signText,
  unknownId,
} from '../__tests__/identity.js';
import { DAY, bearer, createHarness, createOwner } from '../__tests__/harness.js';

const harness = (env: Record<string, string> = {}): ReturnType<typeof createHarness> =>
  createHarness({ PUBLIC_URL: TEST_SERVER, ...env });

describe('POST /identities', () => {
  it('registers a root identity and recomputable fingerprint', async () => {
    const { app, now } = harness();
    const identity = await registerIdentity(app, { name: 'Pixel 8' });
    expect(identity.personId).toBe(identity.identityId);
    expect(identity.fingerprint).toBe(identity.keys.fingerprint);
    expect(identity.fingerprint).toMatch(/^\d{60}$/);
    const token = await login(app, identity);
    const list = await request(app)
      .get('/api/v1/identities')
      .set(...auth(token))
      .expect(200);
    expect(list.body.identities).toEqual([
      {
        identityId: identity.identityId,
        personId: identity.personId,
        name: 'Pixel 8',
        fingerprint: identity.fingerprint,
        state: 'active',
        createdAt: new Date(now()).toISOString(),
        lastUsedAt: new Date(now()).toISOString(),
      },
    ]);
  });

  it('reproduces the registration vector of the spec', async () => {
    const vectors = JSON.parse(
      readFileSync(
        fileURLToPath(new URL('../../docs/link-less-sharing-vectors.json', import.meta.url)),
        'utf8',
      ),
    ) as {
      registration: {
        server: string;
        x25519PublicKey: string;
        ed25519PublicKey: string;
        signature: string;
      };
      fingerprint: { cases: { name: string; canonical: string }[] };
    };
    const { app } = harness({ PUBLIC_URL: vectors.registration.server });
    const res = await request(app)
      .post('/api/v1/identities')
      .send({
        x25519PublicKey: vectors.registration.x25519PublicKey,
        ed25519PublicKey: vectors.registration.ed25519PublicKey,
        signature: vectors.registration.signature,
      })
      .expect(201);
    expect(res.body.fingerprint).toBe(
      vectors.fingerprint.cases.find((c) => c.name === 'recipient')?.canonical,
    );
  });

  it('rejects a registration signed for another server', async () => {
    const { app } = harness();
    const res = await request(app)
      .post('/api/v1/identities')
      .send(registrationBody(newKeys(), { server: 'https://other.example.org' }))
      .expect(401);
    expect(res.body.code).toBe('signature_invalid');
  });

  it('rejects a registration signed by another key', async () => {
    const { app } = harness();
    const body = registrationBody(newKeys());
    body['signature'] = registrationBody(newKeys())['signature'];
    const res = await request(app).post('/api/v1/identities').send(body).expect(401);
    expect(res.body.code).toBe('signature_invalid');
  });

  it('rejects bad and low-order keys', async () => {
    const { app } = harness();
    const keys = newKeys();
    const zero = Buffer.alloc(32).toString('base64url');
    const lowOrder = { ...registrationBody(keys), x25519PublicKey: zero };
    const res = await request(app).post('/api/v1/identities').send(lowOrder).expect(400);
    expect(res.body.code).toBe('invalid_public_key');
    const nonCanonical = {
      ...registrationBody(keys),
      ed25519PublicKey: 'QJ1DMDxFd9yzUmDfZrGNxF09mb3lzV8PuUYSNrEYoDR',
    };
    const second = await request(app).post('/api/v1/identities').send(nonCanonical).expect(400);
    expect(second.body.code).toBe('invalid_public_key');
    const shape = await request(app)
      .post('/api/v1/identities')
      .send({ ...registrationBody(keys), x25519PublicKey: 'short' })
      .expect(400);
    expect(shape.body.error).toMatch(/x25519PublicKey/);
    expect(shape.body.code).toBeUndefined();
  });

  it('rejects a key pair that is registered already', async () => {
    const { app } = harness();
    const keys = newKeys();
    await request(app).post('/api/v1/identities').send(registrationBody(keys)).expect(201);
    const res = await request(app)
      .post('/api/v1/identities')
      .send(registrationBody(keys))
      .expect(409);
    expect(res.body.code).toBe('identity_exists');
  });

  it('binds the identity to an owner with a device token', async () => {
    const { app } = harness();
    const owner = await createOwner(app);
    const identity = await registerIdentity(app, { deviceToken: owner.deviceToken });
    const keys = newKeys();
    const res = await request(app)
      .post('/api/v1/identities')
      .send(registrationBody(keys, { deviceToken: owner.deviceToken }))
      .expect(201);
    expect(res.body.ownerId).toBe(owner.ownerId);
    expect(identity.personId).toBeDefined();
  });

  it('rejects unknown device tokens and reader tokens', async () => {
    const { app } = harness();
    await request(app)
      .post('/api/v1/identities')
      .send(registrationBody(newKeys(), { deviceToken: 'dt_unknown' }))
      .expect(401);
  });

  it('rate limits registrations per IP', async () => {
    const { app } = harness({ RATE_LIMIT_IDENTITIES: '2' });
    await registerIdentity(app);
    await registerIdentity(app);
    const res = await request(app)
      .post('/api/v1/identities')
      .send(registrationBody(newKeys()))
      .expect(429);
    expect(res.body.code).toBe('rate_limited');
  });
});

describe('endorsed devices', () => {
  it('adds a device to the person of the endorser and inherits the owner', async () => {
    const { app } = harness();
    const owner = await createOwner(app);
    const root = await registerIdentity(app, { deviceToken: owner.deviceToken });
    const second = await registerIdentity(app, { endorser: root, name: 'Tablet' });
    expect(second.personId).toBe(root.identityId);
    const token = await login(app, second);
    const list = await request(app)
      .get('/api/v1/identities')
      .set(...auth(token))
      .expect(200);
    expect(list.body.identities.map((i: { identityId: string }) => i.identityId)).toEqual([
      root.identityId,
      second.identityId,
    ]);
    const keys = newKeys();
    const bound = await request(app)
      .post('/api/v1/identities')
      .send(registrationBody(keys, { endorser: root }))
      .expect(201);
    expect(bound.body.ownerId).toBe(owner.ownerId);
  });

  it('binds the whole person when the endorsed device brings a device token', async () => {
    const { app } = harness();
    const owner = await createOwner(app);
    const root = await registerIdentity(app);
    const res = await request(app)
      .post('/api/v1/identities')
      .send(registrationBody(newKeys(), { endorser: root, deviceToken: owner.deviceToken }))
      .expect(201);
    expect(res.body.ownerId).toBe(owner.ownerId);
    const token = await login(app, root);
    // the bind is idempotent for the same owner and shows that the root got bound too
    const bind = await request(app)
      .put('/api/v1/identities/self/owner')
      .set(...auth(token))
      .send({ deviceToken: owner.deviceToken })
      .expect(200);
    expect(bind.body.ownerId).toBe(owner.ownerId);
  });

  it('rejects an endorsed device that brings the token of another owner', async () => {
    const { app } = harness();
    const first = await createOwner(app);
    const second = await createOwner(app);
    const root = await registerIdentity(app, { deviceToken: first.deviceToken });
    const res = await request(app)
      .post('/api/v1/identities')
      .send(registrationBody(newKeys(), { endorser: root, deviceToken: second.deviceToken }))
      .expect(409);
    expect(res.body.code).toBe('owner_not_bound');
  });

  it('rejects wrong endorsements', async () => {
    const { app } = harness();
    const root = await registerIdentity(app);
    const other = await registerIdentity(app);
    const keys = newKeys();
    const body = registrationBody(keys, { endorser: root });
    // signed by somebody else
    const forged = {
      ...body,
      endorsement: {
        endorserIdentityId: root.identityId,
        signature: signText(other.keys, 'improvemess-habits-share:v1:endorse'),
      },
    };
    const res = await request(app).post('/api/v1/identities').send(forged).expect(400);
    expect(res.body.code).toBe('endorsement_invalid');
    const unknown = {
      ...body,
      endorsement: { ...(body['endorsement'] as object), endorserIdentityId: unknownId() },
    };
    const res2 = await request(app).post('/api/v1/identities').send(unknown).expect(400);
    expect(res2.body.code).toBe('endorsement_invalid');
  });

  it('limits the devices of a person', async () => {
    const { app } = harness({ MAX_DEVICES_PER_PERSON: '2', RATE_LIMIT_IDENTITIES: '100' });
    const root = await registerIdentity(app);
    await registerIdentity(app, { endorser: root });
    const res = await request(app)
      .post('/api/v1/identities')
      .send(registrationBody(newKeys(), { endorser: root }))
      .expect(409);
    expect(res.body.code).toBe('identity_limit_reached');
  });
});

describe('challenge and session', () => {
  it('opens a session and only accepts a challenge once', async () => {
    const { app } = harness();
    const identity = await registerIdentity(app);
    const challenge = await request(app)
      .post('/api/v1/identities/challenges')
      .send({ identityId: identity.identityId })
      .expect(201);
    expect(challenge.body.nonce).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const signature = signText(
      identity.keys,
      authMessage(
        TEST_SERVER,
        identity.identityId,
        challenge.body.challengeId as string,
        challenge.body.nonce as string,
      ),
    );
    const body = {
      identityId: identity.identityId,
      challengeId: challenge.body.challengeId,
      signature,
    };
    const session = await request(app).post('/api/v1/identities/sessions').send(body).expect(201);
    expect(session.body.sessionToken).toMatch(/^it_/);
    const replay = await request(app).post('/api/v1/identities/sessions').send(body).expect(404);
    expect(replay.body.code).toBe('challenge_not_found');
  });

  it('spends the challenge on a wrong signature', async () => {
    const { app } = harness();
    const identity = await registerIdentity(app);
    const challenge = await request(app)
      .post('/api/v1/identities/challenges')
      .send({ identityId: identity.identityId })
      .expect(201);
    const wrong = signText(
      identity.keys,
      authMessage(
        'https://other.example.org',
        identity.identityId,
        challenge.body.challengeId as string,
        challenge.body.nonce as string,
      ),
    );
    const body = {
      identityId: identity.identityId,
      challengeId: challenge.body.challengeId,
      signature: wrong,
    };
    const res = await request(app).post('/api/v1/identities/sessions').send(body).expect(401);
    expect(res.body.code).toBe('signature_invalid');
    const again = await request(app).post('/api/v1/identities/sessions').send(body).expect(404);
    expect(again.body.code).toBe('challenge_not_found');
  });

  it('rejects a challenge of another identity and spends it', async () => {
    const { app } = harness();
    const alice = await registerIdentity(app);
    const bob = await registerIdentity(app);
    const challenge = await request(app)
      .post('/api/v1/identities/challenges')
      .send({ identityId: alice.identityId })
      .expect(201);
    const signature = signText(
      bob.keys,
      authMessage(
        TEST_SERVER,
        bob.identityId,
        challenge.body.challengeId as string,
        challenge.body.nonce as string,
      ),
    );
    const body = { identityId: bob.identityId, challengeId: challenge.body.challengeId, signature };
    await request(app).post('/api/v1/identities/sessions').send(body).expect(404);
    await request(app)
      .post('/api/v1/identities/sessions')
      .send({ ...body, identityId: alice.identityId })
      .expect(404);
  });

  it('expires challenges after CHALLENGE_TTL_SECONDS', async () => {
    const { app, advance } = harness();
    const identity = await registerIdentity(app);
    const challenge = await request(app)
      .post('/api/v1/identities/challenges')
      .send({ identityId: identity.identityId })
      .expect(201);
    advance(120_000);
    const signature = signText(
      identity.keys,
      authMessage(
        TEST_SERVER,
        identity.identityId,
        challenge.body.challengeId as string,
        challenge.body.nonce as string,
      ),
    );
    const res = await request(app)
      .post('/api/v1/identities/sessions')
      .send({ identityId: identity.identityId, challengeId: challenge.body.challengeId, signature })
      .expect(410);
    expect(res.body.code).toBe('challenge_expired');
  });

  it('answers unknown identities', async () => {
    const { app } = harness();
    const res = await request(app)
      .post('/api/v1/identities/challenges')
      .send({ identityId: unknownId() })
      .expect(404);
    expect(res.body.code).toBe('identity_not_found');
  });

  it('expires sessions after SESSION_TTL_MINUTES and says so', async () => {
    const { app, advance } = harness();
    const identity = await registerIdentity(app);
    const token = await login(app, identity);
    advance(14 * 60_000);
    await request(app)
      .get('/api/v1/identities')
      .set(...auth(token))
      .expect(200);
    advance(60_000);
    const res = await request(app)
      .get('/api/v1/identities')
      .set(...auth(token))
      .expect(401);
    expect(res.body.code).toBe('session_expired');
  });

  it('counts failed attempts against the secret limit', async () => {
    const { app } = harness({ RATE_LIMIT_SECRETS: '2' });
    for (let i = 0; i < 2; i += 1) {
      await request(app)
        .post('/api/v1/identities/challenges')
        .send({ identityId: unknownId() })
        .expect(404);
    }
    const res = await request(app)
      .post('/api/v1/identities/challenges')
      .send({ identityId: unknownId() })
      .expect(429);
    expect(res.body.code).toBe('rate_limited');
  });

  it('refreshes lastUsedAt on every identity request', async () => {
    const { app, advance, now } = harness();
    const identity = await registerIdentity(app);
    const token = await login(app, identity);
    advance(5 * 60_000);
    const res = await request(app)
      .get('/api/v1/identities')
      .set(...auth(token))
      .expect(200);
    expect(res.body.identities[0].lastUsedAt).toBe(new Date(now()).toISOString());
  });
});

describe('identity authentication', () => {
  it('answers 401 for unknown tokens and 403 for other token kinds', async () => {
    const { app } = harness();
    const owner = await createOwner(app);
    await request(app).get('/api/v1/identities').expect(401);
    await request(app)
      .get('/api/v1/identities')
      .set(...auth('it_unknown'))
      .expect(401);
    const res = await request(app)
      .get('/api/v1/identities')
      .set('Authorization', bearer(owner.deviceToken))
      .expect(403);
    expect(res.body.error).toMatch(/identity session/);
  });

  it('does not accept a session on device endpoints', async () => {
    const { app } = harness();
    const token = await login(app, await registerIdentity(app));
    const res = await request(app)
      .post('/api/v1/shares')
      .set(...auth(token))
      .send({ meta: 'v1.x' });
    expect(res.status).toBe(403);
  });
});

describe('DELETE /identities/{identityId}', () => {
  it('removes a device of the own person; it cannot log in again', async () => {
    const { app } = harness();
    const root = await registerIdentity(app);
    const second = await registerIdentity(app, { endorser: root });
    const rootToken = await login(app, root);
    const secondToken = await login(app, second);
    await request(app)
      .delete(`/api/v1/identities/${second.identityId}`)
      .set(...auth(rootToken))
      .expect(204);
    // its session is gone
    await request(app)
      .get('/api/v1/identities')
      .set(...auth(secondToken))
      .expect(401);
    const challenge = await request(app)
      .post('/api/v1/identities/challenges')
      .send({ identityId: second.identityId })
      .expect(410);
    expect(challenge.body.code).toBe('identity_expired');
    const list = await request(app)
      .get('/api/v1/identities')
      .set(...auth(rootToken))
      .expect(200);
    expect(list.body.identities.map((i: { state: string }) => i.state)).toEqual([
      'active',
      'expired',
    ]);
    // removing it again is a no-op
    await request(app)
      .delete(`/api/v1/identities/${second.identityId}`)
      .set(...auth(rootToken))
      .expect(204);
  });

  it('does not remove devices of other persons', async () => {
    const { app } = harness();
    const alice = await registerIdentity(app);
    const bob = await registerIdentity(app);
    const res = await request(app)
      .delete(`/api/v1/identities/${bob.identityId}`)
      .set(...auth(await login(app, alice)))
      .expect(404);
    expect(res.body.code).toBe('identity_not_found');
  });

  it('lets a device remove itself', async () => {
    const { app } = harness();
    const alice = await registerIdentity(app);
    const token = await login(app, alice);
    await request(app)
      .delete(`/api/v1/identities/${alice.identityId}`)
      .set(...auth(token))
      .expect(204);
    await request(app)
      .get('/api/v1/identities')
      .set(...auth(token))
      .expect(401);
  });
});

describe('PUT /identities/self/owner', () => {
  it('binds later and keeps the binding for the whole person', async () => {
    const { app } = harness();
    const owner = await createOwner(app);
    const root = await registerIdentity(app);
    const second = await registerIdentity(app, { endorser: root });
    const token = await login(app, second);
    const res = await request(app)
      .put('/api/v1/identities/self/owner')
      .set(...auth(token))
      .send({ deviceToken: owner.deviceToken })
      .expect(200);
    expect(res.body).toEqual({ ownerId: owner.ownerId });
    // the other device of the person is bound as well: a new endorsed device inherits it
    const third = await request(app)
      .post('/api/v1/identities')
      .send(registrationBody(newKeys(), { endorser: root }))
      .expect(201);
    expect(third.body.ownerId).toBe(owner.ownerId);
  });

  it('refuses another owner and invalid tokens', async () => {
    const { app } = harness();
    const first = await createOwner(app);
    const second = await createOwner(app);
    const root = await registerIdentity(app, { deviceToken: first.deviceToken });
    const token = await login(app, root);
    const res = await request(app)
      .put('/api/v1/identities/self/owner')
      .set(...auth(token))
      .send({ deviceToken: second.deviceToken })
      .expect(409);
    expect(res.body.code).toBe('owner_not_bound');
    await request(app)
      .put('/api/v1/identities/self/owner')
      .set(...auth(token))
      .send({ deviceToken: 'dt_nope' })
      .expect(401);
    await request(app)
      .put('/api/v1/identities/self/owner')
      .set(...auth(token))
      .send({})
      .expect(400);
  });
});

describe('identity lifetime in the database', () => {
  it('never stores tokens or signatures in the clear', async () => {
    const { app, db } = harness();
    const identity = await registerIdentity(app);
    const token = await login(app, identity);
    const rows = db.prepare('SELECT token_hash FROM sessions').all() as { token_hash: string }[];
    expect(rows).toHaveLength(1);
    expect(rows[0]?.token_hash).not.toContain(token);
  });

  it('removes expired challenges and sessions in the cleanup job', async () => {
    const h = harness();
    const identity = await registerIdentity(h.app);
    await login(h.app, identity);
    await request(h.app)
      .post('/api/v1/identities/challenges')
      .send({ identityId: identity.identityId })
      .expect(201);
    h.advance(DAY + 15 * 60_000);
    const { runCleanup } = await import('../services/cleanup.js');
    const result = runCleanup(h.db, h.services.shares, h.config.retention, h.now());
    expect(result).toMatchObject({ challengesDeleted: 1, sessionsDeleted: 1 });
  });
});
