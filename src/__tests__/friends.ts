import { type Application } from 'express';
import request from 'supertest';
import { auth, login, registerIdentity, type TestIdentity } from './identity.js';

export interface TestPerson {
  identity: TestIdentity;
  token: string;
}

export async function newPerson(app: Application): Promise<TestPerson> {
  const identity = await registerIdentity(app);
  return { identity, token: await login(app, identity) };
}

export async function createCode(
  app: Application,
  person: TestPerson,
  body: Record<string, unknown> = {},
): Promise<string> {
  const res = await request(app)
    .post('/api/v1/friend-codes')
    .set(...auth(person.token))
    .send(body)
    .expect(201);
  return res.body.code as string;
}

export interface Friendship {
  friendshipId: string;
  requestId: string;
}

/** The issuer creates a code, the requester asks, the issuer accepts. */
export async function befriend(
  app: Application,
  issuer: TestPerson,
  requester: TestPerson,
): Promise<Friendship> {
  const code = await createCode(app, issuer, { displayName: 'Alice' });
  const sent = await request(app)
    .post(`/api/v1/friend-codes/${code}/requests`)
    .set(...auth(requester.token))
    .send({ displayName: 'Bob' })
    .expect(201);
  const requestId = sent.body.requestId as string;
  const accepted = await request(app)
    .post(`/api/v1/friend-requests/${requestId}/accept`)
    .set(...auth(issuer.token))
    .expect(200);
  return { friendshipId: accepted.body.friendshipId as string, requestId };
}
