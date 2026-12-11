import { generateKeyPairSync, randomUUID, sign, type KeyObject } from 'node:crypto';
import { type Application } from 'express';
import request from 'supertest';
import {
  authMessage,
  endorsementMessage,
  fingerprint,
  registrationMessage,
} from '../crypto/identity-crypto.js';
import { bearer } from './harness.js';

/** Base URL the test servers are configured with (PUBLIC_URL), used in every signed message. */
export const TEST_SERVER = 'https://habits.example.com/habits';

export interface TestKeys {
  x25519PublicKey: string;
  ed25519PublicKey: string;
  ed25519PrivateKey: KeyObject;
  fingerprint: string;
}

/** A fresh key pair set like a device would generate it. */
export function newKeys(): TestKeys {
  const x = generateKeyPairSync('x25519');
  const e = generateKeyPairSync('ed25519');
  const xRaw = x.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  const eRaw = e.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  return {
    x25519PublicKey: xRaw.toString('base64url'),
    ed25519PublicKey: eRaw.toString('base64url'),
    ed25519PrivateKey: e.privateKey,
    fingerprint: fingerprint(xRaw, eRaw),
  };
}

export const signText = (keys: TestKeys, message: string): string =>
  sign(null, Buffer.from(message, 'utf8'), keys.ed25519PrivateKey).toString('base64url');

export interface TestIdentity {
  identityId: string;
  personId: string;
  keys: TestKeys;
  fingerprint: string;
}

export interface RegisterOptions {
  name?: string;
  deviceToken?: string;
  endorser?: TestIdentity;
  server?: string;
}

export function registrationBody(
  keys: TestKeys,
  options: RegisterOptions = {},
): Record<string, unknown> {
  const server = options.server ?? TEST_SERVER;
  return {
    x25519PublicKey: keys.x25519PublicKey,
    ed25519PublicKey: keys.ed25519PublicKey,
    signature: signText(
      keys,
      registrationMessage(server, keys.x25519PublicKey, keys.ed25519PublicKey),
    ),
    ...(options.name === undefined ? {} : { name: options.name }),
    ...(options.deviceToken === undefined ? {} : { deviceToken: options.deviceToken }),
    ...(options.endorser === undefined
      ? {}
      : {
          endorsement: {
            endorserIdentityId: options.endorser.identityId,
            signature: signText(
              options.endorser.keys,
              endorsementMessage(server, options.endorser.fingerprint, keys.fingerprint),
            ),
          },
        }),
  };
}

export async function registerIdentity(
  app: Application,
  options: RegisterOptions = {},
): Promise<TestIdentity> {
  const keys = newKeys();
  const res = await request(app)
    .post('/api/v1/identities')
    .send(registrationBody(keys, options))
    .expect(201);
  return {
    identityId: res.body.identityId as string,
    personId: res.body.personId as string,
    keys,
    fingerprint: res.body.fingerprint as string,
  };
}

/** Challenge, signature, session token: the login of an identity. */
export async function login(
  app: Application,
  identity: TestIdentity,
  server = TEST_SERVER,
): Promise<string> {
  const challenge = await request(app)
    .post('/api/v1/identities/challenges')
    .send({ identityId: identity.identityId })
    .expect(201);
  const signature = signText(
    identity.keys,
    authMessage(
      server,
      identity.identityId,
      challenge.body.challengeId as string,
      challenge.body.nonce as string,
    ),
  );
  const session = await request(app)
    .post('/api/v1/identities/sessions')
    .send({ identityId: identity.identityId, challengeId: challenge.body.challengeId, signature })
    .expect(201);
  return session.body.sessionToken as string;
}

export const auth = (token: string): [string, string] => ['Authorization', bearer(token)];

export const unknownId = (): string => randomUUID();
