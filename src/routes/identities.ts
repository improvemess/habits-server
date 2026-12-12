import { Router, type Request, type RequestHandler, type Response } from 'express';
import { iso } from '../clock.js';
import { authenticate, getIdentityAuth } from '../middleware/auth.js';
import { mergePaths, operation } from '../openapi/operation.js';
import {
  bindOwnerSchema,
  challengeSchema,
  createChallengeSchema,
  createSessionSchema,
  identitiesSchema,
  identitySchema,
  ownerBindingSchema,
  registerIdentitySchema,
  sessionSchema,
} from '../schemas.js';
import { type TokenAuthenticator } from '../services/auth.js';
import { type IdentityService } from '../services/identity-service.js';
import { parse } from '../validation.js';
import { type ServerUrl } from './server-url.js';

const TAG = 'Identities';

const sessionErrors = {
  401: 'Missing or invalid session token, or the session expired (`session_expired`)',
  403: 'This endpoint needs an identity session',
} as const;

export const openApiPaths = mergePaths(
  operation({
    method: 'post',
    path: '/api/v1/identities',
    tag: TAG,
    summary: 'Register an identity',
    description: [
      'Registers the two public keys of a device (X25519 for key agreement, Ed25519 for',
      'signatures). The Ed25519 key signs `improvemess-habits-share:v1:register`, the server',
      'base URL and both keys, which proves possession. Without `endorsement` the identity is',
      "the root of a new person; with it the identity becomes another device of the endorser's",
      'person (at most `MAX_DEVICES_PER_PERSON`). An optional `deviceToken` binds the person to',
      'an owner so that it can share habits. Rate limited per IP (`RATE_LIMIT_IDENTITIES`).',
      "The client must recompute the fingerprint and ignore the server's value. The private",
      'keys never leave the device.',
    ].join(' '),
    auth: 'none',
    body: registerIdentitySchema,
    responses: { 201: { description: 'Identity registered', schema: identitySchema } },
    errors: {
      400: 'Invalid body, `invalid_public_key` or `endorsement_invalid`',
      401: 'The registration signature does not verify (`signature_invalid`) or the device token is unknown',
      409: '`identity_exists`, `identity_limit_reached` or `owner_not_bound`',
    },
  }),
  operation({
    method: 'post',
    path: '/api/v1/identities/challenges',
    tag: TAG,
    summary: 'Request a login challenge',
    description: [
      'Issues a single-use random challenge for the identity, valid for `CHALLENGE_TTL_SECONDS`',
      '(120). Sign it as described at `POST /api/v1/identities/sessions`. Failed attempts count',
      'against `RATE_LIMIT_SECRETS`.',
    ].join(' '),
    auth: 'none',
    body: createChallengeSchema,
    responses: { 201: { description: 'Challenge issued', schema: challengeSchema } },
    errors: {
      400: 'Invalid request body',
      404: 'Unknown identity (`identity_not_found`)',
      410: 'The identity expired or was removed (`identity_expired`)',
    },
  }),
  operation({
    method: 'post',
    path: '/api/v1/identities/sessions',
    tag: TAG,
    summary: 'Open a session',
    description: [
      'Verifies the Ed25519 signature of the message',
      '`improvemess-habits-share:v1:auth LF {serverBaseUrl} LF {identityId} LF {challengeId} LF {nonce}`',
      '(`LF` = 0x0A) and returns a bearer session token (`it_…`) valid for `SESSION_TTL_MINUTES`',
      '(15). The challenge is deleted on the first attempt, whether it succeeds or not.',
      'Failed attempts count against `RATE_LIMIT_SECRETS`.',
    ].join(' '),
    auth: 'none',
    body: createSessionSchema,
    responses: { 201: { description: 'Session opened', schema: sessionSchema } },
    errors: {
      400: 'Invalid request body',
      401: 'The signature does not verify (`signature_invalid`)',
      404: 'Unknown, used or foreign challenge (`challenge_not_found`) or unknown identity (`identity_not_found`)',
      410: '`challenge_expired` or `identity_expired`',
    },
  }),
  operation({
    method: 'get',
    path: '/api/v1/identities',
    tag: TAG,
    summary: 'List the devices of the own person',
    description: "All devices of the caller's person, including removed and expired ones.",
    auth: 'session',
    responses: { 200: { description: 'Devices', schema: identitiesSchema } },
    errors: sessionErrors,
  }),
  operation({
    method: 'delete',
    path: '/api/v1/identities/{identityId}',
    tag: TAG,
    summary: 'Remove a device',
    description: [
      "Removes a device of the caller's person, or the caller itself. Its sessions and",
      'challenges are deleted and it can not log in again. If it was the last active device of',
      'the person, all friendships of the person end (`identity_expired`) and the readers of both',
      'directions are revoked.',
    ].join(' '),
    auth: 'session',
    pathParams: { identityId: 'Identity (device) to remove' },
    responses: { 204: { description: 'Device removed' } },
    errors: { ...sessionErrors, 404: 'Not a device of this person (`identity_not_found`)' },
  }),
  operation({
    method: 'put',
    path: '/api/v1/identities/self/owner',
    tag: TAG,
    summary: 'Bind the person to an owner',
    description: [
      "Binds the caller's person to the owner of a device token, so that it can share habits",
      'with friends (spec 4.3). Both proofs are in one request: the session and the device',
      'token. Idempotent for the same owner.',
    ].join(' '),
    auth: 'session',
    body: bindOwnerSchema,
    responses: { 200: { description: 'Bound', schema: ownerBindingSchema } },
    errors: {
      ...sessionErrors,
      400: 'Invalid request body',
      409: 'The person is bound to another owner (`owner_not_bound`)',
    },
  }),
);

export function createIdentitiesRouter(
  auth: TokenAuthenticator,
  identities: IdentityService,
  serverUrl: ServerUrl,
  registrationLimit: RequestHandler,
  secretLimit: RequestHandler,
): Router {
  const router = Router();
  const session = authenticate(auth, 'identity');

  router.post('/identities', registrationLimit, (req: Request, res: Response) => {
    const body = parse(registerIdentitySchema, req.body);
    const identity = identities.register(serverUrl(req), body);
    res.status(201).json({ ...identity, createdAt: iso(identity.createdAt) });
  });

  router.post('/identities/challenges', secretLimit, (req: Request, res: Response) => {
    const body = parse(createChallengeSchema, req.body);
    const challenge = identities.createChallenge(body.identityId);
    res.status(201).json({ ...challenge, expiresAt: iso(challenge.expiresAt) });
  });

  router.post('/identities/sessions', secretLimit, (req: Request, res: Response) => {
    const body = parse(createSessionSchema, req.body);
    const created = identities.createSession(
      serverUrl(req),
      body.identityId,
      body.challengeId,
      body.signature,
    );
    res.status(201).json({ ...created, expiresAt: iso(created.expiresAt) });
  });

  router.get('/identities', session, (_req: Request, res: Response) => {
    res.json({
      identities: identities.listDevices(getIdentityAuth(res)).map((device) => ({
        ...device,
        createdAt: iso(device.createdAt),
        lastUsedAt: iso(device.lastUsedAt),
      })),
    });
  });

  router.put('/identities/self/owner', session, (req: Request, res: Response) => {
    const body = parse(bindOwnerSchema, req.body);
    res.json({ ownerId: identities.bindOwner(getIdentityAuth(res), body.deviceToken) });
  });

  router.delete('/identities/:identityId', session, (req: Request, res: Response) => {
    identities.removeDevice(getIdentityAuth(res), String(req.params['identityId']));
    res.status(204).end();
  });

  return router;
}
