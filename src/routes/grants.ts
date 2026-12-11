import { Router, type Request, type RequestHandler, type Response } from 'express';
import { iso } from '../clock.js';
import { authenticate, getDeviceAuth, getIdentityAuth } from '../middleware/auth.js';
import { mergePaths, operation } from '../openapi/operation.js';
import {
  createGrantsSchema,
  grantRedeemedSchema,
  grantsCreatedSchema,
  inboxSchema,
  redeemSchema,
  shareGrantsSchema,
} from '../schemas.js';
import { type TokenAuthenticator } from '../services/auth.js';
import { type GrantService } from '../services/grant-service.js';
import { parse } from '../validation.js';
import { type ServerUrl } from './server-url.js';

const TAG = 'Grants';

const sessionErrors = {
  401: 'Missing or invalid session token, or the session expired (`session_expired`)',
  403: 'This endpoint needs an identity session',
} as const;

const deviceErrors = {
  401: 'Missing or invalid device token',
  403: 'Reader tokens are read-only and identity sessions are not accepted here',
} as const;

const grantIdParam = { grantId: 'Id of the grant' };

export const openApiPaths = mergePaths(
  operation({
    method: 'post',
    path: '/api/v1/friendships/{friendshipId}/grants',
    tag: TAG,
    summary: 'Upload sealed grants for a friend',
    description: [
      'The sharer seals the share key to every active device of the friend (one grant per device,',
      'spec 3.3) and signs each grant with the key of the sending device (spec 3.4). The server',
      'checks that the device token belongs to the owner of the share, that the sending identity',
      'is bound to that owner and part of the friendship, that every recipient is a device of the',
      'friend, that `keyRevision` is the current one, the shape of the grants and the sender',
      'signature; it stores the grants as opaque strings and never sees a key. A pending grant',
      'for the same share and device is replaced (re-grant). Friendships that ended answer',
      '`410 friendship_ended`. A device holds at most 200 undelivered grants (`429 rate_limited`',
      'beyond). Grants wait `GRANT_RETENTION_DAYS` (90) in the inbox.',
    ].join(' '),
    auth: 'device',
    pathParams: { friendshipId: 'Friendship id' },
    body: createGrantsSchema,
    responses: { 201: { description: 'Grants stored', schema: grantsCreatedSchema } },
    errors: {
      ...deviceErrors,
      400: 'Invalid request body, or a grant or signature has the wrong shape (`grant_invalid`)',
      404: '`share_not_found`, `friendship_not_found` or `identity_not_found` (a recipient is no device of the friend)',
      409: '`key_revision_conflict` (not the current key revision) or `owner_not_bound` (the sending identity is not bound to this owner)',
      410: '`friendship_ended`, `share_ended` or `identity_expired` (sender or recipient)',
    },
  }),
  operation({
    method: 'get',
    path: '/api/v1/shares/{shareId}/grants',
    tag: TAG,
    summary: 'List the pending grants of a share',
    description: [
      'Owner view of the grants that wait in an inbox: which friend device, which key revision',
      'and until when. The ciphertext is not returned. Redeemed grants disappear.',
    ].join(' '),
    auth: 'device',
    pathParams: { shareId: 'Id of the share' },
    responses: { 200: { description: 'Pending grants', schema: shareGrantsSchema } },
    errors: {
      ...deviceErrors,
      404: 'Share not found or owned by someone else (`share_not_found`)',
      410: 'Share has ended (`share_ended`)',
    },
  }),
  operation({
    method: 'get',
    path: '/api/v1/inbox',
    tag: TAG,
    summary: 'Fetch the inbox of the calling device',
    description: [
      'Grants addressed to this device that were not redeemed, oldest first, at most 200. The app',
      'verifies the sender signature and unseals with its private key before it redeems (spec 6.2);',
      'a grant it cannot verify can be discarded. Fetching the inbox counts as use of the identity.',
    ].join(' '),
    auth: 'session',
    responses: { 200: { description: 'Inbox', schema: inboxSchema } },
    errors: sessionErrors,
  }),
  operation({
    method: 'post',
    path: '/api/v1/inbox/{grantId}/redeem',
    tag: TAG,
    summary: 'Redeem a grant',
    description: [
      'Single use, like an invite: deletes the grant ciphertext and returns a read-only reader',
      'token for the share, bound to the key revision of the grant. The token is shown only once;',
      'a lost token is recovered by a new grant. A reader token this device already had for the',
      'share is replaced. If the share has meanwhile moved to a newer key revision the stale grant',
      'is deleted and the call answers `409 key_rotated`. Failed attempts count against',
      '`RATE_LIMIT_SECRETS`.',
    ].join(' '),
    auth: 'session',
    pathParams: grantIdParam,
    body: redeemSchema,
    responses: { 201: { description: 'Reader token issued', schema: grantRedeemedSchema } },
    errors: {
      ...sessionErrors,
      400: 'Invalid request body',
      404: 'Unknown grant or addressed to another identity (`grant_not_found`)',
      409: 'The share has a newer key revision (`key_rotated`)',
      410: '`grant_already_redeemed`, `grant_expired`, `friendship_ended` or `share_ended`',
    },
  }),
  operation({
    method: 'delete',
    path: '/api/v1/inbox/{grantId}',
    tag: TAG,
    summary: 'Discard a grant',
    description:
      'The recipient deletes a grant it cannot verify or does not want. Nothing is revealed to the sender.',
    auth: 'session',
    pathParams: grantIdParam,
    responses: { 204: { description: 'Grant discarded' } },
    errors: {
      ...sessionErrors,
      404: 'Unknown grant or addressed to another identity (`grant_not_found`)',
    },
  }),
);

export function createGrantsRouter(
  auth: TokenAuthenticator,
  grants: GrantService,
  serverUrl: ServerUrl,
  secretLimit: RequestHandler,
): Router {
  const router = Router();
  const device = authenticate(auth, 'device');
  const session = authenticate(auth, 'identity');
  const param = (req: Request, name: string): string => String(req.params[name]);

  router.post('/friendships/:friendshipId/grants', device, (req: Request, res: Response) => {
    const body = parse(createGrantsSchema, req.body);
    const created = grants.createGrants(
      getDeviceAuth(res),
      serverUrl(req),
      param(req, 'friendshipId'),
      body,
    );
    res.status(201).json({
      grants: created.map((grant) => ({ ...grant, expiresAt: iso(grant.expiresAt) })),
    });
  });

  router.get('/shares/:shareId/grants', device, (req: Request, res: Response) => {
    res.json({
      grants: grants.listShareGrants(getDeviceAuth(res), param(req, 'shareId')).map((grant) => ({
        ...grant,
        createdAt: iso(grant.createdAt),
        expiresAt: iso(grant.expiresAt),
      })),
    });
  });

  router.get('/inbox', session, (_req: Request, res: Response) => {
    res.json({
      items: grants.inbox(getIdentityAuth(res)).map((item) => ({
        ...item,
        createdAt: iso(item.createdAt),
        expiresAt: iso(item.expiresAt),
      })),
    });
  });

  router.post('/inbox/:grantId/redeem', secretLimit, session, (req: Request, res: Response) => {
    const body = parse(redeemSchema, req.body ?? {});
    res
      .status(201)
      .json(grants.redeem(getIdentityAuth(res), param(req, 'grantId'), body.displayName));
  });

  router.delete('/inbox/:grantId', session, (req: Request, res: Response) => {
    grants.discard(getIdentityAuth(res), param(req, 'grantId'));
    res.status(204).end();
  });

  return router;
}
