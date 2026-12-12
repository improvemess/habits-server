import { Router, type Request, type RequestHandler, type Response } from 'express';
import { iso } from '../clock.js';
import { authenticate, getIdentityAuth } from '../middleware/auth.js';
import { mergePaths, operation } from '../openapi/operation.js';
import {
  createFriendCodeSchema,
  createFriendRequestSchema,
  friendCodeCreatedSchema,
  friendCodesSchema,
  friendRequestAcceptedSchema,
  friendRequestCreatedSchema,
  friendRequestsQuerySchema,
  friendRequestsSchema,
  revealSasSchema,
  friendshipSchema,
  friendshipsSchema,
  resolvedFriendCodeSchema,
} from '../schemas.js';
import { type TokenAuthenticator } from '../services/auth.js';
import { type FriendService } from '../services/friend-service.js';
import { parse } from '../validation.js';
import { type ServerUrl } from './server-url.js';

const TAG = 'Friends';

const sessionErrors = {
  401: 'Missing or invalid session token, or the session expired (`session_expired`)',
  403: 'This endpoint needs an identity session',
} as const;

const requestIdParam = { requestId: 'Friend request id' };
const friendshipIdParam = { friendshipId: 'Friendship id' };

export const openApiPaths = mergePaths(
  operation({
    method: 'post',
    path: '/api/v1/friend-codes',
    tag: TAG,
    summary: 'Create a friend code',
    description: [
      'Creates a single-use friend code (128 random bits, stored as hash only) that lets one',
      'identity ask for friendship. It expires after `FRIEND_CODE_TTL_HOURS` (24) unless `ttlHours`',
      '(up to 168) says otherwise; at most `MAX_FRIEND_CODES_PER_IDENTITY` (5) codes may be open',
      'per identity (`429 rate_limited` beyond). The code carries no key material and is no',
      'secret that protects data. The app turns `url` into a friends link by appending',
      '`#fp=<fingerprint>&v=1`. For the emoji verification (spec section 3.8) it sends',
      '`sasCommitment` and appends `&sas=1` only if the response echoes it.',
    ].join(' '),
    auth: 'session',
    body: createFriendCodeSchema,
    responses: { 201: { description: 'Code created', schema: friendCodeCreatedSchema } },
    errors: { ...sessionErrors, 400: 'Invalid request body' },
  }),
  operation({
    method: 'get',
    path: '/api/v1/friend-codes',
    tag: TAG,
    summary: 'List the own open friend codes',
    description:
      'Unused and unexpired codes of the calling identity. The codes themselves are not returned (only their hash is stored); use `codeId` to delete one.',
    auth: 'session',
    responses: { 200: { description: 'Open codes', schema: friendCodesSchema } },
    errors: sessionErrors,
  }),
  operation({
    method: 'delete',
    path: '/api/v1/friend-codes/{codeId}',
    tag: TAG,
    summary: 'Delete an open friend code',
    description: 'The code is unknown afterwards. Used and expired codes cannot be deleted.',
    auth: 'session',
    pathParams: { codeId: 'Id of the code (not the code itself)' },
    responses: { 204: { description: 'Code deleted' } },
    errors: { ...sessionErrors, 404: 'Unknown or not open code (`friend_code_not_found`)' },
  }),
  operation({
    method: 'get',
    path: '/api/v1/friend-codes/{code}',
    tag: TAG,
    summary: 'Resolve a friend code',
    description: [
      'Returns the public keys, fingerprint, optional display name of the issuer and the',
      'commitment of the emoji verification (`sasCommitment`), so the requester can compare the',
      'fingerprint with the one in the friends link. Nothing changes.',
      'There is no search: only the holder of a code can learn who it belongs to. Failed attempts',
      'count against `RATE_LIMIT_SECRETS`.',
    ].join(' '),
    auth: 'none',
    pathParams: { code: 'Friend code from the friends link' },
    responses: { 200: { description: 'Issuer of the code', schema: resolvedFriendCodeSchema } },
    errors: {
      404: 'Unknown or deleted code (`friend_code_not_found`)',
      410: 'Code expired (`friend_code_expired`), used (`friend_code_used`) or its identity is gone (`identity_expired`)',
    },
  }),
  operation({
    method: 'post',
    path: '/api/v1/friend-codes/{code}/requests',
    tag: TAG,
    summary: 'Send a friend request',
    description: [
      'Asks the issuer of the code for friendship and consumes the code. The request carries only',
      'the keys of the calling identity, an optional display name and, for the emoji verification,',
      '`sasNonce` (ignored if the code has no commitment). The issuer must confirm it',
      '(`accept`) within `FRIEND_REQUEST_TTL_DAYS` (7); nothing happens automatically. The issuer',
      'may have at most `MAX_PENDING_REQUESTS` (20) pending requests; further ones fail with',
      '`429 rate_limited`. Limited per IP by `RATE_LIMIT_FRIEND_REQUESTS`, failed attempts also',
      'count against `RATE_LIMIT_SECRETS`.',
    ].join(' '),
    auth: 'session',
    pathParams: { code: 'Friend code from the friends link' },
    body: createFriendRequestSchema,
    responses: { 201: { description: 'Request sent', schema: friendRequestCreatedSchema } },
    errors: {
      ...sessionErrors,
      400: 'Invalid request body',
      404: 'Unknown or deleted code (`friend_code_not_found`)',
      409: '`cannot_befriend_self`, `already_friends` or `friend_limit_reached`',
      410: 'Code expired (`friend_code_expired`), used (`friend_code_used`) or its identity is gone (`identity_expired`)',
    },
  }),
  operation({
    method: 'get',
    path: '/api/v1/friend-requests',
    tag: TAG,
    summary: 'List friend requests',
    description: [
      'Requests to the codes of the own person (`incoming`, the peer is the requester) and requests',
      'the own person sent (`outgoing`, the peer is the issuer). Decided and expired requests stay',
      'visible for `TOMBSTONE_RETENTION_DAYS` (30) so the app can show what happened. A pending',
      'request past its expiry is shown as `expired`. `sas` carries the values of the emoji',
      'verification; the requester finds the revealed one in pending and accepted requests.',
    ].join(' '),
    auth: 'session',
    query: friendRequestsQuerySchema,
    responses: { 200: { description: 'Requests', schema: friendRequestsSchema } },
    errors: { ...sessionErrors, 400: 'Invalid `direction`' },
  }),
  operation({
    method: 'post',
    path: '/api/v1/friend-requests/{requestId}/reveal',
    tag: TAG,
    summary: 'Reveal the issuer value of the emoji verification',
    description: [
      'The issuer reveals the value it committed to when creating the code, after it received the',
      "requester's value (spec section 3.8). Only the identity that created the code can do this,",
      'while the request is pending or accepted. The value can be set once: repeating it is `204`,',
      'another one fails. The server does not check it against the commitment and takes no part in',
      'the verification; both clients do that themselves.',
    ].join(' '),
    auth: 'session',
    pathParams: requestIdParam,
    body: revealSasSchema,
    responses: { 204: { description: 'Value stored' } },
    errors: {
      ...sessionErrors,
      400: 'Invalid request body',
      404: 'Unknown request or not addressed to the own person (`friend_request_not_found`)',
      409: '`sas_unavailable` (no commitment or requester value, or another device of the issuer), `sas_already_revealed` or `friend_request_not_pending` (declined or cancelled)',
      410: 'Request expired (`friend_request_expired`)',
    },
  }),
  operation({
    method: 'post',
    path: '/api/v1/friend-requests/{requestId}/accept',
    tag: TAG,
    summary: 'Accept a friend request',
    description: [
      "The issuer confirms a request after comparing the requester's fingerprint with the",
      "other person's screen. This creates the friendship; the issuer pins the returned keys.",
    ].join(' '),
    auth: 'session',
    pathParams: requestIdParam,
    responses: { 200: { description: 'Friendship created', schema: friendRequestAcceptedSchema } },
    errors: {
      ...sessionErrors,
      404: 'Unknown request or not addressed to the own person (`friend_request_not_found`)',
      409: '`friend_request_not_pending`, `already_friends` or `friend_limit_reached`',
      410: 'Request expired (`friend_request_expired`) or the requester identity is gone (`identity_expired`)',
    },
  }),
  operation({
    method: 'post',
    path: '/api/v1/friend-requests/{requestId}/decline',
    tag: TAG,
    summary: 'Decline a friend request',
    description: 'The issuer declines. The requester only sees the state `declined`.',
    auth: 'session',
    pathParams: requestIdParam,
    responses: { 204: { description: 'Request declined' } },
    errors: {
      ...sessionErrors,
      404: 'Unknown request or not addressed to the own person (`friend_request_not_found`)',
      409: 'The request was decided already (`friend_request_not_pending`)',
      410: 'Request expired (`friend_request_expired`)',
    },
  }),
  operation({
    method: 'delete',
    path: '/api/v1/friend-requests/{requestId}',
    tag: TAG,
    summary: 'Cancel an own friend request',
    description: 'The requester withdraws a pending request. The code stays used.',
    auth: 'session',
    pathParams: requestIdParam,
    responses: { 204: { description: 'Request cancelled' } },
    errors: {
      ...sessionErrors,
      404: 'Unknown request or not sent by the own person (`friend_request_not_found`)',
      409: 'The request was decided already (`friend_request_not_pending`)',
      410: 'Request expired (`friend_request_expired`)',
    },
  }),
  operation({
    method: 'get',
    path: '/api/v1/friendships',
    tag: TAG,
    summary: 'List friendships',
    description: [
      'Active friendships and ended ones (`endedReason` `removed` or `identity_expired`), which',
      'stay visible for `TOMBSTONE_RETENTION_DAYS` (30). `peer.fingerprint` is the one of the',
      "peer's root identity.",
    ].join(' '),
    auth: 'session',
    responses: { 200: { description: 'Friendships', schema: friendshipsSchema } },
    errors: sessionErrors,
  }),
  operation({
    method: 'get',
    path: '/api/v1/friendships/{friendshipId}',
    tag: TAG,
    summary: "Get a friendship with the peer's devices",
    description: [
      'The peer person and its devices with both public keys, fingerprint, endorsement and state.',
      'The first device without endorsement is the root, whose keys the app pinned. Apps compare',
      'them with the pins on every sync (`peer_key_changed`) and verify endorsement chains',
      'themselves; the server only relays the list.',
    ].join(' '),
    auth: 'session',
    pathParams: friendshipIdParam,
    responses: { 200: { description: 'Friendship', schema: friendshipSchema } },
    errors: {
      ...sessionErrors,
      404: 'Unknown friendship or not one of the own person (`friendship_not_found`)',
      410: 'The friendship ended (`friendship_ended`)',
    },
  }),
  operation({
    method: 'delete',
    path: '/api/v1/friendships/{friendshipId}',
    tag: TAG,
    summary: 'Remove a friend',
    description: [
      'Either person ends the friendship. The other person sees `friendship_ended` and',
      '`state: ended, endedReason: removed` in the list.',
    ].join(' '),
    auth: 'session',
    pathParams: friendshipIdParam,
    responses: { 204: { description: 'Friendship ended' } },
    errors: {
      ...sessionErrors,
      404: 'Unknown friendship or not one of the own person (`friendship_not_found`)',
      410: 'The friendship ended already (`friendship_ended`)',
    },
  }),
);

export function createFriendsRouter(
  auth: TokenAuthenticator,
  friends: FriendService,
  serverUrl: ServerUrl,
  secretLimit: RequestHandler,
  requestLimit: RequestHandler,
): Router {
  const router = Router();
  const session = authenticate(auth, 'identity');
  const param = (req: Request, name: string): string => String(req.params[name]);

  router.post('/friend-codes', session, (req: Request, res: Response) => {
    const body = parse(createFriendCodeSchema, req.body ?? {});
    const created = friends.createCode(
      getIdentityAuth(res),
      body.displayName,
      body.ttlHours,
      body.sasCommitment,
    );
    res.status(201).json({
      codeId: created.codeId,
      code: created.code,
      url: `${serverUrl(req)}/friend/${created.code}`,
      fingerprint: created.fingerprint,
      sasCommitment: created.sasCommitment,
      expiresAt: iso(created.expiresAt),
    });
  });

  router.get('/friend-codes', session, (_req: Request, res: Response) => {
    res.json({
      codes: friends.listCodes(getIdentityAuth(res)).map((code) => ({
        ...code,
        createdAt: iso(code.createdAt),
        expiresAt: iso(code.expiresAt),
      })),
    });
  });

  router.delete('/friend-codes/:codeId', session, (req: Request, res: Response) => {
    friends.deleteCode(getIdentityAuth(res), param(req, 'codeId'));
    res.status(204).end();
  });

  router.get('/friend-codes/:code', secretLimit, (req: Request, res: Response) => {
    const resolved = friends.resolveCode(param(req, 'code'));
    res.json({ ...resolved, expiresAt: iso(resolved.expiresAt) });
  });

  router.post(
    '/friend-codes/:code/requests',
    requestLimit,
    secretLimit,
    session,
    (req: Request, res: Response) => {
      const body = parse(createFriendRequestSchema, req.body ?? {});
      const created = friends.createRequest(
        getIdentityAuth(res),
        param(req, 'code'),
        body.displayName,
        body.sasNonce,
      );
      res.status(201).json({
        requestId: created.requestId,
        state: 'pending',
        issuer: created.issuer,
        sas: created.sas,
        expiresAt: iso(created.expiresAt),
      });
    },
  );

  router.get('/friend-requests', session, (req: Request, res: Response) => {
    const query = parse(friendRequestsQuerySchema, req.query);
    res.json({
      requests: friends.listRequests(getIdentityAuth(res), query.direction).map((request) => ({
        ...request,
        createdAt: iso(request.createdAt),
        expiresAt: iso(request.expiresAt),
      })),
    });
  });

  router.post('/friend-requests/:requestId/reveal', session, (req: Request, res: Response) => {
    const body = parse(revealSasSchema, req.body ?? {});
    friends.revealSas(getIdentityAuth(res), param(req, 'requestId'), body.sasNonce);
    res.status(204).end();
  });

  router.post('/friend-requests/:requestId/accept', session, (req: Request, res: Response) => {
    res.json(friends.acceptRequest(getIdentityAuth(res), param(req, 'requestId')));
  });

  router.post('/friend-requests/:requestId/decline', session, (req: Request, res: Response) => {
    friends.declineRequest(getIdentityAuth(res), param(req, 'requestId'));
    res.status(204).end();
  });

  router.delete('/friend-requests/:requestId', session, (req: Request, res: Response) => {
    friends.cancelRequest(getIdentityAuth(res), param(req, 'requestId'));
    res.status(204).end();
  });

  router.get('/friendships', session, (_req: Request, res: Response) => {
    res.json({
      friendships: friends.listFriendships(getIdentityAuth(res)).map((friendship) => ({
        ...friendship,
        createdAt: iso(friendship.createdAt),
        endedAt: friendship.endedAt === null ? null : iso(friendship.endedAt),
      })),
    });
  });

  router.get('/friendships/:friendshipId', session, (req: Request, res: Response) => {
    res.json(friends.getFriendship(getIdentityAuth(res), param(req, 'friendshipId')));
  });

  router.delete('/friendships/:friendshipId', session, (req: Request, res: Response) => {
    friends.removeFriendship(getIdentityAuth(res), param(req, 'friendshipId'));
    res.status(204).end();
  });

  return router;
}
