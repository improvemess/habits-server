import { Router, type Request, type Response } from 'express';
import { iso } from '../clock.js';
import { authenticate, getDeviceAuth, getIdentityAuth } from '../middleware/auth.js';
import { mergePaths, operation } from '../openapi/operation.js';
import {
  pendingWriteRequestsQuerySchema,
  pendingWriteRequestsSchema,
  writeAckBodySchema,
  writeRequestBodySchema,
  writeRequestSchema,
  writeRequestsSchema,
} from '../schemas.js';
import { type TokenAuthenticator } from '../services/auth.js';
import {
  PENDING_LIMIT,
  type WriteRequestService,
  type WriteRequestView,
} from '../services/write-request-service.js';
import { parse } from '../validation.js';
import { type ServerUrl } from './server-url.js';

const TAG = 'Write requests';

const sessionErrors = {
  401: 'Missing or invalid session',
  403: 'This endpoint needs an identity session',
} as const;

export const openApiPaths = mergePaths(
  operation({
    method: 'post',
    path: '/api/v1/shares/{shareId}/write-requests',
    tag: TAG,
    summary: 'Submit a write request',
    description: [
      'Asks the owner to record an entry (spec 17). Needs a non-revoked reader of this share from',
      'a grant of the current key revision and the write permission of the friendship. The server',
      'verifies the signature but cannot read the payload; the owner’s device decides what is',
      'applied. Repeating a `requestId` returns the stored request and changes nothing.',
    ].join(' '),
    auth: 'session',
    pathParams: { shareId: 'Id of the share' },
    body: writeRequestBodySchema,
    responses: {
      200: { description: 'This `requestId` was submitted before', schema: writeRequestSchema },
      201: { description: 'Request stored', schema: writeRequestSchema },
    },
    errors: {
      400: 'Invalid request body',
      401: 'Missing or invalid session, or the signature does not verify (`signature_invalid`)',
      403: 'You may not write to this share (`write_not_allowed`), or no identity session',
      409: 'The share key was rotated (`key_rotated`) or the `requestId` is used by another identity (`request_id_conflict`)',
      410: 'Share has ended (`share_ended`)',
      429: 'Too many pending requests for the share or too many requests per hour (`rate_limited`)',
    },
  }),
  operation({
    method: 'get',
    path: '/api/v1/shares/{shareId}/write-requests',
    tag: TAG,
    summary: 'List own write requests',
    description: [
      'The write requests of the calling identity for this share with their answers, oldest',
      'first. Also works after the write permission ended.',
    ].join(' '),
    auth: 'session',
    pathParams: { shareId: 'Id of the share' },
    responses: { 200: { description: 'Own requests', schema: writeRequestsSchema } },
    errors: sessionErrors,
  }),
  operation({
    method: 'get',
    path: '/api/v1/write-requests',
    tag: TAG,
    summary: 'List pending write requests',
    description: [
      `The unanswered requests of all shares of the owner, oldest first, at most ${PENDING_LIMIT}.`,
    ].join(' '),
    auth: 'device',
    query: pendingWriteRequestsQuerySchema,
    responses: { 200: { description: 'Pending requests', schema: pendingWriteRequestsSchema } },
    errors: {
      400: 'Invalid `state`',
      401: 'Missing or invalid token',
      403: 'This endpoint needs a device token',
    },
  }),
  operation({
    method: 'post',
    path: '/api/v1/write-requests/{writeRequestId}/ack',
    tag: TAG,
    summary: 'Answer a write request',
    description: [
      'Stores the sealed and signed answer of an owner device. The first answer wins; only the',
      'identity that gave it may replace it (that is how `undone` arrives).',
    ].join(' '),
    auth: 'device',
    pathParams: { writeRequestId: 'Id of the write request' },
    body: writeAckBodySchema,
    responses: { 204: { description: 'Answer stored' } },
    errors: {
      400: 'Invalid request body',
      401: 'Missing or invalid token, or the signature does not verify (`signature_invalid`)',
      403: 'This endpoint needs a device token',
      404: 'Unknown write request or not of this owner (`write_request_not_found`)',
      409: 'The signing identity may not answer (`owner_not_bound`), wrong key revision (`key_revision_conflict`) or another device answered first (`write_already_acked`)',
    },
  }),
);

function senderJson(request: WriteRequestView): Record<string, unknown> {
  return {
    writeRequestId: request.writeRequestId,
    requestId: request.requestId,
    shareId: request.shareId,
    keyRevision: request.keyRevision,
    payload: request.payload,
    signature: request.signature,
    state: request.ack === null ? 'pending' : 'acked',
    createdAt: iso(request.createdAt),
    ack: request.ack === null ? null : { ...request.ack, ackedAt: iso(request.ack.ackedAt) },
  };
}

function ownerJson(request: WriteRequestView): Record<string, unknown> {
  return {
    writeRequestId: request.writeRequestId,
    requestId: request.requestId,
    shareId: request.shareId,
    friendshipId: request.friendshipId,
    senderIdentityId: request.senderIdentityId,
    keyRevision: request.keyRevision,
    payload: request.payload,
    signature: request.signature,
    createdAt: iso(request.createdAt),
  };
}

export function createWriteRequestsRouter(
  auth: TokenAuthenticator,
  writeRequests: WriteRequestService,
  serverUrl: ServerUrl,
): Router {
  const router = Router();
  const sessionAuth = authenticate(auth, 'identity');
  const deviceAuth = authenticate(auth, 'device');

  router.post('/shares/:shareId/write-requests', sessionAuth, (req: Request, res: Response) => {
    const body = parse(writeRequestBodySchema, req.body);
    const result = writeRequests.submit(
      getIdentityAuth(res),
      serverUrl(req),
      String(req.params['shareId']),
      body,
    );
    res.status(result.created ? 201 : 200).json(senderJson(result.request));
  });

  router.get('/shares/:shareId/write-requests', sessionAuth, (req: Request, res: Response) => {
    const requests = writeRequests.listOwn(getIdentityAuth(res), String(req.params['shareId']));
    res.json({ writeRequests: requests.map(senderJson) });
  });

  router.get('/write-requests', deviceAuth, (req: Request, res: Response) => {
    parse(pendingWriteRequestsQuerySchema, req.query);
    res.json({ writeRequests: writeRequests.listPending(getDeviceAuth(res)).map(ownerJson) });
  });

  router.post('/write-requests/:writeRequestId/ack', deviceAuth, (req: Request, res: Response) => {
    const body = parse(writeAckBodySchema, req.body);
    writeRequests.acknowledge(
      getDeviceAuth(res),
      serverUrl(req),
      String(req.params['writeRequestId']),
      body,
    );
    res.status(204).end();
  });

  return router;
}
