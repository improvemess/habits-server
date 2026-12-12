import { Router, type Request, type Response } from 'express';
import { iso } from '../clock.js';
import { authenticate, getAuth, getDeviceAuth } from '../middleware/auth.js';
import { mergePaths, operation } from '../openapi/operation.js';
import {
  ENTRIES_PER_BATCH,
  createdShareSchema,
  keyRotatedSchema,
  keyRotationSchema,
  metaSchema,
  putEntriesResultSchema,
  putEntriesSchema,
  readersSchema,
  shareQuerySchema,
  shareSchema,
} from '../schemas.js';
import { type TokenAuthenticator } from '../services/auth.js';
import { type ShareService, type ShareView } from '../services/share-service.js';
import { parse } from '../validation.js';

const shareIdParam = { shareId: 'Id of the share' };
const TAG = 'Shares';

const writeErrors = {
  400: 'Invalid request body',
  401: 'Missing or invalid token',
  403: 'Reader tokens are read-only',
  404: 'Share not found (or owned by someone else)',
  410: 'Share has ended',
} as const;

const shareOperations = mergePaths(
  operation({
    method: 'post',
    path: '/api/v1/shares',
    tag: TAG,
    summary: 'Create a share',
    description: [
      'Shares one habit. `meta` holds its encrypted master data; the share key stays in the',
      'app and reaches friends only sealed to their devices.',
    ].join(' '),
    auth: 'device',
    body: metaSchema,
    responses: { 201: { description: 'Share created', schema: createdShareSchema } },
    errors: { 400: 'Invalid request body', 401: 'Missing or invalid token', 403: writeErrors[403] },
  }),
  operation({
    method: 'get',
    path: '/api/v1/shares/{shareId}',
    tag: TAG,
    summary: 'Read a share',
    description: [
      'Returns the master data and the entries changed after `since`. Every change (meta,',
      'entries, end) increments the share `revision`; a client stores the `revision` of a',
      'response and passes it as `since` next time to get only what changed. Entries are',
      'returned in their latest state per day. Once ended, `status` is `ended`, `meta` is',
      '`null` and `entries` is empty; after the tombstone is cleaned up (30 days) the share',
      'answers 404 and reader tokens stop working. A reader also gets `permissions`, a hint',
      'whether the owner allows it to submit write requests. A reader token whose access was removed',
      'answers `401 access_revoked`, one that expired because it was not used `401 reader_expired`',
      '(both for 30 days, afterwards a plain `401`); one issued for an older key revision answers',
      '`409 key_rotated` and receives no ciphertext until the sharer grants the new key.',
    ].join(' '),
    auth: 'deviceOrReader',
    pathParams: shareIdParam,
    query: shareQuerySchema,
    responses: { 200: { description: 'Share', schema: shareSchema } },
    errors: {
      400: 'Invalid `since`',
      401: 'Missing or invalid token, access of this reader removed (`access_revoked`) or expired (`reader_expired`)',
      404: 'Share not found or not accessible with this token',
      409: 'The share key was rotated and this reader still holds an older revision (`key_rotated`)',
    },
  }),
  operation({
    method: 'delete',
    path: '/api/v1/shares/{shareId}',
    tag: TAG,
    summary: 'End a share',
    description: [
      'Ends the share, e.g. because the owner stopped sharing or deleted the habit. Meta,',
      'entries and pending grants are deleted at once; a tombstone (id, end date) stays for 30',
      'days so friends see that the share ended.',
    ].join(' '),
    auth: 'device',
    pathParams: shareIdParam,
    responses: { 204: { description: 'Share ended' } },
    errors: {
      401: writeErrors[401],
      403: writeErrors[403],
      404: writeErrors[404],
      410: 'Share has already ended',
    },
  }),
  operation({
    method: 'put',
    path: '/api/v1/shares/{shareId}/meta',
    tag: TAG,
    summary: 'Update master data',
    description: 'Replaces the encrypted master data, e.g. after the habit was renamed.',
    auth: 'device',
    pathParams: shareIdParam,
    body: metaSchema,
    responses: { 200: { description: 'Updated', schema: createdShareSchema } },
    errors: writeErrors,
  }),
  operation({
    method: 'put',
    path: '/api/v1/shares/{shareId}/entries',
    tag: TAG,
    summary: 'Upload entries',
    description: [
      `Uploads up to ${ENTRIES_PER_BATCH} entries per request (send larger histories in batches).`,
      '`date` and `updatedAt` are plain text, `data` is ciphertext. Per `(share, date)` the',
      '**last writer wins** by `updatedAt`: an entry replaces the stored one only if it is',
      'newer; on equal timestamps the higher `deviceId` wins, so all servers and devices agree.',
      'Older entries are ignored, not rejected, which makes retries safe. `updatedAt` values',
      'in the future are clamped to the server time.',
    ].join(' '),
    auth: 'device',
    pathParams: shareIdParam,
    body: putEntriesSchema,
    responses: { 200: { description: 'Entries processed', schema: putEntriesResultSchema } },
    errors: writeErrors,
  }),
  operation({
    method: 'get',
    path: '/api/v1/shares/{shareId}/readers',
    tag: TAG,
    summary: 'List readers',
    description: 'Friends who can read this share, with their display names.',
    auth: 'device',
    pathParams: shareIdParam,
    responses: { 200: { description: 'Readers', schema: readersSchema } },
    errors: {
      401: writeErrors[401],
      403: writeErrors[403],
      404: writeErrors[404],
      410: writeErrors[410],
    },
  }),
  operation({
    method: 'delete',
    path: '/api/v1/shares/{shareId}/readers/{readerId}',
    tag: TAG,
    summary: 'Remove a reader',
    description: [
      'Removes a friend from the share. The reader token stops working at once and answers',
      '`401 access_revoked` until the tombstone is cleaned up (30 days), afterwards it is simply',
      'unknown. Also applies to readers that came from invite links of earlier versions.',
    ].join(' '),
    auth: 'device',
    pathParams: { ...shareIdParam, readerId: 'Reader to remove' },
    responses: { 204: { description: 'Reader removed' } },
    errors: {
      401: writeErrors[401],
      403: writeErrors[403],
      404: 'Share or reader not found',
      410: writeErrors[410],
    },
  }),
);

const revokeAndRotateErrors = {
  401: writeErrors[401],
  403: writeErrors[403],
  410: 'Share has ended (`share_ended`)',
} as const;

const writeParams = { ...shareIdParam, friendshipId: 'Friendship with the friend' };

const writePermissionErrors = {
  ...revokeAndRotateErrors,
  404: 'Unknown share (`share_not_found`) or friendship (`friendship_not_found`)',
  409: 'The owner of the device token is not part of the friendship (`owner_not_bound`)',
} as const;

const writeOperations = mergePaths(
  operation({
    method: 'put',
    path: '/api/v1/shares/{shareId}/friends/{friendshipId}/write',
    tag: TAG,
    summary: 'Allow a friend to write to one share',
    description: [
      'Allows the friend to submit write requests for this share; the default is read-only.',
      'The permission stays through a key rotation and ends with the access of the friend, the',
      'friendship or the share. It does not change the reader tokens, which stay read-only.',
      'Calling it again is harmless.',
    ].join(' '),
    auth: 'device',
    pathParams: writeParams,
    responses: { 204: { description: 'Write permission set' } },
    errors: {
      ...writePermissionErrors,
      410: 'Share has ended (`share_ended`) or the friendship has ended (`friendship_ended`)',
    },
  }),
  operation({
    method: 'delete',
    path: '/api/v1/shares/{shareId}/friends/{friendshipId}/write',
    tag: TAG,
    summary: 'Make a friend read-only for one share',
    description: [
      'Removes the write permission of the friend for this share. The friend can still read.',
      'Calling it again is harmless.',
    ].join(' '),
    auth: 'device',
    pathParams: writeParams,
    responses: { 204: { description: 'Write permission removed' } },
    errors: writePermissionErrors,
  }),
);

const keyOperations = mergePaths(
  operation({
    method: 'delete',
    path: '/api/v1/shares/{shareId}/friends/{friendshipId}',
    tag: TAG,
    summary: 'Remove the access of a friend to one share',
    description: [
      'Deletes the pending grants of the friend for this share and revokes every reader token',
      'the friend holds for it; the tokens answer `401 access_revoked`. This stops **new data**.',
      'It cannot take back what the friend already decrypted, and the friend keeps the old share',
      'key: use `POST /shares/{shareId}/key-rotation` for real exclusion. Nothing happens to the',
      'friendship or to other shares. Calling it again is harmless.',
    ].join(' '),
    auth: 'device',
    pathParams: { ...shareIdParam, friendshipId: 'Friendship with the friend' },
    responses: { 204: { description: 'Access removed' } },
    errors: {
      ...revokeAndRotateErrors,
      404: 'Unknown share (`share_not_found`) or friendship (`friendship_not_found`)',
      409: 'The owner of the device token is not part of the friendship (`owner_not_bound`)',
    },
  }),
  operation({
    method: 'post',
    path: '/api/v1/shares/{shareId}/key-rotation',
    tag: TAG,
    summary: 'Rotate the share key',
    description: [
      'Starts key revision `keyRevision` (current plus one): replaces `meta`, **deletes all',
      'entries** and increments the sync revision. From then on every reader token of an older',
      'revision (readers from earlier invite links included) gets `409 key_rotated` instead of data. Pending grants',
      'of older revisions stay until a newer grant replaces them or a redeem attempt answers',
      '`key_rotated`. The app then uploads the entries again with the new key',
      '(`PUT /shares/{shareId}/entries`) and posts grants of the new revision to the remaining',
      'friends. Friends removed before the rotation have no reader and get no new grant, so they',
      'stay excluded.',
    ].join(' '),
    auth: 'device',
    pathParams: shareIdParam,
    body: keyRotationSchema,
    responses: { 200: { description: 'Key rotated', schema: keyRotatedSchema } },
    errors: {
      ...revokeAndRotateErrors,
      400: 'Invalid request body',
      404: 'Share not found or owned by someone else (`share_not_found`)',
      409: 'The key revision is not the current one plus one (`key_revision_conflict`)',
    },
  }),
);

export const openApiPaths = mergePaths(shareOperations, writeOperations, keyOperations);

function shareJson(share: ShareView): Record<string, unknown> {
  return {
    shareId: share.id,
    ownerId: share.ownerId,
    status: share.status,
    meta: share.meta,
    entries: share.entries.map((entry) => ({ ...entry, updatedAt: iso(entry.updatedAt) })),
    revision: share.revision,
    keyRevision: share.keyRevision,
    ...(share.permissions === null ? {} : { permissions: share.permissions }),
    createdAt: iso(share.createdAt),
    updatedAt: iso(share.updatedAt),
    endedAt: share.endedAt === null ? null : iso(share.endedAt),
  };
}

export function createSharesRouter(auth: TokenAuthenticator, shares: ShareService): Router {
  const router = Router();
  const deviceAuth = authenticate(auth, 'device');
  const anyAuth = authenticate(auth, 'device', 'reader');
  const shareId = (req: Request): string => String(req.params['shareId']);

  router.post('/shares', deviceAuth, (req: Request, res: Response) => {
    const body = parse(metaSchema, req.body);
    const share = shares.create(getDeviceAuth(res), body.meta);
    res.status(201).json({ shareId: share.id, status: share.status, revision: share.revision });
  });

  router.get('/shares/:shareId', anyAuth, (req: Request, res: Response) => {
    const query = parse(shareQuerySchema, req.query);
    res.json(shareJson(shares.get(getAuth(res), shareId(req), query.since)));
  });

  router.delete('/shares/:shareId', deviceAuth, (req: Request, res: Response) => {
    shares.end(getDeviceAuth(res), shareId(req));
    res.status(204).end();
  });

  router.put('/shares/:shareId/meta', deviceAuth, (req: Request, res: Response) => {
    const body = parse(metaSchema, req.body);
    const revision = shares.updateMeta(getDeviceAuth(res), shareId(req), body.meta);
    res.json({ shareId: shareId(req), status: 'active', revision });
  });

  router.put('/shares/:shareId/entries', deviceAuth, (req: Request, res: Response) => {
    const body = parse(putEntriesSchema, req.body);
    res.json(shares.putEntries(getDeviceAuth(res), shareId(req), body.entries));
  });

  router.delete(
    '/shares/:shareId/friends/:friendshipId',
    deviceAuth,
    (req: Request, res: Response) => {
      shares.revokeFriend(getDeviceAuth(res), shareId(req), String(req.params['friendshipId']));
      res.status(204).end();
    },
  );

  router.put(
    '/shares/:shareId/friends/:friendshipId/write',
    deviceAuth,
    (req: Request, res: Response) => {
      shares.allowWrite(getDeviceAuth(res), shareId(req), String(req.params['friendshipId']));
      res.status(204).end();
    },
  );

  router.delete(
    '/shares/:shareId/friends/:friendshipId/write',
    deviceAuth,
    (req: Request, res: Response) => {
      shares.disallowWrite(getDeviceAuth(res), shareId(req), String(req.params['friendshipId']));
      res.status(204).end();
    },
  );

  router.post('/shares/:shareId/key-rotation', deviceAuth, (req: Request, res: Response) => {
    const body = parse(keyRotationSchema, req.body);
    res.json(shares.rotateKey(getDeviceAuth(res), shareId(req), body.keyRevision, body.meta));
  });

  router.get('/shares/:shareId/readers', deviceAuth, (req: Request, res: Response) => {
    const readers = shares.listReaders(getDeviceAuth(res), shareId(req));
    res.json({
      readers: readers.map((reader) => ({
        readerId: reader.readerId,
        displayName: reader.displayName,
        createdAt: iso(reader.createdAt),
        lastSeenAt: iso(reader.lastSeenAt),
        friendshipId: reader.friendshipId,
        identityId: reader.identityId,
        keyRevision: reader.keyRevision,
        source: reader.source,
      })),
    });
  });

  router.delete('/shares/:shareId/readers/:readerId', deviceAuth, (req: Request, res: Response) => {
    shares.removeReader(getDeviceAuth(res), shareId(req), String(req.params['readerId']));
    res.status(204).end();
  });

  return router;
}
