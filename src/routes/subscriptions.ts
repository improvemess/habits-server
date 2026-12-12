import { Router, type Request, type Response } from 'express';
import { authenticate, getReaderAuth } from '../middleware/auth.js';
import { mergePaths, operation } from '../openapi/operation.js';
import { type TokenAuthenticator } from '../services/auth.js';
import { type ShareService } from '../services/share-service.js';

export const openApiPaths = mergePaths(
  operation({
    method: 'delete',
    path: '/api/v1/subscriptions/self',
    tag: 'Subscriptions',
    summary: 'Cancel own subscription',
    description: 'The friend stops following the share. The reader token stops working.',
    auth: 'reader',
    responses: { 204: { description: 'Subscription cancelled' } },
    errors: {
      401: 'Missing or invalid token',
      403: 'This endpoint needs a reader token',
    },
  }),
);

export function createSubscriptionsRouter(auth: TokenAuthenticator, shares: ShareService): Router {
  const router = Router();

  router.delete(
    '/subscriptions/self',
    authenticate(auth, 'reader'),
    (_req: Request, res: Response) => {
      shares.unsubscribe(getReaderAuth(res));
      res.status(204).end();
    },
  );

  return router;
}
