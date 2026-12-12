import express, { Router, type Request, type Response } from 'express';
import helmet from 'helmet';
import morgan from 'morgan';
import swaggerUi from 'swagger-ui-express';
import { type Clock, systemClock } from './clock.js';
import { type Config } from './config.js';
import { type Database } from './db/database.js';
import { notFound } from './errors.js';
import { normalizeServerUrl } from './server-url.js';
import { errorHandler } from './middleware/error-handler.js';
import { apiRateLimit, countedRateLimit, secretRateLimit } from './middleware/rate-limit.js';
import { buildOpenApiSpec } from './openapi.js';
import { createFriendPageRouter } from './routes/friend-page.js';
import { createFriendsRouter } from './routes/friends.js';
import { createGrantsRouter } from './routes/grants.js';
import { createIdentitiesRouter } from './routes/identities.js';
import { createOwnersRouter } from './routes/owners.js';
import { type ServerUrl } from './routes/server-url.js';
import { createSharesRouter } from './routes/shares.js';
import { createSubscriptionsRouter } from './routes/subscriptions.js';
import { createSystemRouter } from './routes/system.js';
import { createWriteRequestsRouter } from './routes/write-requests.js';
import { type TokenAuthenticator, createAuthenticator } from './services/auth.js';
import { FriendService } from './services/friend-service.js';
import { GrantService } from './services/grant-service.js';
import { IdentityService } from './services/identity-service.js';
import { OwnerService } from './services/owner-service.js';
import { ShareService } from './services/share-service.js';
import { WriteRequestService } from './services/write-request-service.js';

export interface Services {
  owners: OwnerService;
  shares: ShareService;
  identities: IdentityService;
  friends: FriendService;
  grants: GrantService;
  writeRequests: WriteRequestService;
  /** Resolves any bearer token (device, reader, identity session). */
  auth: TokenAuthenticator;
}

export function createServices(db: Database, config: Config, clock: Clock = systemClock): Services {
  const owners = new OwnerService(db, clock);
  const identities = new IdentityService(db, clock, config.friends, owners);
  const shares = new ShareService(db, clock, config.retention);
  return {
    owners,
    shares,
    identities,
    friends: new FriendService(db, clock, config.retention, config.friends, identities),
    grants: new GrantService(db, clock, config.retention, identities, shares),
    writeRequests: new WriteRequestService(db, clock, config.friends, identities),
    auth: createAuthenticator(owners, identities),
  };
}

/**
 * Replaces friend codes in a request path, so they never reach the access log. Invite paths are
 * no longer served, but old invite links are still opened, so their codes are redacted as well.
 */
export function redactCodes(url: string): string {
  return url.replace(/\/(invites?|friend-codes|friend)\/[^/?#]+/g, '/$1/:code');
}

/** Request line for the access log, with codes redacted. */
morgan.token('safe-url', (req: Request) => redactCodes(req.originalUrl));
const LOG_FORMAT =
  ':remote-addr - [:date[clf]] ":method :safe-url HTTP/:http-version" :status :res[content-length] ":user-agent"';

/** All routers with the prefix they are mounted under, relative to the base path. */
export function createRouters(
  config: Config,
  services: Services,
): { prefix: string; router: Router }[] {
  const secretLimit = secretRateLimit(config.rateLimit.secrets);
  const spec = buildOpenApiSpec(config.basePath);
  const countedLimit = countedRateLimit(config.rateLimit.identities);
  const requestLimit = countedRateLimit(config.rateLimit.friendRequests);
  const baseUrl = (req: Parameters<ServerUrl>[0]): string =>
    config.publicUrl !== ''
      ? config.publicUrl
      : `${req.protocol}://${req.get('host') ?? 'localhost'}${config.basePath}`;
  /** The normalized base URL that signed messages of the friends protocol are bound to. */
  const serverUrl: ServerUrl = (req) => normalizeServerUrl(baseUrl(req));
  return [
    { prefix: '', router: createSystemRouter(spec, config.basePath, config.androidAppLinks) },
    {
      prefix: '',
      router: createFriendPageRouter(services.friends, config.appDownloadUrl, secretLimit),
    },
    { prefix: '/api/v1', router: createOwnersRouter(services.auth, services.owners, secretLimit) },
    { prefix: '/api/v1', router: createSharesRouter(services.auth, services.shares) },
    { prefix: '/api/v1', router: createSubscriptionsRouter(services.auth, services.shares) },
    {
      prefix: '/api/v1',
      router: createIdentitiesRouter(
        services.auth,
        services.identities,
        serverUrl,
        countedLimit,
        secretLimit,
      ),
    },
    {
      prefix: '/api/v1',
      router: createFriendsRouter(
        services.auth,
        services.friends,
        serverUrl,
        secretLimit,
        requestLimit,
      ),
    },
    {
      prefix: '/api/v1',
      router: createGrantsRouter(services.auth, services.grants, serverUrl, secretLimit),
    },
    {
      prefix: '/api/v1',
      router: createWriteRequestsRouter(services.auth, services.writeRequests, serverUrl),
    },
  ];
}

export function createApp(config: Config, services: Services): express.Application {
  const app = express();
  app.set('trust proxy', config.trustProxy);
  app.disable('x-powered-by');

  app.use(helmet());
  if (process.env['NODE_ENV'] !== 'test') app.use(morgan(LOG_FORMAT));

  const root = Router();
  root.use('/docs', swaggerUi.serve, swaggerUi.setup(buildOpenApiSpec(config.basePath)));

  root.use('/api', apiRateLimit(config.rateLimit.api), express.json({ limit: '2mb' }));
  for (const { prefix, router } of createRouters(config, services)) {
    if (prefix === '') root.use(router);
    else root.use(prefix, router);
  }
  root.use((_req: Request, _res: Response, next: express.NextFunction) => {
    next(notFound('Route not found'));
  });

  app.use(config.basePath === '' ? '/' : config.basePath, root);
  app.use((_req: Request, _res: Response, next: express.NextFunction) => {
    next(notFound('Route not found'));
  });
  app.use(errorHandler);
  return app;
}
