import { z } from 'zod';

const DAY_MS = 24 * 60 * 60 * 1000;
const HOUR_MS = 60 * 60 * 1000;

const days = (fallback: number): z.ZodDefault<z.ZodCoercedNumber> =>
  z.coerce.number().int().positive().default(fallback);

/** An Android app that may verify the domain of this server for its App Links. */
export interface AndroidAppLink {
  packageName: string;
  /** SHA-256 fingerprints of the signing certificates, upper-case and colon-separated. */
  fingerprints: string[];
}

/** `<package>:<SHA-256 fingerprint>`, the fingerprint as `keytool` prints it. */
const APP_LINK_PATTERN =
  /^([A-Za-z]\w*(?:\.[A-Za-z]\w*)+):((?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2})$/;

const androidAppLinks = z
  .string()
  .default('')
  .transform((value, context): AndroidAppLink[] => {
    const apps = new Map<string, string[]>();
    for (const item of value.split(',').map((part) => part.trim())) {
      if (item === '') continue;
      const [, packageName, fingerprint] = APP_LINK_PATTERN.exec(item) ?? [];
      if (packageName === undefined || fingerprint === undefined) {
        context.addIssue({
          code: 'custom',
          message: 'ANDROID_APP_LINKS entries must be <package>:<SHA-256 fingerprint>',
        });
        return z.NEVER;
      }
      apps.set(packageName, [...(apps.get(packageName) ?? []), fingerprint.toUpperCase()]);
    }
    return [...apps].map(([packageName, fingerprints]) => ({ packageName, fingerprints }));
  });

const envSchema = z.object({
  PORT: z.coerce.number().int().min(0).max(65535).default(3000),
  BASE_PATH: z
    .string()
    .default('')
    .transform((value) => value.replace(/\/+$/, ''))
    .refine((value) => value === '' || /^\/[A-Za-z0-9._~\-/]*$/.test(value), {
      message: 'BASE_PATH must be empty or start with "/"',
    }),
  PUBLIC_URL: z
    .string()
    .default('')
    .transform((value) => value.replace(/\/+$/, ''))
    .refine((value) => value === '' || URL.canParse(value), {
      message: 'PUBLIC_URL must be an absolute URL',
    }),
  TRUST_PROXY: z
    .string()
    .default('false')
    .transform((value): boolean | number | string => {
      if (value === 'true') return true;
      if (value === 'false' || value === '') return false;
      return /^\d+$/.test(value) ? Number(value) : value;
    }),
  DATABASE_PATH: z.string().min(1).default('./data/habits.db'),
  APP_DOWNLOAD_URL: z.url().default('https://github.com/improvemess/habits/releases'),
  ANDROID_APP_LINKS: androidAppLinks,
  TOMBSTONE_RETENTION_DAYS: days(30),
  SHARE_INACTIVE_AFTER_DAYS: days(90),
  SHARE_DELETE_AFTER_DAYS: days(365),
  READER_RETENTION_DAYS: days(180),
  DEVICE_RETENTION_DAYS: days(365),
  CLEANUP_INTERVAL_HOURS: z.coerce.number().positive().default(24),
  RATE_LIMIT_API: z.coerce.number().int().positive().default(600),
  RATE_LIMIT_SECRETS: z.coerce.number().int().positive().default(20),
  RATE_LIMIT_IDENTITIES: z.coerce.number().int().positive().default(10),
  CHALLENGE_TTL_SECONDS: z.coerce.number().int().positive().default(120),
  SESSION_TTL_MINUTES: z.coerce.number().int().positive().default(15),
  MAX_DEVICES_PER_PERSON: z.coerce.number().int().positive().default(10),
  FRIEND_CODE_TTL_HOURS: z.coerce.number().positive().max(168).default(24),
  FRIEND_REQUEST_TTL_DAYS: days(7),
  GRANT_RETENTION_DAYS: days(90),
  IDENTITY_RETENTION_DAYS: days(365),
  MAX_FRIEND_CODES_PER_IDENTITY: z.coerce.number().int().positive().default(5),
  MAX_PENDING_REQUESTS: z.coerce.number().int().positive().default(20),
  MAX_FRIENDS_PER_PERSON: z.coerce.number().int().positive().default(200),
  RATE_LIMIT_FRIEND_REQUESTS: z.coerce.number().int().positive().default(10),
  MAX_PENDING_WRITE_REQUESTS: z.coerce.number().int().positive().default(100),
  RATE_LIMIT_WRITES: z.coerce.number().int().positive().default(60),
  WRITE_REQUEST_RETENTION_DAYS: days(14),
  WRITE_ACK_RETENTION_DAYS: days(7),
});

/** Retention periods in milliseconds. */
export interface Retention {
  tombstone: number;
  shareInactiveAfter: number;
  shareDeleteAfter: number;
  reader: number;
  device: number;
  /** Default lifetime of a friend code. */
  friendCodeTtl: number;
  /** How long a friend request may stay undecided. */
  friendRequestTtl: number;
  /** How long a grant waits in the inbox of its recipient. */
  grant: number;
  /** How long an identity may stay unused before it expires. */
  identity: number;
  /** How long a write request waits for its answer. */
  writeRequest: number;
  /** How long an answered write request is kept after the last answer. */
  writeAck: number;
}

/** Limits and lifetimes of link-less sharing (identities, friends, grants). */
export interface FriendsConfig {
  /** Lifetime of a login challenge in milliseconds. */
  challengeTtl: number;
  /** Lifetime of an identity session in milliseconds. */
  sessionTtl: number;
  maxDevicesPerPerson: number;
  maxFriendCodesPerIdentity: number;
  maxPendingRequests: number;
  maxFriendsPerPerson: number;
  /** Unanswered write requests per share. */
  maxPendingWriteRequests: number;
  /** Write requests per hour, identity and share. */
  writesPerHour: number;
}

export interface Config {
  port: number;
  /** Path prefix the whole server is mounted under, without trailing slash ('' = root). */
  basePath: string;
  /** Public URL including basePath, without trailing slash; '' = derive from the request. */
  publicUrl: string;
  trustProxy: boolean | number | string;
  databasePath: string;
  /** Where the friends link landing page tells friends to get the app. */
  appDownloadUrl: string;
  /** Apps listed in `/.well-known/assetlinks.json`; empty = the file does not exist. */
  androidAppLinks: AndroidAppLink[];
  retention: Retention;
  friends: FriendsConfig;
  cleanupInterval: number;
  rateLimit: { api: number; secrets: number; identities: number; friendRequests: number };
}

export function loadConfig(env: Record<string, string | undefined> = process.env): Config {
  const result = envSchema.safeParse(env);
  if (!result.success) {
    throw new Error(`Invalid configuration: ${z.prettifyError(result.error)}`);
  }
  const e = result.data;
  return {
    port: e.PORT,
    basePath: e.BASE_PATH,
    publicUrl: e.PUBLIC_URL,
    trustProxy: e.TRUST_PROXY,
    databasePath: e.DATABASE_PATH,
    appDownloadUrl: e.APP_DOWNLOAD_URL,
    androidAppLinks: e.ANDROID_APP_LINKS,
    retention: {
      tombstone: e.TOMBSTONE_RETENTION_DAYS * DAY_MS,
      shareInactiveAfter: e.SHARE_INACTIVE_AFTER_DAYS * DAY_MS,
      shareDeleteAfter: e.SHARE_DELETE_AFTER_DAYS * DAY_MS,
      reader: e.READER_RETENTION_DAYS * DAY_MS,
      device: e.DEVICE_RETENTION_DAYS * DAY_MS,
      friendCodeTtl: e.FRIEND_CODE_TTL_HOURS * HOUR_MS,
      friendRequestTtl: e.FRIEND_REQUEST_TTL_DAYS * DAY_MS,
      grant: e.GRANT_RETENTION_DAYS * DAY_MS,
      identity: e.IDENTITY_RETENTION_DAYS * DAY_MS,
      writeRequest: e.WRITE_REQUEST_RETENTION_DAYS * DAY_MS,
      writeAck: e.WRITE_ACK_RETENTION_DAYS * DAY_MS,
    },
    friends: {
      challengeTtl: e.CHALLENGE_TTL_SECONDS * 1000,
      sessionTtl: e.SESSION_TTL_MINUTES * 60 * 1000,
      maxDevicesPerPerson: e.MAX_DEVICES_PER_PERSON,
      maxFriendCodesPerIdentity: e.MAX_FRIEND_CODES_PER_IDENTITY,
      maxPendingRequests: e.MAX_PENDING_REQUESTS,
      maxFriendsPerPerson: e.MAX_FRIENDS_PER_PERSON,
      maxPendingWriteRequests: e.MAX_PENDING_WRITE_REQUESTS,
      writesPerHour: e.RATE_LIMIT_WRITES,
    },
    cleanupInterval: e.CLEANUP_INTERVAL_HOURS * HOUR_MS,
    rateLimit: {
      api: e.RATE_LIMIT_API,
      secrets: e.RATE_LIMIT_SECRETS,
      identities: e.RATE_LIMIT_IDENTITIES,
      friendRequests: e.RATE_LIMIT_FRIEND_REQUESTS,
    },
  };
}
