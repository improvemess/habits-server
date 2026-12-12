import { describe, expect, it } from 'vitest';
import { loadConfig } from './config.js';

const DAY = 24 * 60 * 60 * 1000;

describe('loadConfig', () => {
  it('uses the confirmed default retention periods', () => {
    const config = loadConfig({});
    expect(config.retention).toEqual({
      tombstone: 30 * DAY,
      shareInactiveAfter: 90 * DAY,
      shareDeleteAfter: 365 * DAY,
      reader: 180 * DAY,
      device: 365 * DAY,
      friendCodeTtl: DAY,
      friendRequestTtl: 7 * DAY,
      grant: 90 * DAY,
      identity: 365 * DAY,
      writeRequest: 14 * DAY,
      writeAck: 7 * DAY,
    });
    expect(config.cleanupInterval).toBe(DAY);
    expect(config.basePath).toBe('');
    expect(config.trustProxy).toBe(false);
  });

  it('uses the spec defaults for identities', () => {
    const config = loadConfig({});
    expect(config.friends).toEqual({
      challengeTtl: 120_000,
      sessionTtl: 15 * 60_000,
      maxDevicesPerPerson: 10,
      maxFriendCodesPerIdentity: 5,
      maxPendingRequests: 20,
      maxFriendsPerPerson: 200,
      maxPendingWriteRequests: 100,
      writesPerHour: 60,
    });
    expect(config.rateLimit.friendRequests).toBe(10);
    expect(config.rateLimit.identities).toBe(10);
    expect(loadConfig({ SESSION_TTL_MINUTES: '5' }).friends.sessionTtl).toBe(5 * 60_000);
  });

  it('reads overrides', () => {
    const config = loadConfig({
      PORT: '8080',
      BASE_PATH: '/habits/',
      PUBLIC_URL: 'https://example.com/habits/',
      TOOMBSTONE: 'ignored',
      READER_RETENTION_DAYS: '10',
      CLEANUP_INTERVAL_HOURS: '1',
    });
    expect(config.port).toBe(8080);
    expect(config.basePath).toBe('/habits');
    expect(config.publicUrl).toBe('https://example.com/habits');
    expect(config.retention.reader).toBe(10 * DAY);
    expect(config.cleanupInterval).toBe(60 * 60 * 1000);
  });

  it.each([
    ['true', true],
    ['2', 2],
    ['loopback', 'loopback'],
    ['', false],
  ])('parses TRUST_PROXY=%s', (value, expected) => {
    expect(loadConfig({ TRUST_PROXY: value }).trustProxy).toBe(expected);
  });

  it.each([
    { BASE_PATH: 'habits' },
    { PUBLIC_URL: 'not a url' },
    { READER_RETENTION_DAYS: '0' },
    { PORT: 'abc' },
  ])('rejects %j', (env) => {
    expect(() => loadConfig(env)).toThrow(/Invalid configuration/);
  });
});
