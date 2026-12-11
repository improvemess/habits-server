import { describe, expect, it } from 'vitest';
import { redactCodes } from './app.js';

describe('redactCodes', () => {
  it.each([
    ['/api/v1/invites/abc/redeem', '/api/v1/invites/:code/redeem'],
    ['/invite/abc?x=1', '/invite/:code?x=1'],
    ['/api/v1/friend-codes/abc/requests', '/api/v1/friend-codes/:code/requests'],
    ['/habits/friend/abc', '/habits/friend/:code'],
    ['/api/v1/friendships/abc', '/api/v1/friendships/abc'],
  ])('%s', (input, expected) => {
    expect(redactCodes(input)).toBe(expected);
  });
});
