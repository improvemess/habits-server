import { describe, expect, it } from 'vitest';
import { normalizeServerUrl } from './server-url.js';

describe('normalizeServerUrl', () => {
  it.each([
    ['https://habits.example.com/habits', 'https://habits.example.com/habits'],
    ['HTTPS://Habits.Example.COM/habits/', 'https://habits.example.com/habits'],
    ['https://habits.example.com:443', 'https://habits.example.com'],
    ['http://localhost:80/', 'http://localhost'],
    ['https://habits.example.com:8443/x?y=1#z', 'https://habits.example.com:8443/x'],
  ])('%s -> %s', (input, expected) => {
    expect(normalizeServerUrl(input)).toBe(expected);
  });
});
