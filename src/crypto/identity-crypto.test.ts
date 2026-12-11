import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  authMessage,
  decodeKey,
  endorsementMessage,
  fingerprint,
  isLowOrderEd25519,
  isLowOrderX25519,
  registrationMessage,
  verifySignature,
} from './identity-crypto.js';

interface Vectors {
  fingerprint: {
    cases: { x25519PublicKey: string; ed25519PublicKey: string; canonical: string }[];
  };
  challenge: {
    server: string;
    identityId: string;
    challengeId: string;
    nonce: string;
    signerEd25519PublicKey: string;
    message: string;
    signature: string;
    replayOnOtherServer: { message: string };
  };
  registration: {
    server: string;
    x25519PublicKey: string;
    ed25519PublicKey: string;
    message: string;
    signature: string;
  };
  endorsement: {
    server: string;
    endorserFingerprint: string;
    endorsedFingerprint: string;
    endorserEd25519PublicKey: string;
    message: string;
    signature: string;
  };
}

const vectors = JSON.parse(
  readFileSync(
    fileURLToPath(new URL('../../docs/link-less-sharing-vectors.json', import.meta.url)),
    'utf8',
  ),
) as Vectors;

describe('identity crypto against the spec vectors', () => {
  it('computes the fingerprints', () => {
    for (const c of vectors.fingerprint.cases) {
      const x = decodeKey(c.x25519PublicKey);
      const e = decodeKey(c.ed25519PublicKey);
      expect(x).toBeDefined();
      expect(e).toBeDefined();
      expect(fingerprint(x as Buffer, e as Buffer)).toBe(c.canonical);
    }
  });

  it('builds and verifies the registration proof', () => {
    const r = vectors.registration;
    const message = registrationMessage(r.server, r.x25519PublicKey, r.ed25519PublicKey);
    expect(message).toBe(r.message);
    expect(verifySignature(r.ed25519PublicKey, message, r.signature)).toBe(true);
  });

  it('builds and verifies the challenge signature, and rejects a replay on another server', () => {
    const c = vectors.challenge;
    const message = authMessage(c.server, c.identityId, c.challengeId, c.nonce);
    expect(message).toBe(c.message);
    expect(verifySignature(c.signerEd25519PublicKey, message, c.signature)).toBe(true);
    expect(
      verifySignature(c.signerEd25519PublicKey, c.replayOnOtherServer.message, c.signature),
    ).toBe(false);
  });

  it('builds and verifies the endorsement', () => {
    const e = vectors.endorsement;
    const message = endorsementMessage(e.server, e.endorserFingerprint, e.endorsedFingerprint);
    expect(message).toBe(e.message);
    expect(verifySignature(e.endorserEd25519PublicKey, message, e.signature)).toBe(true);
  });
});

describe('key checks', () => {
  it('accepts only canonical 32-byte base64url keys', () => {
    expect(decodeKey('QJ1DMDxFd9yzUmDfZrGNxF09mb3lzV8PuUYSNrEYoDQ')).toHaveLength(32);
    expect(decodeKey('short')).toBeUndefined();
    expect(decodeKey('QJ1DMDxFd9yzUmDfZrGNxF09mb3lzV8PuUYSNrEYoDR')).toBeUndefined();
  });

  it('detects low-order X25519 points', () => {
    expect(isLowOrderX25519(Buffer.alloc(32))).toBe(true);
    expect(isLowOrderX25519(Buffer.from([1, ...Array<number>(31).fill(0)]))).toBe(true);
    expect(
      isLowOrderX25519(decodeKey('7qn3VPT_9tD83Iu6IatV4G3uIUHii4UwOgsHpWaNNQo') as Buffer),
    ).toBe(false);
  });

  it('detects low-order and invalid Ed25519 points', () => {
    expect(isLowOrderEd25519(Buffer.from([1, ...Array<number>(31).fill(0)]))).toBe(true);
    expect(isLowOrderEd25519(Buffer.alloc(32))).toBe(true);
    expect(isLowOrderEd25519(Buffer.from([0xec, ...Array<number>(30).fill(0xff), 0x7f]))).toBe(
      true,
    );
    expect(
      isLowOrderEd25519(decodeKey('UwCE11NbwVtWxI6nto7a71HEj7-zrtEWdPrb8sX4bcY') as Buffer),
    ).toBe(false);
  });

  it('rejects malformed signatures instead of throwing', () => {
    expect(verifySignature('bad', 'm', 'x'.repeat(86))).toBe(false);
    expect(verifySignature('UwCE11NbwVtWxI6nto7a71HEj7-zrtEWdPrb8sX4bcY', 'm', 'short')).toBe(
      false,
    );
    expect(
      verifySignature('UwCE11NbwVtWxI6nto7a71HEj7-zrtEWdPrb8sX4bcY', 'm', 'A'.repeat(86)),
    ).toBe(false);
  });
});
