import {
  createDecipheriv,
  createHash,
  createPublicKey,
  diffieHellman,
  createPrivateKey,
  hkdfSync,
  verify,
  sign,
  type KeyObject,
} from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

/**
 * Proves that the test vectors in docs/link-less-sharing-vectors.json are reproducible from the
 * rules in docs/link-less-sharing.md. This file deliberately re-implements every algorithm
 * instead of importing the generator, so it is a second, independent implementation.
 */

const PREFIX = 'improvemess-habits-share:v1';
const PKCS8_X25519 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const PKCS8_ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex');
const SPKI_X25519 = Buffer.from('302a300506032b656e032100', 'hex');
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');

interface KeyPair {
  privateKey: string;
  publicKey: string;
}

interface SignedMessage {
  message: string;
  messageHex: string;
  signature: string;
  signatureHex: string;
  verifies: boolean;
}

interface Vectors {
  testOnly: boolean;
  keys: Record<string, Record<string, KeyPair>>;
  fingerprint: {
    label: string;
    cases: {
      name: string;
      x25519PublicKey: string;
      ed25519PublicKey: string;
      digestHex: string;
      canonical: string;
      display: string;
    }[];
    swappedKeyOrderIsDifferent: boolean;
  };
  grant: {
    server: string;
    shareId: string;
    keyRevision: number;
    recipientFingerprint: string;
    shareKeyHex: string;
    ephemeralPublicKey: string;
    recipientX25519PublicKey: string;
    nonceHex: string;
    sharedSecretHex: string;
    hkdf: { saltHex: string; info: string; length: number };
    wrapKeyHex: string;
    aad: string;
    ciphertextHex: string;
    tagHex: string;
    grant: string;
    senderSignature: SignedMessage & { signerFingerprint: string };
    negative: { name: string; aad: string; grant: string; recipientPrivateKey?: string }[];
  };
  challenge: SignedMessage & {
    server: string;
    identityId: string;
    challengeId: string;
    nonce: string;
    signerEd25519PublicKey: string;
    replayOnOtherServer: { message: string; signatureVerifies: boolean };
  };
  registration: SignedMessage & {
    server: string;
    x25519PublicKey: string;
    ed25519PublicKey: string;
  };
  endorsement: SignedMessage & {
    server: string;
    endorserFingerprint: string;
    endorsedFingerprint: string;
  };
  friendLinks: {
    code: string;
    fingerprint: string;
    habitsServerHosted: string;
    thirdPartyHosted: string;
    customScheme: string;
  };
}

const vectorsPath = fileURLToPath(
  new URL('../docs/link-less-sharing-vectors.json', import.meta.url),
);
const generatorPath = fileURLToPath(
  new URL('../scripts/generate-link-less-vectors.mjs', import.meta.url),
);
const vectors = JSON.parse(readFileSync(vectorsPath, 'utf8')) as Vectors;

const fromB64 = (value: string): Buffer => Buffer.from(value, 'base64url');
const toB64 = (value: Buffer): string => value.toString('base64url');
const sha256 = (...parts: Buffer[]): Buffer =>
  createHash('sha256').update(Buffer.concat(parts)).digest();

function key(group: string, kind: string): KeyPair {
  const pair = vectors.keys[group]?.[kind];
  if (pair === undefined) throw new Error(`missing test key ${group}/${kind}`);
  return pair;
}

const x25519Private = (pair: KeyPair): KeyObject =>
  createPrivateKey({
    key: Buffer.concat([PKCS8_X25519, fromB64(pair.privateKey)]),
    format: 'der',
    type: 'pkcs8',
  });
const ed25519Private = (pair: KeyPair): KeyObject =>
  createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519, fromB64(pair.privateKey)]),
    format: 'der',
    type: 'pkcs8',
  });
const x25519Public = (raw: Buffer): KeyObject =>
  createPublicKey({ key: Buffer.concat([SPKI_X25519, raw]), format: 'der', type: 'spki' });
const ed25519Public = (raw: Buffer): KeyObject =>
  createPublicKey({ key: Buffer.concat([SPKI_ED25519, raw]), format: 'der', type: 'spki' });

function fingerprint(xPub: Buffer, edPub: Buffer): { digestHex: string; canonical: string } {
  const encoding = Buffer.concat([
    Buffer.from(`${PREFIX}:fingerprint`, 'utf8'),
    Buffer.from([0]),
    xPub,
    edPub,
  ]);
  const digest = Buffer.concat([
    sha256(encoding, Buffer.from([0])),
    sha256(encoding, Buffer.from([1])),
  ]);
  let canonical = '';
  for (let i = 0; i < 12; i += 1) {
    const value = BigInt(`0x${digest.subarray(5 * i, 5 * i + 5).toString('hex')}`);
    canonical += (value % 100000n).toString().padStart(5, '0');
  }
  return { digestHex: digest.toString('hex'), canonical };
}

function unseal(grant: string, recipient: KeyPair, aad: string): Buffer | undefined {
  try {
    if (!grant.startsWith('g1.')) return undefined;
    const bytes = fromB64(grant.slice(3));
    if (bytes.length !== 92) return undefined;
    const ephemeralPub = bytes.subarray(0, 32);
    const recipientPub = fromB64(recipient.publicKey);
    const shared = diffieHellman({
      privateKey: x25519Private(recipient),
      publicKey: x25519Public(ephemeralPub),
    });
    const wrapKey = Buffer.from(
      hkdfSync(
        'sha256',
        shared,
        Buffer.concat([ephemeralPub, recipientPub]),
        Buffer.from(`${PREFIX}:grant:key`, 'utf8'),
        32,
      ),
    );
    const decipher = createDecipheriv('aes-256-gcm', wrapKey, bytes.subarray(32, 44));
    decipher.setAAD(Buffer.from(aad, 'utf8'));
    decipher.setAuthTag(bytes.subarray(76, 92));
    return Buffer.concat([decipher.update(bytes.subarray(44, 76)), decipher.final()]);
  } catch {
    return undefined;
  }
}

function message(label: string, ...fields: string[]): Buffer {
  return Buffer.from([`${PREFIX}:${label}`, ...fields].join('\n'), 'utf8');
}

function expectSignature(
  vector: SignedMessage,
  expectedMessage: Buffer,
  signer: KeyPair,
  signerEd25519: KeyPair,
): void {
  expect(vector.message).toBe(expectedMessage.toString('utf8'));
  expect(vector.messageHex).toBe(expectedMessage.toString('hex'));
  // Ed25519 is deterministic: signing again gives the identical signature.
  const again = sign(null, expectedMessage, ed25519Private(signer));
  expect(vector.signature).toBe(toB64(again));
  expect(vector.signatureHex).toBe(again.toString('hex'));
  expect(
    verify(
      null,
      expectedMessage,
      ed25519Public(fromB64(signerEd25519.publicKey)),
      fromB64(vector.signature),
    ),
  ).toBe(true);
  const flipped = Buffer.from(expectedMessage);
  flipped[flipped.length - 1] = (flipped[flipped.length - 1] ?? 0) ^ 0x01;
  expect(
    verify(
      null,
      flipped,
      ed25519Public(fromB64(signerEd25519.publicKey)),
      fromB64(vector.signature),
    ),
  ).toBe(false);
}

describe('link-less sharing test vectors (docs/link-less-sharing-vectors.json)', () => {
  it('is marked as test-only and is exactly what the generator produces', () => {
    expect(vectors.testOnly).toBe(true);
    const generated = execFileSync(process.execPath, [generatorPath, '--stdout'], {
      encoding: 'utf8',
    });
    expect(JSON.parse(generated)).toEqual(vectors);
  });

  it('recomputes the fingerprints', () => {
    for (const vector of vectors.fingerprint.cases) {
      const result = fingerprint(fromB64(vector.x25519PublicKey), fromB64(vector.ed25519PublicKey));
      expect(result.canonical).toBe(vector.canonical);
      expect(result.canonical).toMatch(/^[0-9]{60}$/);
      expect(result.digestHex).toBe(vector.digestHex);
      expect(vector.display).toBe(result.canonical.match(/.{5}/g)?.join(' '));
    }
    const first = vectors.fingerprint.cases[0];
    expect(first).toBeDefined();
    if (first === undefined) return;
    const swapped = fingerprint(fromB64(first.ed25519PublicKey), fromB64(first.x25519PublicKey));
    expect(swapped.canonical).not.toBe(first.canonical);
    expect(vectors.fingerprint.swappedKeyOrderIsDifferent).toBe(true);
  });

  it('derives the public keys from the private keys', () => {
    for (const [group, kinds] of Object.entries(vectors.keys)) {
      for (const [kind, pair] of Object.entries(kinds)) {
        const privateKey = kind === 'x25519' ? x25519Private(pair) : ed25519Private(pair);
        const jwk = createPublicKey(privateKey).export({ format: 'jwk' });
        expect(jwk.x, `${group}/${kind}`).toBe(pair.publicKey);
      }
    }
  });

  it('seals the share key: key agreement, HKDF, AAD and wire format', () => {
    const g = vectors.grant;
    const recipient = key('recipient', 'x25519');
    const ephemeral = key('grantEphemeral', 'x25519');
    const shared = diffieHellman({
      privateKey: x25519Private(ephemeral),
      publicKey: x25519Public(fromB64(recipient.publicKey)),
    });
    expect(shared.toString('hex')).toBe(g.sharedSecretHex);

    const salt = Buffer.concat([fromB64(g.ephemeralPublicKey), fromB64(recipient.publicKey)]);
    expect(g.hkdf.saltHex).toBe(salt.toString('hex'));
    expect(g.hkdf.info).toBe(`${PREFIX}:grant:key`);
    const wrapKey = Buffer.from(hkdfSync('sha256', shared, salt, g.hkdf.info, g.hkdf.length));
    expect(wrapKey.toString('hex')).toBe(g.wrapKeyHex);

    expect(g.aad).toBe(
      `${PREFIX}:grant:${g.shareId}:${String(g.keyRevision)}:${g.recipientFingerprint}`,
    );
    const wire = Buffer.concat([
      fromB64(g.ephemeralPublicKey),
      Buffer.from(g.nonceHex, 'hex'),
      Buffer.from(g.ciphertextHex, 'hex'),
      Buffer.from(g.tagHex, 'hex'),
    ]);
    expect(wire.length).toBe(92);
    expect(g.grant).toBe(`g1.${toB64(wire)}`);
  });

  it('unseals the share key and rejects every negative case', () => {
    const g = vectors.grant;
    const recipient = key('recipient', 'x25519');
    expect(unseal(g.grant, recipient, g.aad)?.toString('hex')).toBe(g.shareKeyHex);
    expect(g.negative.length).toBeGreaterThanOrEqual(5);
    for (const negative of g.negative) {
      const pair =
        negative.recipientPrivateKey === undefined
          ? recipient
          : {
              privateKey: negative.recipientPrivateKey,
              publicKey: key('recipientDevice2', 'x25519').publicKey,
            };
      expect(unseal(negative.grant, pair, negative.aad), negative.name).toBeUndefined();
    }
  });

  it('signs the grant, the challenge, the registration and the endorsement', () => {
    const g = vectors.grant;
    const sharerEd = key('sharer', 'ed25519');
    const recipientEd = key('recipient', 'ed25519');
    const sharerFp = fingerprint(
      fromB64(key('sharer', 'x25519').publicKey),
      fromB64(sharerEd.publicKey),
    ).canonical;
    const recipientFp = fingerprint(
      fromB64(key('recipient', 'x25519').publicKey),
      fromB64(recipientEd.publicKey),
    ).canonical;
    const device2Fp = fingerprint(
      fromB64(key('recipientDevice2', 'x25519').publicKey),
      fromB64(key('recipientDevice2', 'ed25519').publicKey),
    ).canonical;

    expect(g.senderSignature.signerFingerprint).toBe(sharerFp);
    expectSignature(
      g.senderSignature,
      message(
        'grant-sig',
        g.server,
        g.shareId,
        String(g.keyRevision),
        sharerFp,
        recipientFp,
        g.grant,
      ),
      sharerEd,
      sharerEd,
    );

    const c = vectors.challenge;
    expectSignature(
      c,
      message('auth', c.server, c.identityId, c.challengeId, c.nonce),
      recipientEd,
      recipientEd,
    );
    // A challenge signed for one server must not verify for another.
    expect(c.replayOnOtherServer.signatureVerifies).toBe(false);
    expect(
      verify(
        null,
        Buffer.from(c.replayOnOtherServer.message, 'utf8'),
        ed25519Public(fromB64(c.signerEd25519PublicKey)),
        fromB64(c.signature),
      ),
    ).toBe(false);

    const r = vectors.registration;
    expectSignature(
      r,
      message('register', r.server, r.x25519PublicKey, r.ed25519PublicKey),
      recipientEd,
      recipientEd,
    );

    const e = vectors.endorsement;
    expect(e.endorserFingerprint).toBe(recipientFp);
    expect(e.endorsedFingerprint).toBe(device2Fp);
    expectSignature(
      e,
      message('endorse', e.server, recipientFp, device2Fp),
      recipientEd,
      recipientEd,
    );
  });

  it('builds the three friends link forms', () => {
    const l = vectors.friendLinks;
    const query = new URLSearchParams({
      s: 'https://habits.example.com/habits',
      c: l.code,
      fp: l.fingerprint,
      v: '1',
    }).toString();
    expect(l.thirdPartyHosted).toBe(`https://mcp.example.org/friend#${query}`);
    expect(l.customScheme).toBe(`improvemess-habits://friend?${query}`);
    expect(l.habitsServerHosted).toBe(
      `https://habits.example.com/habits/friend/${l.code}#fp=${l.fingerprint}&v=1`,
    );
    expect(l.fingerprint).toMatch(/^[0-9]{60}$/);
  });
});
