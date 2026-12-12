import {
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  verify,
  type KeyObject,
} from 'node:crypto';

/** Prefix of every context string of the link-less sharing protocol (docs/link-less-sharing.md 3.1). */
const CONTEXT_PREFIX = 'improvemess-habits-share:v1';

const SPKI_X25519 = Buffer.from('302a300506032b656e032100', 'hex');
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');
const PKCS8_X25519 = Buffer.from('302e020100300506032b656e04220420', 'hex');

const KEY_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const SIGNATURE_PATTERN = /^[A-Za-z0-9_-]{86}$/;

/** A fixed private key; DH with a low-order public key always yields all zeros. */
const PROBE_PRIVATE_KEY = createPrivateKey({
  key: Buffer.concat([PKCS8_X25519, Buffer.alloc(32, 7)]),
  format: 'der',
  type: 'pkcs8',
});

const P = 2n ** 255n - 19n;
/** y coordinates of the points of order 1, 2, 4 and 8 on the Ed25519 curve (and p, p+1 aliases). */
const ED25519_LOW_ORDER_Y = new Set<bigint>([
  0n,
  1n,
  P - 1n,
  BigInt(
    `0x${Buffer.from('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', 'hex').reverse().toString('hex')}`,
  ),
  BigInt(
    `0x${Buffer.from('c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a', 'hex').reverse().toString('hex')}`,
  ),
]);

export const isSignatureShape = (value: string): boolean => SIGNATURE_PATTERN.test(value);

/** Decodes a 32-byte public key in canonical base64url; undefined if it is anything else. */
export function decodeKey(value: string): Buffer | undefined {
  if (!KEY_PATTERN.test(value)) return undefined;
  const raw = Buffer.from(value, 'base64url');
  return raw.length === 32 && raw.toString('base64url') === value ? raw : undefined;
}

/** True if the raw X25519 public key is a low-order point (the shared secret would be all zeros). */
export function isLowOrderX25519(raw: Buffer): boolean {
  try {
    const shared = diffieHellman({
      privateKey: PROBE_PRIVATE_KEY,
      publicKey: createPublicKey({
        key: Buffer.concat([SPKI_X25519, raw]),
        format: 'der',
        type: 'spki',
      }),
    });
    return shared.every((byte) => byte === 0);
  } catch {
    return true;
  }
}

/** True if the raw Ed25519 public key is a low-order point or not a valid key. */
export function isLowOrderEd25519(raw: Buffer): boolean {
  const y = BigInt(`0x${Buffer.from(raw).reverse().toString('hex')}`) & (2n ** 255n - 1n);
  if (ED25519_LOW_ORDER_Y.has(y % P)) return true;
  try {
    ed25519PublicKey(raw);
    return false;
  } catch {
    return true;
  }
}

function ed25519PublicKey(raw: Buffer): KeyObject {
  return createPublicKey({
    key: Buffer.concat([SPKI_ED25519, raw]),
    format: 'der',
    type: 'spki',
  });
}

/** Verifies a detached Ed25519 signature (both base64url). Never throws. */
export function verifySignature(
  ed25519PublicKeyB64: string,
  message: string,
  signatureB64: string,
): boolean {
  const raw = decodeKey(ed25519PublicKeyB64);
  if (raw === undefined || !isSignatureShape(signatureB64)) return false;
  try {
    return verify(
      null,
      Buffer.from(message, 'utf8'),
      ed25519PublicKey(raw),
      Buffer.from(signatureB64, 'base64url'),
    );
  } catch {
    return false;
  }
}

const sha256 = (...parts: Buffer[]): Buffer =>
  createHash('sha256').update(Buffer.concat(parts)).digest();

/** The 60-digit canonical fingerprint of an identity (spec section 3.2). */
export function fingerprint(x25519Raw: Buffer, ed25519Raw: Buffer): string {
  const encoding = Buffer.concat([
    Buffer.from(`${CONTEXT_PREFIX}:fingerprint`, 'utf8'),
    Buffer.from([0]),
    x25519Raw,
    ed25519Raw,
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
  return canonical;
}

const message = (label: string, ...fields: string[]): string =>
  [`${CONTEXT_PREFIX}:${label}`, ...fields].join('\n');

/** Signed by the Ed25519 key of a new identity (spec 3.5). */
export const registrationMessage = (
  serverUrl: string,
  x25519PublicKey: string,
  ed25519PublicKey: string,
): string => message('register', serverUrl, x25519PublicKey, ed25519PublicKey);

/** Signed to open a session (spec 3.5). */
export const authMessage = (
  serverUrl: string,
  identityId: string,
  challengeId: string,
  nonce: string,
): string => message('auth', serverUrl, identityId, challengeId, nonce);

/** Signed by an existing device to endorse a new one (spec 3.6). */
export const endorsementMessage = (
  serverUrl: string,
  endorserFingerprint: string,
  endorsedFingerprint: string,
): string => message('endorse', serverUrl, endorserFingerprint, endorsedFingerprint);

/** Signed by the sharer's device over a sealed grant (spec 3.4). */
export const grantSignatureMessage = (
  serverUrl: string,
  shareId: string,
  keyRevision: number,
  senderFingerprint: string,
  recipientFingerprint: string,
  grant: string,
): string =>
  message(
    'grant-sig',
    serverUrl,
    shareId,
    String(keyRevision),
    senderFingerprint,
    recipientFingerprint,
    grant,
  );

/** Signed by the sender's device over a sealed write request (spec 17.3). */
export const writeSignatureMessage = (
  serverUrl: string,
  shareId: string,
  keyRevision: number,
  senderFingerprint: string,
  ownerFingerprint: string,
  requestId: string,
  payload: string,
): string =>
  message(
    'write-sig',
    serverUrl,
    shareId,
    String(keyRevision),
    senderFingerprint,
    ownerFingerprint,
    requestId,
    payload,
  );

/** Signed by an owner device over a sealed acknowledgement (spec 17.5). */
export const writeAckSignatureMessage = (
  serverUrl: string,
  shareId: string,
  keyRevision: number,
  ownerDeviceFingerprint: string,
  senderFingerprint: string,
  requestId: string,
  payload: string,
): string =>
  message(
    'write-ack-sig',
    serverUrl,
    shareId,
    String(keyRevision),
    ownerDeviceFingerprint,
    senderFingerprint,
    requestId,
    payload,
  );

const GRANT_PATTERN = /^g1\.[A-Za-z0-9_-]{123}$/;

/** True if the string is a grant of the form `g1.` + base64url of exactly 92 bytes (spec 3.3). */
export function isGrantShape(grant: string): boolean {
  if (!GRANT_PATTERN.test(grant)) return false;
  const raw = Buffer.from(grant.slice(3), 'base64url');
  return raw.length === 92 && raw.toString('base64url') === grant.slice(3);
}
