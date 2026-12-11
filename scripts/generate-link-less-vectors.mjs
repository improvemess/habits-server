#!/usr/bin/env node
// Generates docs/link-less-sharing-vectors.json for the spec docs/link-less-sharing.md.
//
// TEST-ONLY KEYS: every private key, nonce and share key below is derived from a public
// label and is therefore NOT secret. Never use them anywhere except to check an implementation
// against these vectors.
//
// Usage:
//   node scripts/generate-link-less-vectors.mjs            write docs/link-less-sharing-vectors.json
//   node scripts/generate-link-less-vectors.mjs --stdout   print instead of writing
//
// Uses only Node's `crypto`. src/link-less-sharing-vectors.test.ts recomputes every value
// independently from the JSON, so a change here that is not mirrored in the spec fails CI.

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  hkdfSync,
  sign,
  verify,
} from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const PREFIX = 'improvemess-habits-share:v1';
const PKCS8_X25519 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const PKCS8_ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex');
const SPKI_X25519 = Buffer.from('302a300506032b656e032100', 'hex');
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
/** Test-only seed: SHA-256 of a public label. */
const seed = (label) => sha256(Buffer.from(`TEST-ONLY seed: ${label}`, 'utf8'));
const text = (s) => Buffer.from(s, 'utf8');

function x25519(label) {
  const priv = seed(label);
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_X25519, priv]),
    format: 'der',
    type: 'pkcs8',
  });
  const pub = Buffer.from(createPublicKey(privateKey).export({ format: 'jwk' }).x, 'base64url');
  return { priv, pub, privateKey };
}

function ed25519(label) {
  const priv = seed(label);
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519, priv]),
    format: 'der',
    type: 'pkcs8',
  });
  const pub = Buffer.from(createPublicKey(privateKey).export({ format: 'jwk' }).x, 'base64url');
  return { priv, pub, privateKey };
}

const x25519PublicKey = (raw) =>
  createPublicKey({ key: Buffer.concat([SPKI_X25519, raw]), format: 'der', type: 'spki' });
const ed25519PublicKey = (raw) =>
  createPublicKey({ key: Buffer.concat([SPKI_ED25519, raw]), format: 'der', type: 'spki' });

/** 60 decimal digits: 12 groups of 5. */
function fingerprint(xPub, edPub) {
  const enc = Buffer.concat([text(`${PREFIX}:fingerprint`), Buffer.from([0]), xPub, edPub]);
  const digest = Buffer.concat([sha256(enc, Buffer.from([0])), sha256(enc, Buffer.from([1]))]);
  const groups = [];
  for (let i = 0; i < 12; i += 1) {
    const value = BigInt(`0x${digest.subarray(5 * i, 5 * i + 5).toString('hex')}`);
    groups.push((value % 100000n).toString().padStart(5, '0'));
  }
  return { digest: digest.toString('hex'), canonical: groups.join(''), display: groups.join(' ') };
}

function grantAad(shareId, keyRevision, recipientFingerprint) {
  return text(`${PREFIX}:grant:${shareId}:${keyRevision}:${recipientFingerprint}`);
}

function grantWrapKey(sharedSecret, ephemeralPub, recipientPub) {
  return Buffer.from(
    hkdfSync(
      'sha256',
      sharedSecret,
      Buffer.concat([ephemeralPub, recipientPub]),
      text(`${PREFIX}:grant:key`),
      32,
    ),
  );
}

function sealGrant({ ephemeral, recipientPub, nonce, shareKey, aad }) {
  const shared = diffieHellman({
    privateKey: ephemeral.privateKey,
    publicKey: x25519PublicKey(recipientPub),
  });
  const key = grantWrapKey(shared, ephemeral.pub, recipientPub);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(shareKey), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    shared,
    key,
    ciphertext,
    tag,
    grant: `g1.${b64u(Buffer.concat([ephemeral.pub, nonce, ciphertext, tag]))}`,
  };
}

/** Returns the share key or undefined when anything does not authenticate. */
function unsealGrant({ recipientPrivateKey, recipientPub, grant, aad }) {
  try {
    if (!grant.startsWith('g1.')) return undefined;
    const bytes = Buffer.from(grant.slice(3), 'base64url');
    if (bytes.length !== 92) return undefined;
    const ephemeralPub = bytes.subarray(0, 32);
    const nonce = bytes.subarray(32, 44);
    const ciphertext = bytes.subarray(44, 76);
    const tag = bytes.subarray(76, 92);
    const shared = diffieHellman({
      privateKey: recipientPrivateKey,
      publicKey: x25519PublicKey(ephemeralPub),
    });
    if (shared.every((byte) => byte === 0)) return undefined;
    const key = grantWrapKey(shared, ephemeralPub, recipientPub);
    const decipher = createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    return undefined;
  }
}

const message = (label, ...fields) => text([`${PREFIX}:${label}`, ...fields].join('\n'));

function signed(privateKey, publicRaw, msg) {
  const signature = sign(null, msg, privateKey);
  return {
    message: msg.toString('utf8'),
    messageHex: msg.toString('hex'),
    signature: b64u(signature),
    signatureHex: signature.toString('hex'),
    verifies: verify(null, msg, ed25519PublicKey(publicRaw), signature),
  };
}

function build() {
  const server = 'https://habits.example.com/habits';
  const otherServer = 'https://other.example.org';

  const sharer = { x: x25519('sharer x25519'), ed: ed25519('sharer ed25519') };
  const recipient = { x: x25519('recipient x25519'), ed: ed25519('recipient ed25519') };
  const recipient2 = { x: x25519('recipient device 2 x25519'), ed: ed25519('recipient device 2 ed25519') };
  const ephemeral = x25519('grant ephemeral x25519');

  const fp = {
    sharer: fingerprint(sharer.x.pub, sharer.ed.pub),
    recipient: fingerprint(recipient.x.pub, recipient.ed.pub),
    recipient2: fingerprint(recipient2.x.pub, recipient2.ed.pub),
  };
  // Swapping the key order must change the fingerprint (the encoding is positional).
  const swapped = fingerprint(recipient.ed.pub, recipient.x.pub);

  const keyOutput = (pair) => ({
    privateKey: b64u(pair.priv),
    publicKey: b64u(pair.pub),
  });

  // --- grant ---
  const shareId = '9f8e7d6c-5b4a-4f3e-a2d1-c0b9a8f7e6d5';
  const keyRevision = 2;
  const shareKey = seed('share key');
  const nonce = seed('grant nonce').subarray(0, 12);
  const aad = grantAad(shareId, keyRevision, fp.recipient.canonical);
  const sealed = sealGrant({
    ephemeral,
    recipientPub: recipient.x.pub,
    nonce,
    shareKey,
    aad,
  });
  const base = {
    recipientPrivateKey: recipient.x.privateKey,
    recipientPub: recipient.x.pub,
    grant: sealed.grant,
  };
  const unsealed = unsealGrant({ ...base, aad });
  if (unsealed === undefined || !unsealed.equals(shareKey)) throw new Error('self-check failed');

  const tampered = Buffer.from(sealed.grant.slice(3), 'base64url');
  tampered[50] ^= 0x01;
  const tamperedGrant = `g1.${b64u(tampered)}`;

  const wrong = (aadValue, overrides = {}) => ({
    unsealed:
      unsealGrant({ ...base, aad: aadValue, ...overrides }) === undefined ? 'fails' : 'OPENS',
  });
  const negatives = [
    {
      name: 'wrong key revision in AAD',
      aad: grantAad(shareId, keyRevision + 1, fp.recipient.canonical).toString('utf8'),
      grant: sealed.grant,
      ...wrong(grantAad(shareId, keyRevision + 1, fp.recipient.canonical)),
    },
    {
      name: 'wrong share id in AAD',
      aad: grantAad('00000000-0000-4000-8000-000000000000', keyRevision, fp.recipient.canonical).toString('utf8'),
      grant: sealed.grant,
      ...wrong(grantAad('00000000-0000-4000-8000-000000000000', keyRevision, fp.recipient.canonical)),
    },
    {
      name: 'grant addressed to another device (AAD carries the other device fingerprint)',
      aad: grantAad(shareId, keyRevision, fp.recipient2.canonical).toString('utf8'),
      grant: sealed.grant,
      ...wrong(grantAad(shareId, keyRevision, fp.recipient2.canonical)),
    },
    {
      name: 'grant opened with the private key of another device',
      aad: aad.toString('utf8'),
      grant: sealed.grant,
      recipientPrivateKey: b64u(recipient2.x.priv),
      unsealed:
        unsealGrant({
          recipientPrivateKey: recipient2.x.privateKey,
          recipientPub: recipient2.x.pub,
          grant: sealed.grant,
          aad,
        }) === undefined
          ? 'fails'
          : 'OPENS',
    },
    {
      name: 'one flipped bit in the ciphertext',
      aad: aad.toString('utf8'),
      grant: tamperedGrant,
      ...wrong(aad, { grant: tamperedGrant }),
    },
    {
      name: 'wrong version prefix',
      aad: aad.toString('utf8'),
      grant: `g2.${sealed.grant.slice(3)}`,
      ...wrong(aad, { grant: `g2.${sealed.grant.slice(3)}` }),
    },
  ];

  // --- sender signature over the grant ---
  const senderSig = signed(
    sharer.ed.privateKey,
    sharer.ed.pub,
    message(
      'grant-sig',
      server,
      shareId,
      String(keyRevision),
      fp.sharer.canonical,
      fp.recipient.canonical,
      sealed.grant,
    ),
  );

  // --- challenge signature ---
  const identityId = 'c2a7e5d4-1b3f-4e6a-8d9c-0f1e2d3c4b5a';
  const challengeId = '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d';
  const challengeNonce = b64u(seed('challenge nonce'));
  const challenge = signed(
    recipient.ed.privateKey,
    recipient.ed.pub,
    message('auth', server, identityId, challengeId, challengeNonce),
  );
  const replayOnOtherServer = message('auth', otherServer, identityId, challengeId, challengeNonce);
  const replayCheck = verify(
    null,
    replayOnOtherServer,
    ed25519PublicKey(recipient.ed.pub),
    Buffer.from(challenge.signature, 'base64url'),
  );

  // --- registration proof and endorsement ---
  const registration = signed(
    recipient.ed.privateKey,
    recipient.ed.pub,
    message('register', server, b64u(recipient.x.pub), b64u(recipient.ed.pub)),
  );
  const endorsement = signed(
    recipient.ed.privateKey,
    recipient.ed.pub,
    message('endorse', server, fp.recipient.canonical, fp.recipient2.canonical),
  );

  // --- friends links ---
  const code = 'Zq3v1mT0cX8yWb2nA5rK4g';
  const query = new URLSearchParams({
    s: 'https://habits.example.com/habits',
    c: code,
    fp: fp.sharer.canonical,
    v: '1',
  }).toString();
  const links = {
    code,
    fingerprint: fp.sharer.canonical,
    habitsServerHosted: `https://habits.example.com/habits/friend/${code}#${new URLSearchParams({ fp: fp.sharer.canonical, v: '1' }).toString()}`,
    thirdPartyHosted: `https://mcp.example.org/friend#${query}`,
    customScheme: `improvemess-habits://friend?${query}`,
  };

  return {
    description:
      'Test vectors for docs/link-less-sharing.md. Generated by scripts/generate-link-less-vectors.mjs. ALL KEYS, NONCES AND SECRETS IN THIS FILE ARE TEST-ONLY: they are derived from public labels and protect nothing.',
    testOnly: true,
    encodings: {
      bytes: 'base64url without padding unless a field name ends in Hex',
      signatures: 'Ed25519 (RFC 8032), 64 raw bytes',
    },
    keys: {
      sharer: { x25519: keyOutput(sharer.x), ed25519: keyOutput(sharer.ed) },
      recipient: { x25519: keyOutput(recipient.x), ed25519: keyOutput(recipient.ed) },
      recipientDevice2: { x25519: keyOutput(recipient2.x), ed25519: keyOutput(recipient2.ed) },
      grantEphemeral: { x25519: keyOutput(ephemeral) },
    },
    fingerprint: {
      label: `${PREFIX}:fingerprint`,
      cases: [
        { name: 'sharer', x25519PublicKey: b64u(sharer.x.pub), ed25519PublicKey: b64u(sharer.ed.pub), digestHex: fp.sharer.digest, canonical: fp.sharer.canonical, display: fp.sharer.display },
        { name: 'recipient', x25519PublicKey: b64u(recipient.x.pub), ed25519PublicKey: b64u(recipient.ed.pub), digestHex: fp.recipient.digest, canonical: fp.recipient.canonical, display: fp.recipient.display },
        { name: 'recipientDevice2', x25519PublicKey: b64u(recipient2.x.pub), ed25519PublicKey: b64u(recipient2.ed.pub), digestHex: fp.recipient2.digest, canonical: fp.recipient2.canonical, display: fp.recipient2.display },
      ],
      swappedKeyOrderIsDifferent: swapped.canonical !== fp.recipient.canonical,
      swappedKeyOrderCanonical: swapped.canonical,
    },
    grant: {
      server,
      shareId,
      keyRevision,
      recipientFingerprint: fp.recipient.canonical,
      shareKeyHex: shareKey.toString('hex'),
      ephemeralPublicKey: b64u(ephemeral.pub),
      recipientX25519PublicKey: b64u(recipient.x.pub),
      nonceHex: nonce.toString('hex'),
      sharedSecretHex: sealed.shared.toString('hex'),
      hkdf: {
        hash: 'SHA-256',
        saltHex: Buffer.concat([ephemeral.pub, recipient.x.pub]).toString('hex'),
        info: `${PREFIX}:grant:key`,
        length: 32,
      },
      wrapKeyHex: sealed.key.toString('hex'),
      aad: aad.toString('utf8'),
      ciphertextHex: sealed.ciphertext.toString('hex'),
      tagHex: sealed.tag.toString('hex'),
      grant: sealed.grant,
      senderSignature: {
        signerFingerprint: fp.sharer.canonical,
        ...senderSig,
      },
      negative: negatives,
    },
    challenge: {
      server,
      identityId,
      challengeId,
      nonce: challengeNonce,
      signerEd25519PublicKey: b64u(recipient.ed.pub),
      ...challenge,
      replayOnOtherServer: {
        message: replayOnOtherServer.toString('utf8'),
        signatureVerifies: replayCheck,
      },
    },
    registration: {
      server,
      x25519PublicKey: b64u(recipient.x.pub),
      ed25519PublicKey: b64u(recipient.ed.pub),
      ...registration,
    },
    endorsement: {
      server,
      endorserFingerprint: fp.recipient.canonical,
      endorsedFingerprint: fp.recipient2.canonical,
      endorserEd25519PublicKey: b64u(recipient.ed.pub),
      ...endorsement,
    },
    friendLinks: links,
  };
}

const json = `${JSON.stringify(build(), null, 2)}\n`;
if (process.argv.includes('--stdout')) {
  process.stdout.write(json);
} else {
  const target = fileURLToPath(new URL('../docs/link-less-sharing-vectors.json', import.meta.url));
  writeFileSync(target, json);
  console.log(`Wrote ${target}`);
}
