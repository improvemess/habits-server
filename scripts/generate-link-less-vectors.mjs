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

// Emoji table of the verification (spec section 3.8): the index is the value of 6 bits. The order,
// the ids and the emojis are part of the protocol and must never change. The selection is the SAS
// emoji table of the Matrix specification (matrix-spec, data-definitions/sas-emoji.json, Apache-2.0).
// [id, emoji, English name]
// prettier-ignore
const EMOJIS = [
  ['dog', '\u{1F436}', 'Dog'],
  ['cat', '\u{1F431}', 'Cat'],
  ['lion', '\u{1F981}', 'Lion'],
  ['horse', '\u{1F40E}', 'Horse'],
  ['unicorn', '\u{1F984}', 'Unicorn'],
  ['pig', '\u{1F437}', 'Pig'],
  ['elephant', '\u{1F418}', 'Elephant'],
  ['rabbit', '\u{1F430}', 'Rabbit'],
  ['panda', '\u{1F43C}', 'Panda'],
  ['rooster', '\u{1F413}', 'Rooster'],
  ['penguin', '\u{1F427}', 'Penguin'],
  ['turtle', '\u{1F422}', 'Turtle'],
  ['fish', '\u{1F41F}', 'Fish'],
  ['octopus', '\u{1F419}', 'Octopus'],
  ['butterfly', '\u{1F98B}', 'Butterfly'],
  ['flower', '\u{1F337}', 'Flower'],
  ['tree', '\u{1F333}', 'Tree'],
  ['cactus', '\u{1F335}', 'Cactus'],
  ['mushroom', '\u{1F344}', 'Mushroom'],
  ['globe', '\u{1F30F}', 'Globe'],
  ['moon', '\u{1F319}', 'Moon'],
  ['cloud', '\u{2601}\u{FE0F}', 'Cloud'],
  ['fire', '\u{1F525}', 'Fire'],
  ['banana', '\u{1F34C}', 'Banana'],
  ['apple', '\u{1F34E}', 'Apple'],
  ['strawberry', '\u{1F353}', 'Strawberry'],
  ['corn', '\u{1F33D}', 'Corn'],
  ['pizza', '\u{1F355}', 'Pizza'],
  ['cake', '\u{1F382}', 'Cake'],
  ['heart', '\u{2764}\u{FE0F}', 'Heart'],
  ['smiley', '\u{1F600}', 'Smiley'],
  ['robot', '\u{1F916}', 'Robot'],
  ['hat', '\u{1F3A9}', 'Hat'],
  ['glasses', '\u{1F453}', 'Glasses'],
  ['spanner', '\u{1F527}', 'Spanner'],
  ['santa', '\u{1F385}', 'Santa'],
  ['thumbs_up', '\u{1F44D}', 'Thumbs Up'],
  ['umbrella', '\u{2602}\u{FE0F}', 'Umbrella'],
  ['hourglass', '\u{231B}', 'Hourglass'],
  ['clock', '\u{23F0}', 'Clock'],
  ['gift', '\u{1F381}', 'Gift'],
  ['light_bulb', '\u{1F4A1}', 'Light Bulb'],
  ['book', '\u{1F4D5}', 'Book'],
  ['pencil', '\u{270F}\u{FE0F}', 'Pencil'],
  ['paperclip', '\u{1F4CE}', 'Paperclip'],
  ['scissors', '\u{2702}\u{FE0F}', 'Scissors'],
  ['lock', '\u{1F512}', 'Lock'],
  ['key', '\u{1F511}', 'Key'],
  ['hammer', '\u{1F528}', 'Hammer'],
  ['telephone', '\u{260E}\u{FE0F}', 'Telephone'],
  ['flag', '\u{1F3C1}', 'Flag'],
  ['train', '\u{1F682}', 'Train'],
  ['bicycle', '\u{1F6B2}', 'Bicycle'],
  ['aeroplane', '\u{2708}\u{FE0F}', 'Aeroplane'],
  ['rocket', '\u{1F680}', 'Rocket'],
  ['trophy', '\u{1F3C6}', 'Trophy'],
  ['ball', '\u{26BD}', 'Ball'],
  ['guitar', '\u{1F3B8}', 'Guitar'],
  ['trumpet', '\u{1F3BA}', 'Trumpet'],
  ['bell', '\u{1F514}', 'Bell'],
  ['anchor', '\u{2693}', 'Anchor'],
  ['headphones', '\u{1F3A7}', 'Headphones'],
  ['folder', '\u{1F4C1}', 'Folder'],
  ['pin', '\u{1F4CC}', 'Pin'],
];
const SAS_LENGTH = 7;

/** The first 42 bits of a digest as seven 6-bit indices, most significant bit first. */
function sasIndices(digest) {
  const value = BigInt(`0x${digest.subarray(0, 6).toString('hex')}`);
  return Array.from({ length: SAS_LENGTH }, (_, i) => Number((value >> BigInt(48 - 6 * (i + 1))) & 63n));
}

const sasCommitMessage = (server, issuerFingerprint, issuerNonce) =>
  message('sas-commit', server, issuerFingerprint, issuerNonce);

const sasMessage = (server, code, issuerFp, requesterFp, issuerNonce, requesterNonce) =>
  message('sas', server, code, issuerFp, requesterFp, issuerNonce, requesterNonce);

function emojiVerification({ server, code, issuerFp, requesterFp, issuerNonce, requesterNonce }) {
  const commitMessage = sasCommitMessage(server, issuerFp, issuerNonce);
  const input = sasMessage(server, code, issuerFp, requesterFp, issuerNonce, requesterNonce);
  const digest = sha256(input);
  const indices = sasIndices(digest);
  return {
    commitMessage: commitMessage.toString('utf8'),
    commitment: b64u(sha256(commitMessage)),
    message: input.toString('utf8'),
    digestHex: digest.toString('hex'),
    indices,
    ids: indices.map((i) => EMOJIS[i][0]),
    emojis: indices.map((i) => EMOJIS[i][1]),
  };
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

/** The `v1.` payload format of meta, entries and write requests. */
function seal(key, nonce, aad, plaintext) {
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(text(aad));
  const sealed = Buffer.concat([cipher.update(text(plaintext)), cipher.final(), cipher.getAuthTag()]);
  return `v1.${b64u(Buffer.concat([nonce, sealed]))}`;
}

function open(key, aad, payload) {
  try {
    const bytes = Buffer.from(payload.slice(3), 'base64url');
    const decipher = createDecipheriv('aes-256-gcm', key, bytes.subarray(0, 12));
    decipher.setAAD(text(aad));
    decipher.setAuthTag(bytes.subarray(-16));
    return Buffer.concat([decipher.update(bytes.subarray(12, -16)), decipher.final()]).toString('utf8');
  } catch {
    return undefined;
  }
}

/**
 * A write request or acknowledgement (spec section 17): sealed with the share key, signed by one
 * device. `label` is `write` or `write-ack`, `peerFp` the fingerprint the message is meant for.
 */
function writeVector({ label, server, shareKey, shareId, keyRevision, requestId, plaintext, signer, signerFp, peerFp, other }) {
  const aadOf = (l, share, revision, id) => `${PREFIX}:${l}:${share}:${revision}:${id}`;
  const aad = aadOf(label, shareId, keyRevision, requestId);
  const nonce = seed(`${label} nonce`).subarray(0, 12);
  const json = JSON.stringify(plaintext);
  const payload = seal(shareKey, nonce, aad, json);
  if (open(shareKey, aad, payload) !== json) throw new Error('self-check failed');

  const fields = { label: `${label}-sig`, server, shareId, keyRevision, signerFp, peerFp, requestId, payload };
  const messageOf = (f) =>
    message(f.label, f.server, f.shareId, String(f.keyRevision), f.signerFp, f.peerFp, f.requestId, f.payload);
  const signature = signed(signer.ed.privateKey, signer.ed.pub, messageOf(fields));

  const otherShare = '00000000-0000-4000-8000-000000000000';
  const otherRequest = '11111111-1111-4111-8111-111111111111';
  const tampered = Buffer.from(payload.slice(3), 'base64url');
  tampered[20] ^= 0x01;
  const tamperedPayload = `v1.${b64u(tampered)}`;

  const check = (name, change, signatureValue = signature.signature) => {
    const msg = messageOf({ ...fields, ...change });
    const verifies = verify(null, msg, ed25519PublicKey(signer.ed.pub), Buffer.from(signatureValue, 'base64url'));
    if (verifies) throw new Error(`self-check failed: ${name}`);
    return { name, message: msg.toString('utf8'), signature: signatureValue, verifies };
  };
  const negativeSignature = [
    check('other server', { server: other.server }),
    check('other share', { shareId: otherShare }),
    check('other key revision', { keyRevision: keyRevision + 1 }),
    check('other signer fingerprint', { signerFp: other.fp }),
    check('other peer fingerprint', { peerFp: other.fp }),
    check('other request id', { requestId: otherRequest }),
    check('tampered payload', { payload: tamperedPayload }),
    check('signature label of the other direction', { label: label === 'write' ? 'write-ack-sig' : 'write-sig' }),
    check('signed by another key (the share key alone is not enough)', {}, b64u(sign(null, messageOf(fields), other.privateKey))),
  ];

  const fails = (name, aadValue, payloadValue = payload, key = shareKey) => {
    if (open(key, aadValue, payloadValue) !== undefined) throw new Error(`self-check failed: ${name}`);
    return { name, aad: aadValue, payload: payloadValue, shareKeyHex: key.toString('hex'), opened: 'fails' };
  };
  const negativeOpen = [
    fails('other share', aadOf(label, otherShare, keyRevision, requestId)),
    fails('other key revision', aadOf(label, shareId, keyRevision + 1, requestId)),
    fails('other request id', aadOf(label, shareId, keyRevision, otherRequest)),
    fails('AAD label of the other direction', aadOf(label === 'write' ? 'write-ack' : 'write', shareId, keyRevision, requestId)),
    fails('other share key', aad, payload, seed('other share key')),
    fails('tampered payload', aad, tamperedPayload),
  ];

  return {
    server,
    shareId,
    keyRevision,
    requestId,
    shareKeyHex: shareKey.toString('hex'),
    nonceHex: nonce.toString('hex'),
    plaintext: json,
    aad,
    payload,
    signerFingerprint: signerFp,
    peerFingerprint: peerFp,
    signerEd25519PublicKey: b64u(signer.ed.pub),
    ...signature,
    negativeSignature,
    negativeOpen,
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

  // --- emoji verification ---
  const sasInput = {
    server,
    code,
    issuerFp: fp.sharer.canonical,
    requesterFp: fp.recipient.canonical,
    issuerNonce: b64u(seed('sas issuer nonce')),
    requesterNonce: b64u(seed('sas requester nonce')),
  };
  const verification = emojiVerification(sasInput);
  const commitmentOf = (...args) => b64u(sha256(sasCommitMessage(...args)));
  const otherNonce = b64u(seed('sas other nonce'));
  const commitmentMismatch = [
    ['other issuer keys', server, fp.recipient2.canonical, sasInput.issuerNonce],
    ['other revealed value', server, sasInput.issuerFp, otherNonce],
    ['other server', otherServer, sasInput.issuerFp, sasInput.issuerNonce],
  ].map(([name, mismatchServer, issuerFingerprint, issuerNonce]) => ({
    name,
    server: mismatchServer,
    issuerFingerprint,
    issuerNonce,
    commitment: commitmentOf(mismatchServer, issuerFingerprint, issuerNonce),
  }));
  const different = [
    ['roles swapped', { issuerFp: sasInput.requesterFp, requesterFp: sasInput.issuerFp }],
    ['other requester keys (man in the middle)', { requesterFp: fp.recipient2.canonical }],
    ['other friend code', { code: 'Aq3v1mT0cX8yWb2nA5rK4g' }],
    ['other requester value', { requesterNonce: otherNonce }],
    ['other server', { server: otherServer }],
  ].map(([name, change]) => {
    const input = { ...sasInput, ...change };
    const result = emojiVerification(input);
    if (result.indices.join() === verification.indices.join()) throw new Error('self-check failed');
    return {
      name,
      server: input.server,
      code: input.code,
      issuerFingerprint: input.issuerFp,
      requesterFingerprint: input.requesterFp,
      issuerNonce: input.issuerNonce,
      requesterNonce: input.requesterNonce,
      indices: result.indices,
    };
  });
  // Fixed digests that catch bit order and off-by-one mistakes.
  const bitExtraction = [
    '000000000000' + '0'.repeat(52),
    'f'.repeat(64),
    '0420c41461c0' + '0'.repeat(52),
    'fc0000000000' + '0'.repeat(52),
    '00000000003f' + 'f'.repeat(52),
  ].map((digestHex) => ({ digestHex, indices: sasIndices(Buffer.from(digestHex, 'hex')) }));
  const sasParameters = { fp: fp.sharer.canonical, v: '1', sas: '1' };
  const sasQuery = new URLSearchParams({
    s: 'https://habits.example.com/habits',
    c: code,
    ...sasParameters,
  }).toString();
  const sas = {
    length: SAS_LENGTH,
    server,
    code,
    issuerFingerprint: sasInput.issuerFp,
    requesterFingerprint: sasInput.requesterFp,
    issuerNonce: sasInput.issuerNonce,
    requesterNonce: sasInput.requesterNonce,
    ...verification,
    commitmentMismatch,
    different,
    bitExtraction,
    friendLinks: {
      habitsServerHosted: `https://habits.example.com/habits/friend/${code}#${new URLSearchParams(sasParameters).toString()}`,
      thirdPartyHosted: `https://mcp.example.org/friend#${sasQuery}`,
      customScheme: `improvemess-habits://friend?${sasQuery}`,
    },
    emojiTable: EMOJIS.map(([id, emoji, name], index) => ({ index, id, emoji, name })),
  };

  // --- write request and acknowledgement ---
  const requestId = '3f2a9c1e-7b4d-4e8a-9c2f-5a6b7c8d9e0f';
  const writeContext = { server, shareKey, shareId, keyRevision, requestId };
  const writeRequest = writeVector({
    ...writeContext,
    label: 'write',
    plaintext: {
      v: 1,
      requestId,
      shareId,
      keyRevision,
      date: '2026-12-12',
      op: 'add',
      state: 'VALUE',
      value: 1.5,
      timeOfDay: 435,
      createdAt: '2026-12-12T07:20:00.000Z',
      expiresAt: '2026-12-19T07:20:00.000Z',
    },
    signer: recipient,
    signerFp: fp.recipient.canonical,
    peerFp: fp.sharer.canonical,
    other: { server: otherServer, fp: fp.recipient2.canonical, privateKey: recipient2.ed.privateKey },
  });
  const writeAck = writeVector({
    ...writeContext,
    label: 'write-ack',
    plaintext: { v: 1, requestId, status: 'applied', appliedValue: 2.5 },
    signer: sharer,
    signerFp: fp.sharer.canonical,
    peerFp: fp.recipient.canonical,
    other: { server: otherServer, fp: fp.recipient2.canonical, privateKey: recipient.ed.privateKey },
  });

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
    sas,
    writeRequest,
    writeAck,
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
