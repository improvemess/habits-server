import { z } from 'zod';

/**
 * Request and response schemas. They are the single source of truth: routes
 * validate with them and the OpenAPI spec is generated from them.
 */

const EXAMPLE_OWNER_ID = '5b0c3c1e-8a5f-4d7e-9a3b-2f1c6d7e8f90';
const EXAMPLE_DEVICE_ID = 'c2a7e5d4-1b3f-4e6a-8d9c-0f1e2d3c4b5a';
const EXAMPLE_SHARE_ID = '9f8e7d6c-5b4a-4f3e-a2d1-c0b9a8f7e6d5';
const EXAMPLE_READER_ID = '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d';
const EXAMPLE_CIPHERTEXT = 'v1.ZGVmZ2hpamtsbW5vMzmtEhidM7wEQAatiUcXHAwFBpyee1zycXEIv-c16g';

const uuidV4 = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, {
    message: 'must be a lowercase UUID v4',
  });

const ownerSecret = z
  .string()
  .regex(/^[0-9a-f]{64}$/, { message: 'must be 32 bytes as lowercase hex' })
  .meta({ description: '256-bit secret as 64 lowercase hex characters. Never logged.' });

const timestamp = z.iso.datetime({ offset: true });

/**
 * Opaque ciphertext produced by the app (AES-256-GCM, see improvemess/habits#30):
 * a version prefix such as `v1.` followed by base64url without padding. The
 * server never decrypts it and never sees the key; it only checks the shape.
 */
const ciphertext = (maxLength: number): z.ZodString =>
  z
    .string()
    .min(1)
    .max(maxLength)
    .regex(/^v[0-9]+\.[A-Za-z0-9_-]+$/, {
      message: 'must be a version prefix (e.g. `v1.`) followed by base64url without padding',
    });

const META_MAX = 16 * 1024;
const ENTRY_MAX = 1024;
export const ENTRIES_PER_BATCH = 500;

export const errorSchema = z
  .object({
    error: z.string(),
    code: z
      .string()
      .optional()
      .describe(
        'Machine-readable error code, present where clients need to tell causes apart (e.g. `grant_expired`).',
      ),
  })
  .meta({ examples: [{ error: 'Share not found' }] });

// --- system ---

export const healthSchema = z
  .object({ status: z.literal('ok'), uptime: z.number() })
  .meta({ examples: [{ status: 'ok', uptime: 42.1 }] });

export const versionSchema = z
  .object({ version: z.string() })
  .meta({ examples: [{ version: '1.0.0' }] });

export const assetLinksSchema = z
  .array(
    z.object({
      relation: z.array(z.string()),
      target: z.object({
        namespace: z.literal('android_app'),
        package_name: z.string(),
        sha256_cert_fingerprints: z.array(z.string()),
      }),
    }),
  )
  .meta({
    examples: [
      [
        {
          relation: ['delegate_permission/common.handle_all_urls'],
          target: {
            namespace: 'android_app',
            package_name: 'com.improvemess.habits',
            sha256_cert_fingerprints: ['<SHA-256 fingerprint of the signing certificate>'],
          },
        },
      ],
    ],
  });

export const discoverySchema = z
  .object({
    apiVersions: z.array(z.string()).meta({ description: 'Supported API versions' }),
    version: z.string().meta({ description: 'Server version' }),
    features: z.array(z.string()).optional().meta({
      description:
        'Optional features this server supports. `friends-v1`: link-less sharing with identities, friends and sealed key grants (docs/link-less-sharing.md). `friends-sas-v1`: the server relays the values of the emoji verification of friends. `writes-v1`: the owner can allow a friend to write to a share. Older servers and the legacy discovery path omit this field.',
    }),
  })
  .meta({
    examples: [
      {
        apiVersions: ['v1'],
        version: '1.0.0',
        features: ['friends-v1', 'friends-sas-v1', 'writes-v1'],
      },
    ],
  });

// --- owners & devices ---

export const createOwnerSchema = z
  .object({ ownerId: uuidV4, ownerSecret })
  .meta({ examples: [{ ownerId: EXAMPLE_OWNER_ID, ownerSecret: 'a1'.repeat(32) }] });

export const ownerSchema = z
  .object({ ownerId: uuidV4, createdAt: timestamp })
  .meta({ examples: [{ ownerId: EXAMPLE_OWNER_ID, createdAt: '2026-11-24T10:00:00.000Z' }] });

export const registerDeviceSchema = z
  .object({
    ownerSecret,
    deviceId: uuidV4.meta({ description: 'Per-installation id of the device' }),
    name: z.string().trim().min(1).max(100).optional().meta({
      description: 'Optional human-readable name, e.g. "Pixel 8"',
    }),
  })
  .meta({
    examples: [{ ownerSecret: 'a1'.repeat(32), deviceId: EXAMPLE_DEVICE_ID, name: 'Pixel 8' }],
  });

export const deviceTokenSchema = z
  .object({
    ownerId: uuidV4,
    deviceId: uuidV4,
    deviceToken: z.string().meta({
      description: 'Bearer token for this device. Shown only once; the server stores a hash.',
    }),
  })
  .meta({
    examples: [
      {
        ownerId: EXAMPLE_OWNER_ID,
        deviceId: EXAMPLE_DEVICE_ID,
        deviceToken: 'dt_q5h0lW4mZy0bJ2…',
      },
    ],
  });

export const heartbeatSchema = z
  .object({ deviceId: uuidV4, lastSeenAt: timestamp })
  .meta({ examples: [{ deviceId: EXAMPLE_DEVICE_ID, lastSeenAt: '2026-11-24T10:00:00.000Z' }] });

// --- shares ---

const shareStatusSchema = z.enum(['active', 'inactive', 'ended']).meta({
  description:
    '`active`: the owner was seen recently. `inactive`: no owner device has sent a heartbeat for a while (default 90 days). `ended`: the owner ended the share; its content is gone.',
});

const sharePermissionSchema = z.enum(['read', 'write']);
export type SharePermission = z.infer<typeof sharePermissionSchema>;

export const metaSchema = z
  .object({
    meta: ciphertext(META_MAX).meta({
      description:
        'Encrypted master data of the habit (name, colour, frequency, …), `v1.` + base64url. The server stores it as is.',
    }),
  })
  .meta({ examples: [{ meta: EXAMPLE_CIPHERTEXT }] });

export const keyRotationSchema = z
  .object({
    keyRevision: z.number().int().min(2).meta({
      description: 'The new key revision. Must be the current revision plus one.',
    }),
    meta: ciphertext(META_MAX).meta({
      description:
        'The master data encrypted with the **new** share key, `v1.` + base64url. It replaces the stored one.',
    }),
  })
  .meta({ examples: [{ keyRevision: 2, meta: EXAMPLE_CIPHERTEXT }] });

export const keyRotatedSchema = z
  .object({
    keyRevision: z.number().int(),
    revision: z.number().int().meta({
      description:
        'Sync revision after the rotation. All entries are deleted; readers must read from `since=0` again.',
    }),
  })
  .meta({ examples: [{ keyRevision: 2, revision: 41 }] });

export const createdShareSchema = z
  .object({ shareId: uuidV4, status: shareStatusSchema, revision: z.number().int() })
  .meta({ examples: [{ shareId: EXAMPLE_SHARE_ID, status: 'active', revision: 1 }] });

const entryInputSchema = z.object({
  date: z.iso.date().meta({ description: 'Day of the entry (YYYY-MM-DD), plain text' }),
  data: ciphertext(ENTRY_MAX).meta({
    description: 'Encrypted entry (state/value), `v1.` + base64url',
  }),
  updatedAt: timestamp.meta({
    description: 'When the entry was last changed on the device; decides last writer wins',
  }),
  deviceId: uuidV4.meta({ description: 'Device that made the change' }),
});

export const putEntriesSchema = z
  .object({ entries: z.array(entryInputSchema).min(1).max(ENTRIES_PER_BATCH) })
  .meta({
    examples: [
      {
        entries: [
          {
            date: '2026-11-24',
            data: EXAMPLE_CIPHERTEXT,
            updatedAt: '2026-11-24T19:30:00.000Z',
            deviceId: EXAMPLE_DEVICE_ID,
          },
        ],
      },
    ],
  });

export const putEntriesResultSchema = z
  .object({
    accepted: z.number().int().meta({ description: 'Entries stored' }),
    ignored: z
      .number()
      .int()
      .meta({ description: 'Entries dropped because the server already had a newer one' }),
    revision: z.number().int(),
  })
  .meta({ examples: [{ accepted: 1, ignored: 0, revision: 7 }] });

export const shareQuerySchema = z.object({
  since: z.coerce.number().int().min(0).default(0).meta({
    description:
      'Return only entries changed after this revision. Pass the `revision` of the previous response; omit (or 0) for everything.',
  }),
});

const entrySchema = entryInputSchema.extend({
  revision: z.number().int().meta({ description: 'Share revision of the last change' }),
});

export const shareSchema = z
  .object({
    shareId: uuidV4,
    ownerId: uuidV4,
    status: shareStatusSchema,
    meta: z.string().nullable().meta({ description: 'Encrypted master data; null once ended' }),
    entries: z.array(entrySchema),
    revision: z.number().int().meta({ description: 'Current revision; use as next `since`' }),
    keyRevision: z.number().int().min(1).meta({
      description:
        'Revision of the share key (1 until the owner rotates it). A reader whose own key revision is older gets `409 key_rotated` instead of data.',
    }),
    permissions: z.array(sharePermissionSchema).optional().meta({
      description:
        'Only in answers to a reader token: `write` if the owner allows this friend to submit write requests. A hint only; the reader token itself stays read-only.',
    }),
    createdAt: timestamp,
    updatedAt: timestamp,
    endedAt: timestamp.nullable(),
  })
  .meta({
    examples: [
      {
        shareId: EXAMPLE_SHARE_ID,
        ownerId: EXAMPLE_OWNER_ID,
        status: 'active',
        meta: EXAMPLE_CIPHERTEXT,
        entries: [
          {
            date: '2026-11-24',
            data: EXAMPLE_CIPHERTEXT,
            updatedAt: '2026-11-24T19:30:00.000Z',
            deviceId: EXAMPLE_DEVICE_ID,
            revision: 7,
          },
        ],
        revision: 7,
        keyRevision: 1,
        createdAt: '2026-11-01T08:00:00.000Z',
        updatedAt: '2026-11-24T19:30:01.000Z',
        endedAt: null,
      },
    ],
  });

// --- readers ---

export const redeemSchema = z
  .object({
    displayName: z.string().trim().min(1).max(100).optional().meta({
      description: 'Name the owner sees in the list of readers',
    }),
  })
  .meta({ examples: [{ displayName: 'Anna' }] });

const redeemedSchema = z
  .object({
    shareId: uuidV4,
    readerId: uuidV4,
    readerToken: z.string().meta({
      description: 'Read-only bearer token for this share. Shown only once.',
    }),
    status: shareStatusSchema,
  })
  .meta({
    examples: [
      {
        shareId: EXAMPLE_SHARE_ID,
        readerId: EXAMPLE_READER_ID,
        readerToken: 'rt_0hX9cQm3T1yV7b…',
        status: 'active',
      },
    ],
  });

export const readersSchema = z
  .object({
    readers: z.array(
      z.object({
        readerId: uuidV4,
        displayName: z.string().nullable(),
        createdAt: timestamp,
        lastSeenAt: timestamp,
        friendshipId: uuidV4.nullable().meta({
          description:
            'Friendship the reader was granted through; `null` for readers from earlier invite links',
        }),
        identityId: uuidV4.nullable().meta({
          description:
            'Device identity of the reader; `null` for readers from earlier invite links',
        }),
        keyRevision: z.number().int().min(1).meta({
          description: 'Share key revision the reader token belongs to',
        }),
        source: z.enum(['invite', 'grant']).meta({
          description:
            '`invite` marks a reader from an invite link of an earlier version; no new ones are created',
        }),
      }),
    ),
  })
  .meta({
    examples: [
      {
        readers: [
          {
            readerId: EXAMPLE_READER_ID,
            displayName: 'Anna',
            createdAt: '2026-11-20T18:00:00.000Z',
            lastSeenAt: '2026-11-24T07:12:00.000Z',
            friendshipId: '7d9f1c2e-3b4a-4c5d-9e6f-1a2b3c4d5e6f',
            identityId: '2a1b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d',
            keyRevision: 1,
            source: 'grant',
          },
        ],
      },
    ],
  });

export type ShareStatus = z.infer<typeof shareStatusSchema>;
export type EntryInput = z.infer<typeof entryInputSchema>;

// --- identities (link-less sharing, docs/link-less-sharing.md) ---

const EXAMPLE_IDENTITY_ID = 'c2a7e5d4-1b3f-4e6a-8d9c-0f1e2d3c4b5a';
const EXAMPLE_CHALLENGE_ID = '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d';
const EXAMPLE_X25519 = 'QJ1DMDxFd9yzUmDfZrGNxF09mb3lzV8PuUYSNrEYoDQ';
const EXAMPLE_ED25519 = 'vVM1BBdMcA75oBJVVwq8IHz1qYIKBZAFAGWk86EkWcU';
const EXAMPLE_SIGNATURE = 'A'.repeat(86);
const EXAMPLE_FINGERPRINT = '084723888308934708575006657291598409693060654272711481412300';

const publicKey = (curve: string): z.ZodString =>
  z
    .string()
    .regex(/^[A-Za-z0-9_-]{43}$/, { message: 'must be 32 bytes as base64url without padding' })
    .meta({
      description: `Raw 32-byte ${curve} public key, base64url without padding (43 characters)`,
    });

const signature = z
  .string()
  .regex(/^[A-Za-z0-9_-]{86}$/, {
    message: 'must be a 64-byte Ed25519 signature as base64url without padding',
  })
  .meta({
    description: 'Raw 64-byte Ed25519 signature, base64url without padding (86 characters)',
  });

const fingerprintSchema = z
  .string()
  .regex(/^[0-9]{60}$/)
  .meta({ description: 'Canonical 60-digit fingerprint of an identity (spec section 3.2)' });

const deviceTokenField = z.string().regex(/^dt_[A-Za-z0-9_-]+$/, {
  message: 'must be a device token (`dt_…`)',
});

const MAX_NAME_LENGTH = 40;
const label = z.string().trim().min(1).max(MAX_NAME_LENGTH);

export const registerIdentitySchema = z
  .object({
    x25519PublicKey: publicKey('X25519'),
    ed25519PublicKey: publicKey('Ed25519'),
    signature: signature.meta({
      description:
        'Registration proof: Ed25519 signature of `improvemess-habits-share:v1:register LF {serverBaseUrl} LF {x25519PublicKey} LF {ed25519PublicKey}` with the new Ed25519 key (spec 3.5)',
    }),
    name: label.optional().meta({
      description: 'Label of the device, shown only to the devices of the same person',
    }),
    deviceToken: deviceTokenField.optional().meta({
      description:
        'Device token of an owner: binds the identity (its person) to that owner, which is needed to share habits (spec 4.3)',
    }),
    endorsement: z
      .object({
        endorserIdentityId: uuidV4,
        signature: signature.meta({
          description:
            'Signature of `improvemess-habits-share:v1:endorse LF {serverBaseUrl} LF {endorserFingerprint} LF {endorsedFingerprint}` by the endorser (spec 3.6)',
        }),
      })
      .optional()
      .meta({
        description:
          "Makes the new identity an additional device of the endorser's person instead of the root of a new person",
      }),
  })
  .meta({
    examples: [
      {
        x25519PublicKey: EXAMPLE_X25519,
        ed25519PublicKey: EXAMPLE_ED25519,
        signature: EXAMPLE_SIGNATURE,
        name: 'Pixel 8',
      },
    ],
  });

export const identitySchema = z
  .object({
    identityId: uuidV4,
    personId: uuidV4.meta({ description: 'Id of the root identity of the person' }),
    fingerprint: fingerprintSchema.meta({
      description: 'The client must recompute it from the keys and ignore this value',
    }),
    ownerId: uuidV4.nullable().meta({ description: 'Owner binding of the person, if any' }),
    createdAt: timestamp,
  })
  .meta({
    examples: [
      {
        identityId: EXAMPLE_IDENTITY_ID,
        personId: EXAMPLE_IDENTITY_ID,
        fingerprint: EXAMPLE_FINGERPRINT,
        ownerId: null,
        createdAt: '2026-12-01T10:00:00.000Z',
      },
    ],
  });

export const createChallengeSchema = z
  .object({ identityId: uuidV4 })
  .meta({ examples: [{ identityId: EXAMPLE_IDENTITY_ID }] });

export const challengeSchema = z
  .object({
    challengeId: uuidV4,
    nonce: z.string().meta({ description: '32 random bytes, base64url (43 characters)' }),
    expiresAt: timestamp,
  })
  .meta({
    examples: [
      {
        challengeId: EXAMPLE_CHALLENGE_ID,
        nonce: 'YFKeldgH-KBK04ZWAugX807UsXa2Exa_DuhX2kWOZzA',
        expiresAt: '2026-12-01T10:02:00.000Z',
      },
    ],
  });

export const createSessionSchema = z
  .object({
    identityId: uuidV4,
    challengeId: uuidV4,
    signature: signature.meta({
      description:
        'Signature of `improvemess-habits-share:v1:auth LF {serverBaseUrl} LF {identityId} LF {challengeId} LF {nonce}` (spec 3.5)',
    }),
  })
  .meta({
    examples: [
      {
        identityId: EXAMPLE_IDENTITY_ID,
        challengeId: EXAMPLE_CHALLENGE_ID,
        signature: EXAMPLE_SIGNATURE,
      },
    ],
  });

export const sessionSchema = z
  .object({
    sessionToken: z.string().meta({
      description: 'Bearer token (`it_…`) for identity endpoints. Shown only once; stored as hash.',
    }),
    expiresAt: timestamp,
  })
  .meta({
    examples: [{ sessionToken: 'it_q5h0lW4mZy0bJ2…', expiresAt: '2026-12-01T10:15:00.000Z' }],
  });

export const identitiesSchema = z
  .object({
    identities: z.array(
      z.object({
        identityId: uuidV4,
        personId: uuidV4,
        name: z.string().nullable(),
        fingerprint: fingerprintSchema,
        state: z.enum(['active', 'expired']),
        createdAt: timestamp,
        lastUsedAt: timestamp,
      }),
    ),
  })
  .meta({
    examples: [
      {
        identities: [
          {
            identityId: EXAMPLE_IDENTITY_ID,
            personId: EXAMPLE_IDENTITY_ID,
            name: 'Pixel 8',
            fingerprint: EXAMPLE_FINGERPRINT,
            state: 'active',
            createdAt: '2026-12-01T10:00:00.000Z',
            lastUsedAt: '2026-12-01T10:05:00.000Z',
          },
        ],
      },
    ],
  });

export const bindOwnerSchema = z
  .object({ deviceToken: deviceTokenField })
  .meta({ examples: [{ deviceToken: 'dt_q5h0lW4mZy0bJ2…' }] });

export const ownerBindingSchema = z
  .object({ ownerId: uuidV4 })
  .meta({ examples: [{ ownerId: EXAMPLE_OWNER_ID }] });

// --- friend codes, requests and friendships (docs/link-less-sharing.md 5, 9.3) ---

const EXAMPLE_CODE = 'Zq3v1mT0cX8yWb2nA5rK4g';
const EXAMPLE_CODE_ID = '5b0c3c1e-8a5f-4d7e-9a3b-2f1c6d7e8f90';
const EXAMPLE_REQUEST_ID = '7d1e2f3a-4b5c-4d6e-8f70-819293a4b5c6';
const EXAMPLE_FRIENDSHIP_ID = 'e3a1b2c4-d5e6-4f70-8192-a3b4c5d6e7f8';
const EXAMPLE_FRIEND_FINGERPRINT = '158585780951736173157190013803370198175944679863226805195473';

const EXAMPLE_SAS_COMMITMENT = 'lWs4ZMKMSEvxkXfFn_vROd8g9MT1my0zafxhTzlZv3s';
const EXAMPLE_SAS_REQUESTER_NONCE = '5IU9NzTB6Z0vgxucx2LNsGjo3ugnEYCv5vSizgyNGgU';
const EXAMPLE_SAS_ISSUER_NONCE = 'rns9MYkAIUxd7gR0jh8Im7EUS0m_IdhysA1ikfML5-Y';

/** Commitment or value of the emoji verification: 32 bytes, opaque for the server. */
const sasValue = (description: string): z.ZodString =>
  z
    .string()
    .regex(/^[A-Za-z0-9_-]{43}$/, { message: 'must be 32 bytes as base64url without padding' })
    .meta({ description });

const sasCommitmentResult = z.string().nullable().meta({
  description:
    'Commitment of the issuer for the emoji verification (spec section 3.8), `null` if it sent none',
});

const sasExchangeSchema = z
  .object({
    commitment: z.string().meta({ description: 'Commitment of the issuer' }),
    requesterNonce: z.string().nullable().meta({
      description: 'Value of the requester, `null` if it did not take part',
    }),
    issuerNonce: z.string().nullable().meta({
      description: 'Value the issuer revealed, `null` until then',
    }),
  })
  .nullable()
  .meta({
    description:
      'Emoji verification (spec section 3.8); `null` if the code had no commitment. Relayed unchanged: the server cannot vouch for it.',
  });

const peerIdentitySchema = z.object({
  identityId: uuidV4,
  x25519PublicKey: publicKey('X25519'),
  ed25519PublicKey: publicKey('Ed25519'),
  fingerprint: fingerprintSchema,
  displayName: z.string().nullable().meta({
    description: 'Label the person chose for itself (not verified). Never trust it as an identity.',
  }),
});

const EXAMPLE_PEER = {
  identityId: EXAMPLE_IDENTITY_ID,
  x25519PublicKey: EXAMPLE_X25519,
  ed25519PublicKey: EXAMPLE_ED25519,
  fingerprint: EXAMPLE_FRIEND_FINGERPRINT,
  displayName: 'Alice',
};

export const createFriendCodeSchema = z
  .object({
    displayName: label.optional().meta({
      description: 'Label the requester sees for the issuer (at most 40 characters)',
    }),
    ttlHours: z.number().int().min(1).max(168).optional().meta({
      description:
        'Lifetime of the code in hours, up to 168. Default: `FRIEND_CODE_TTL_HOURS` (24).',
    }),
    sasCommitment: sasValue(
      'Commitment of the issuer for the emoji verification (spec section 3.8). Set only here.',
    ).optional(),
  })
  .meta({
    examples: [{ displayName: 'Alice', ttlHours: 24, sasCommitment: EXAMPLE_SAS_COMMITMENT }],
  });

export const friendCodeCreatedSchema = z
  .object({
    codeId: uuidV4.meta({ description: 'Id to list and delete the code; not the code itself' }),
    code: z.string().meta({ description: 'Single-use friend code (128 random bits). Shown once.' }),
    url: z.url().meta({
      description:
        'Friends link of form A without fragment. The app appends `#fp=<fingerprint>&v=1`.',
    }),
    fingerprint: fingerprintSchema.meta({ description: 'Fingerprint of the issuing identity' }),
    sasCommitment: sasCommitmentResult,
    expiresAt: timestamp,
  })
  .meta({
    examples: [
      {
        codeId: EXAMPLE_CODE_ID,
        code: EXAMPLE_CODE,
        url: `https://habits.example.com/habits/friend/${EXAMPLE_CODE}`,
        fingerprint: EXAMPLE_FRIEND_FINGERPRINT,
        sasCommitment: EXAMPLE_SAS_COMMITMENT,
        expiresAt: '2026-12-02T10:00:00.000Z',
      },
    ],
  });

export const friendCodesSchema = z
  .object({
    codes: z.array(
      z.object({
        codeId: uuidV4,
        displayName: z.string().nullable(),
        createdAt: timestamp,
        expiresAt: timestamp,
      }),
    ),
  })
  .meta({
    examples: [
      {
        codes: [
          {
            codeId: EXAMPLE_CODE_ID,
            displayName: 'Alice',
            createdAt: '2026-12-01T10:00:00.000Z',
            expiresAt: '2026-12-02T10:00:00.000Z',
          },
        ],
      },
    ],
  });

export const resolvedFriendCodeSchema = z
  .object({
    issuer: peerIdentitySchema,
    sasCommitment: sasCommitmentResult,
    expiresAt: timestamp,
  })
  .meta({
    examples: [
      {
        issuer: EXAMPLE_PEER,
        sasCommitment: EXAMPLE_SAS_COMMITMENT,
        expiresAt: '2026-12-02T10:00:00.000Z',
      },
    ],
  });

export const createFriendRequestSchema = z
  .object({
    displayName: label.optional().meta({
      description: 'Label the issuer sees for the requester (at most 40 characters)',
    }),
    sasNonce: sasValue(
      'Random value of the requester for the emoji verification (spec section 3.8), new for every request. Ignored if the code has no commitment.',
    ).optional(),
  })
  .meta({ examples: [{ displayName: 'Bob', sasNonce: EXAMPLE_SAS_REQUESTER_NONCE }] });

export const revealSasSchema = z
  .object({
    sasNonce: sasValue('The value the issuer committed to when it created the friend code'),
  })
  .meta({ examples: [{ sasNonce: EXAMPLE_SAS_ISSUER_NONCE }] });

const requestStateSchema = z.enum(['pending', 'accepted', 'declined', 'cancelled', 'expired']);

export const friendRequestCreatedSchema = z
  .object({
    requestId: uuidV4,
    state: z.literal('pending'),
    issuer: peerIdentitySchema,
    sas: sasExchangeSchema,
    expiresAt: timestamp,
  })
  .meta({
    examples: [
      {
        requestId: EXAMPLE_REQUEST_ID,
        state: 'pending',
        issuer: EXAMPLE_PEER,
        sas: {
          commitment: EXAMPLE_SAS_COMMITMENT,
          requesterNonce: EXAMPLE_SAS_REQUESTER_NONCE,
          issuerNonce: null,
        },
        expiresAt: '2026-12-08T10:00:00.000Z',
      },
    ],
  });

export const friendRequestsQuerySchema = z.object({
  direction: z.enum(['incoming', 'outgoing']).optional().meta({
    description:
      '`incoming`: requests to codes of the own person (peer = requester). `outgoing`: requests the own person sent (peer = issuer). Omit for both.',
  }),
});

export const friendRequestsSchema = z
  .object({
    requests: z.array(
      z.object({
        requestId: uuidV4,
        direction: z.enum(['incoming', 'outgoing']),
        state: requestStateSchema,
        peer: peerIdentitySchema,
        sas: sasExchangeSchema,
        createdAt: timestamp,
        expiresAt: timestamp,
      }),
    ),
  })
  .meta({
    examples: [
      {
        requests: [
          {
            requestId: EXAMPLE_REQUEST_ID,
            direction: 'incoming',
            state: 'pending',
            peer: { ...EXAMPLE_PEER, displayName: 'Bob' },
            sas: {
              commitment: EXAMPLE_SAS_COMMITMENT,
              requesterNonce: EXAMPLE_SAS_REQUESTER_NONCE,
              issuerNonce: EXAMPLE_SAS_ISSUER_NONCE,
            },
            createdAt: '2026-12-01T10:00:00.000Z',
            expiresAt: '2026-12-08T10:00:00.000Z',
          },
        ],
      },
    ],
  });

export const friendRequestAcceptedSchema = z
  .object({ friendshipId: uuidV4, peer: peerIdentitySchema })
  .meta({ examples: [{ friendshipId: EXAMPLE_FRIENDSHIP_ID, peer: EXAMPLE_PEER }] });

const friendshipStateSchema = z.enum(['active', 'ended']);
const endedReasonSchema = z.enum(['removed', 'identity_expired']).nullable();

export const friendshipsSchema = z
  .object({
    friendships: z.array(
      z.object({
        friendshipId: uuidV4,
        state: friendshipStateSchema,
        endedReason: endedReasonSchema,
        peer: z.object({
          personId: uuidV4,
          displayName: z.string().nullable(),
          fingerprint: fingerprintSchema.meta({ description: 'Fingerprint of the root identity' }),
        }),
        createdAt: timestamp,
        endedAt: timestamp.nullable(),
      }),
    ),
  })
  .meta({
    examples: [
      {
        friendships: [
          {
            friendshipId: EXAMPLE_FRIENDSHIP_ID,
            state: 'active',
            endedReason: null,
            peer: {
              personId: EXAMPLE_IDENTITY_ID,
              displayName: 'Alice',
              fingerprint: EXAMPLE_FRIEND_FINGERPRINT,
            },
            createdAt: '2026-12-01T10:00:00.000Z',
            endedAt: null,
          },
        ],
      },
    ],
  });

export const friendshipSchema = z
  .object({
    friendshipId: uuidV4,
    state: z.literal('active'),
    peer: z.object({
      personId: uuidV4,
      displayName: z.string().nullable(),
      devices: z.array(
        z.object({
          identityId: uuidV4,
          x25519PublicKey: publicKey('X25519'),
          ed25519PublicKey: publicKey('Ed25519'),
          fingerprint: fingerprintSchema,
          endorsement: z.object({ endorserIdentityId: uuidV4, signature }).nullable().meta({
            description:
              'How the device was endorsed (spec 3.6); `null` for the root. Clients verify the chain from the pinned root; the server only relays it.',
          }),
          state: z.enum(['active', 'expired']),
        }),
      ),
    }),
  })
  .meta({
    examples: [
      {
        friendshipId: EXAMPLE_FRIENDSHIP_ID,
        state: 'active',
        peer: {
          personId: EXAMPLE_IDENTITY_ID,
          displayName: 'Alice',
          devices: [
            {
              identityId: EXAMPLE_IDENTITY_ID,
              x25519PublicKey: EXAMPLE_X25519,
              ed25519PublicKey: EXAMPLE_ED25519,
              fingerprint: EXAMPLE_FRIEND_FINGERPRINT,
              endorsement: null,
              state: 'active',
            },
          ],
        },
      },
    ],
  });

// --- grants and inbox (docs/link-less-sharing.md sections 6 and 9.4) ---

const EXAMPLE_PEER_IDENTITY_ID = '8a9b0c1d-2e3f-4a5b-8c6d-7e8f9a0b1c2d';
const EXAMPLE_GRANT_ID = '3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f';
const EXAMPLE_GRANT = `g1.${'A'.repeat(123)}`;

const grantField = z.string().max(256).meta({
  description:
    'Sealed share key: `g1.` + base64url (no padding) of ephemeral public key, nonce, ciphertext and tag, 92 bytes, 126 characters (spec 3.3)',
});

export const createGrantsSchema = z
  .object({
    shareId: uuidV4,
    keyRevision: z.number().int().min(1).meta({
      description: 'Key revision the grants seal. Must equal the current revision of the share.',
    }),
    senderIdentityId: uuidV4.meta({
      description:
        'Device identity of the sharer that sealed and signed the grants. It must be a device of a person in the friendship and bound to the owner of the device token.',
    }),
    grants: z
      .array(
        z.object({
          identityId: uuidV4.meta({ description: 'Active device of the friend (the recipient)' }),
          grant: grantField,
          signature: z.string().max(256).meta({
            description: 'Detached Ed25519 signature of the sender over the grant (spec 3.4)',
          }),
        }),
      )
      .min(1)
      .max(10)
      .refine((grants) => new Set(grants.map((g) => g.identityId)).size === grants.length, {
        message: 'each recipient device may appear only once',
      }),
  })
  .meta({
    examples: [
      {
        shareId: EXAMPLE_SHARE_ID,
        keyRevision: 1,
        senderIdentityId: EXAMPLE_IDENTITY_ID,
        grants: [
          {
            identityId: EXAMPLE_PEER_IDENTITY_ID,
            grant: EXAMPLE_GRANT,
            signature: EXAMPLE_SIGNATURE,
          },
        ],
      },
    ],
  });

export const grantsCreatedSchema = z
  .object({
    grants: z.array(z.object({ grantId: uuidV4, identityId: uuidV4, expiresAt: timestamp })),
  })
  .meta({
    examples: [
      {
        grants: [
          {
            grantId: EXAMPLE_GRANT_ID,
            identityId: EXAMPLE_PEER_IDENTITY_ID,
            expiresAt: '2027-03-01T10:00:00.000Z',
          },
        ],
      },
    ],
  });

export const shareGrantsSchema = z
  .object({
    grants: z.array(
      z.object({
        grantId: uuidV4,
        friendshipId: uuidV4,
        identityId: uuidV4,
        keyRevision: z.number().int().min(1),
        createdAt: timestamp,
        expiresAt: timestamp,
      }),
    ),
  })
  .meta({
    examples: [
      {
        grants: [
          {
            grantId: EXAMPLE_GRANT_ID,
            friendshipId: EXAMPLE_FRIENDSHIP_ID,
            identityId: EXAMPLE_PEER_IDENTITY_ID,
            keyRevision: 1,
            createdAt: '2026-12-01T10:00:00.000Z',
            expiresAt: '2027-03-01T10:00:00.000Z',
          },
        ],
      },
    ],
  });

export const inboxSchema = z
  .object({
    items: z.array(
      z.object({
        grantId: uuidV4,
        friendshipId: uuidV4,
        shareId: uuidV4,
        keyRevision: z.number().int().min(1),
        grant: grantField,
        senderIdentityId: uuidV4,
        senderSignature: signature,
        createdAt: timestamp,
        expiresAt: timestamp,
      }),
    ),
  })
  .meta({
    examples: [
      {
        items: [
          {
            grantId: EXAMPLE_GRANT_ID,
            friendshipId: EXAMPLE_FRIENDSHIP_ID,
            shareId: EXAMPLE_SHARE_ID,
            keyRevision: 1,
            grant: EXAMPLE_GRANT,
            senderIdentityId: EXAMPLE_IDENTITY_ID,
            senderSignature: EXAMPLE_SIGNATURE,
            createdAt: '2026-12-01T10:00:00.000Z',
            expiresAt: '2027-03-01T10:00:00.000Z',
          },
        ],
      },
    ],
  });

export const grantRedeemedSchema = redeemedSchema
  .extend({
    keyRevision: z.number().int().min(1).meta({
      description: 'Key revision of the share the reader token was issued for',
    }),
  })
  .meta({
    examples: [
      {
        shareId: EXAMPLE_SHARE_ID,
        readerId: EXAMPLE_READER_ID,
        readerToken: 'rt_0hX9cQm3T1yV7b…',
        keyRevision: 1,
        status: 'active',
      },
    ],
  });

// --- write requests and acknowledgements (docs/link-less-sharing.md section 17) ---

const WRITE_PAYLOAD_MAX = 1024;
const EXAMPLE_WRITE_REQUEST_ID = '7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f';
const EXAMPLE_WRITE_ID = '3f2a9c1e-7b4d-4e8a-9c2f-5a6b7c8d9e0f';

const writePayload = ciphertext(WRITE_PAYLOAD_MAX).meta({
  description: 'Sealed with the share key, `v1.` + base64url. The server cannot read it.',
});

const writeKeyRevision = z.number().int().min(1).meta({
  description: 'Key revision of the share key the payload is sealed with',
});

const writeSubmission = {
  requestId: uuidV4.meta({
    description: 'Drawn once per intended write by the sender and reused for every retry',
  }),
  keyRevision: writeKeyRevision,
  payload: writePayload,
  signature,
};

export const writeRequestBodySchema = z.object(writeSubmission).meta({
  examples: [
    {
      requestId: EXAMPLE_WRITE_ID,
      keyRevision: 1,
      payload: EXAMPLE_CIPHERTEXT,
      signature: EXAMPLE_SIGNATURE,
    },
  ],
});

export const writeAckBodySchema = z
  .object({
    signerIdentityId: uuidV4.meta({ description: 'Identity of the owner device that signed' }),
    keyRevision: writeKeyRevision,
    payload: writePayload,
    signature,
  })
  .meta({
    examples: [
      {
        signerIdentityId: EXAMPLE_IDENTITY_ID,
        keyRevision: 1,
        payload: EXAMPLE_CIPHERTEXT,
        signature: EXAMPLE_SIGNATURE,
      },
    ],
  });

const senderWriteRequest = z.object({
  writeRequestId: uuidV4,
  shareId: uuidV4,
  ...writeSubmission,
  state: z.enum(['pending', 'acked']),
  createdAt: timestamp,
  ack: z
    .object({
      keyRevision: writeKeyRevision,
      signerIdentityId: uuidV4,
      payload: writePayload,
      signature,
      ackedAt: timestamp,
    })
    .nullable(),
});

const EXAMPLE_SENDER_REQUEST = {
  writeRequestId: EXAMPLE_WRITE_REQUEST_ID,
  requestId: EXAMPLE_WRITE_ID,
  shareId: EXAMPLE_SHARE_ID,
  keyRevision: 1,
  payload: EXAMPLE_CIPHERTEXT,
  signature: EXAMPLE_SIGNATURE,
  state: 'pending',
  createdAt: '2026-12-01T10:00:00.000Z',
  ack: null,
};

export const writeRequestSchema = senderWriteRequest.meta({ examples: [EXAMPLE_SENDER_REQUEST] });

export const writeRequestsSchema = z
  .object({ writeRequests: z.array(senderWriteRequest) })
  .meta({ examples: [{ writeRequests: [EXAMPLE_SENDER_REQUEST] }] });

export const pendingWriteRequestsQuerySchema = z.object({
  state: z.literal('pending').default('pending').meta({ description: 'Only `pending`' }),
});

export const pendingWriteRequestsSchema = z
  .object({
    writeRequests: z.array(
      z.object({
        writeRequestId: uuidV4,
        shareId: uuidV4,
        friendshipId: uuidV4,
        senderIdentityId: uuidV4,
        ...writeSubmission,
        createdAt: timestamp,
      }),
    ),
  })
  .meta({
    examples: [
      {
        writeRequests: [
          {
            writeRequestId: EXAMPLE_WRITE_REQUEST_ID,
            requestId: EXAMPLE_WRITE_ID,
            shareId: EXAMPLE_SHARE_ID,
            friendshipId: EXAMPLE_FRIENDSHIP_ID,
            senderIdentityId: EXAMPLE_IDENTITY_ID,
            keyRevision: 1,
            payload: EXAMPLE_CIPHERTEXT,
            signature: EXAMPLE_SIGNATURE,
            createdAt: '2026-12-01T10:00:00.000Z',
          },
        ],
      },
    ],
  });
