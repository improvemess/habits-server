/**
 * Versioned schema migrations. Entry `i` migrates the schema from version `i`
 * to `i + 1`; the current version lives in `PRAGMA user_version`.
 *
 * Never change a migration that has been released — append a new one instead.
 * All timestamps are milliseconds since the epoch (UTC).
 */
export const migrations: readonly string[] = [
  `
  CREATE TABLE owners (
    id           TEXT PRIMARY KEY,
    secret_hash  TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    -- last time any device of this owner talked to the server
    last_seen_at INTEGER NOT NULL
  );

  CREATE TABLE devices (
    owner_id     TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
    id           TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    name         TEXT,
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    PRIMARY KEY (owner_id, id)
  );
  CREATE INDEX devices_last_seen ON devices(last_seen_at);

  CREATE TABLE shares (
    id         TEXT PRIMARY KEY,
    owner_id   TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
    -- encrypted master data; NULL once the share has ended (tombstone)
    meta       TEXT,
    -- incremented on every change, used as the "since" cursor
    revision   INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    ended_at   INTEGER
  );
  CREATE INDEX shares_owner ON shares(owner_id);
  CREATE INDEX shares_ended ON shares(ended_at);

  CREATE TABLE entries (
    share_id   TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    date       TEXT NOT NULL,
    data       TEXT NOT NULL,
    -- client timestamp for last-writer-wins
    updated_at INTEGER NOT NULL,
    device_id  TEXT NOT NULL,
    -- share revision at which this entry last changed
    revision   INTEGER NOT NULL,
    PRIMARY KEY (share_id, date)
  );
  CREATE INDEX entries_revision ON entries(share_id, revision);

  CREATE TABLE invites (
    code_hash   TEXT PRIMARY KEY,
    share_id    TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    redeemed_at INTEGER
  );
  CREATE INDEX invites_expires ON invites(expires_at);

  CREATE TABLE readers (
    id           TEXT PRIMARY KEY,
    share_id     TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    token_hash   TEXT NOT NULL UNIQUE,
    display_name TEXT,
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
  );
  CREATE INDEX readers_share ON readers(share_id);
  CREATE INDEX readers_last_seen ON readers(last_seen_at);
  `,
  // Identities for link-less sharing (docs/link-less-sharing.md 9.6): device key
  // pairs, login challenges and sessions. Only public keys and hashes are stored.
  `
  CREATE TABLE identities (
    id           TEXT PRIMARY KEY,
    -- id of the root identity of the person this device belongs to
    person_id    TEXT NOT NULL,
    x25519_pub   TEXT NOT NULL,
    ed25519_pub  TEXT NOT NULL,
    fingerprint  TEXT NOT NULL,
    name         TEXT,
    -- owner binding of the whole person (kept equal on all of its devices)
    owner_id     TEXT REFERENCES owners(id) ON DELETE SET NULL,
    endorsed_by  TEXT,
    endorsement  TEXT,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL,
    -- set when the device was removed or expired; the row stays while it is referenced
    expired_at   INTEGER,
    UNIQUE (x25519_pub, ed25519_pub)
  );
  CREATE INDEX identities_person ON identities(person_id);
  CREATE INDEX identities_owner ON identities(owner_id);
  CREATE INDEX identities_last_used ON identities(last_used_at);

  CREATE TABLE challenges (
    id          TEXT PRIMARY KEY,
    identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    nonce       TEXT NOT NULL,
    expires_at  INTEGER NOT NULL
  );
  CREATE INDEX challenges_expires ON challenges(expires_at);

  CREATE TABLE sessions (
    token_hash  TEXT PRIMARY KEY,
    identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
  );
  CREATE INDEX sessions_identity ON sessions(identity_id);
  CREATE INDEX sessions_expires ON sessions(expires_at);
  `,
  // Friend codes, requests and friendships (docs/link-less-sharing.md 5 and 9.6).
  // Persons are identified by the id of their root identity.
  `
  CREATE TABLE friend_codes (
    id           TEXT PRIMARY KEY,
    code_hash    TEXT NOT NULL UNIQUE,
    identity_id  TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    display_name TEXT,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    used_at      INTEGER
  );
  CREATE INDEX friend_codes_identity ON friend_codes(identity_id);
  CREATE INDEX friend_codes_expires ON friend_codes(expires_at);

  CREATE TABLE friend_requests (
    id                      TEXT PRIMARY KEY,
    -- the identity that created the code, and its person
    issuer_identity_id      TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    issuer_person_id        TEXT NOT NULL,
    issuer_display_name     TEXT,
    requester_identity_id   TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    requester_person_id     TEXT NOT NULL,
    requester_display_name  TEXT,
    -- pending, accepted, declined or cancelled; a pending request past expires_at is expired
    state                   TEXT NOT NULL,
    created_at              INTEGER NOT NULL,
    expires_at              INTEGER NOT NULL,
    decided_at              INTEGER
  );
  CREATE INDEX friend_requests_issuer ON friend_requests(issuer_person_id, state);
  CREATE INDEX friend_requests_requester ON friend_requests(requester_person_id);

  CREATE TABLE friendships (
    id         TEXT PRIMARY KEY,
    -- person_a issued the friend code, person_b sent the request
    person_a   TEXT NOT NULL,
    person_b   TEXT NOT NULL,
    -- the names the persons chose for themselves in the code and the request
    name_a     TEXT,
    name_b     TEXT,
    state      TEXT NOT NULL,
    -- removed or identity_expired, set when the friendship ended
    ended_reason TEXT,
    created_at INTEGER NOT NULL,
    ended_at   INTEGER
  );
  CREATE INDEX friendships_a ON friendships(person_a);
  CREATE INDEX friendships_b ON friendships(person_b);
  `,
  // Grants and per-friend readers (docs/link-less-sharing.md 6 and 9.6): the key revision of
  // a share, sealed grants waiting in an inbox and the origin of a reader.
  `
  ALTER TABLE shares ADD COLUMN key_revision INTEGER NOT NULL DEFAULT 1;

  ALTER TABLE readers ADD COLUMN identity_id TEXT REFERENCES identities(id) ON DELETE SET NULL;
  ALTER TABLE readers ADD COLUMN friendship_id TEXT REFERENCES friendships(id) ON DELETE SET NULL;
  ALTER TABLE readers ADD COLUMN key_revision INTEGER NOT NULL DEFAULT 1;
  CREATE INDEX readers_identity ON readers(identity_id);

  CREATE TABLE grants (
    id                    TEXT PRIMARY KEY,
    friendship_id         TEXT NOT NULL REFERENCES friendships(id) ON DELETE CASCADE,
    share_id              TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    recipient_identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    sender_identity_id    TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    key_revision          INTEGER NOT NULL,
    -- the sealed key (g1....) and the sender signature; both emptied when redeemed
    sealed                TEXT NOT NULL,
    signature             TEXT NOT NULL,
    created_at            INTEGER NOT NULL,
    expires_at            INTEGER NOT NULL,
    redeemed_at           INTEGER
  );
  -- a new grant for the same share and device replaces the pending one
  CREATE UNIQUE INDEX grants_pending ON grants(share_id, recipient_identity_id)
    WHERE redeemed_at IS NULL;
  CREATE INDEX grants_recipient ON grants(recipient_identity_id);
  CREATE INDEX grants_friendship ON grants(friendship_id);
  CREATE INDEX grants_expires ON grants(expires_at);
  `,
  // Revocation (docs/link-less-sharing.md 7.1 and 9.6): a revoked reader keeps only its
  // token hash and the reason, so that its token answers `access_revoked`.
  `
  ALTER TABLE readers ADD COLUMN revoked_at INTEGER;
  ALTER TABLE readers ADD COLUMN revoked_reason TEXT;
  CREATE INDEX readers_revoked ON readers(revoked_at);
  `,
  // Emoji verification (docs/link-less-sharing.md 3.8 and 9.7): the commitment of the issuer,
  // the value of the requester and the value the issuer reveals. Opaque strings for the server;
  // they are deleted together with their code or request.
  `
  ALTER TABLE friend_codes ADD COLUMN sas_commitment TEXT;

  ALTER TABLE friend_requests ADD COLUMN sas_commitment TEXT;
  ALTER TABLE friend_requests ADD COLUMN sas_requester_nonce TEXT;
  ALTER TABLE friend_requests ADD COLUMN sas_issuer_nonce TEXT;
  `,
  // Write permission (issue #53): the friends who may submit write requests for a share.
  // No row means read-only.
  `
  CREATE TABLE share_writers (
    share_id      TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    friendship_id TEXT NOT NULL REFERENCES friendships(id) ON DELETE CASCADE,
    created_at    INTEGER NOT NULL,
    PRIMARY KEY (share_id, friendship_id)
  );
  CREATE INDEX share_writers_friendship ON share_writers(friendship_id);
  `,
  // Write requests (spec section 17): sealed and signed requests of a friend, relayed until the
  // owner has answered, and the sealed answer. Opaque to the server; pending while acked_at is NULL.
  `
  CREATE TABLE write_requests (
    id                 TEXT PRIMARY KEY,
    share_id           TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    request_id         TEXT NOT NULL,
    sender_identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    friendship_id      TEXT NOT NULL REFERENCES friendships(id) ON DELETE CASCADE,
    key_revision       INTEGER NOT NULL,
    payload            TEXT NOT NULL,
    signature          TEXT NOT NULL,
    created_at         INTEGER NOT NULL,
    ack_identity_id    TEXT,
    ack_key_revision   INTEGER,
    ack_payload        TEXT,
    ack_signature      TEXT,
    acked_at           INTEGER,
    UNIQUE (share_id, request_id)
  );
  CREATE INDEX write_requests_sender ON write_requests(sender_identity_id);
  CREATE INDEX write_requests_friendship ON write_requests(friendship_id);
  CREATE INDEX write_requests_created ON write_requests(created_at);
  `,
];
