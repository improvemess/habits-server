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
];
