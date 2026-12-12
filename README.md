# habits-server

Server for sharing habits with friends in [Improvemess Habits](https://github.com/improvemess/habits).

The owner shares single habits; only the owner checks them off. Friends can only read them, unless the owner allows a friend to submit write requests for a habit. The server is small and runs as one instance with SQLite for a private circle. It has no accounts and no e-mail addresses.

- **End-to-end encrypted:** the share key reaches a friend only sealed to the public key of the friend's device. The server stores ciphertext plus the ids, dates and timestamps it needs to sync and clean up.
- **Tokens instead of accounts:** an owner identity (`ownerId` + `ownerSecret`) gets one device token per device, and each friend's device gets a read-only reader token for a shared habit. The server stores every secret and token as a hash only.
- **Several servers:** anyone can run a server, and friends may be on different ones. The app checks a server via `GET /.well-known/improvemess-habits-server` (older app versions use the deprecated alias `/.well-known/uhabits-server`, which is still answered).
- **Cleans up after itself:** a daily job applies configurable retention periods (see below).

The API is documented with OpenAPI 3.1: interactive at `/docs`, raw at `/openapi.json`.

## Flow

1. The app creates the owner (`POST /api/v1/owners`) and registers the device (`POST /api/v1/owners/{ownerId}/devices`), which returns a device token.
2. It creates a share (`POST /api/v1/shares`) and uploads entries (`PUT /api/v1/shares/{shareId}/entries`; last writer wins per day by `updatedAt`).
3. Owner and friend each register an identity and become friends once (friends link or QR code, no secret inside).
4. The app hands the share key to the friend as a **sealed grant** (`POST /api/v1/shares/{shareId}/grants`) that only the friend's device can open.
5. The friend's device fetches its inbox and redeems the grant (`POST /api/v1/inbox/{grantId}/redeem`) for a reader token.
6. It reads incrementally with `GET /api/v1/shares/{shareId}?since=<revision>`.

The friends link, `/friend/<code>#fp=<fingerprint>&v=1`, opens a landing page with no content, only the state of the code. It offers `improvemess-habits://friend?s=…&c=…&fp=…&v=1`. See [section 8 of the spec](docs/link-less-sharing.md#8-friends-link) for all link forms.

### Invite links were removed

Earlier versions could also share a habit with an invite link (`/invite/<code>#k=<share-key>`). Creating and redeeming invites and the landing page are gone; friendships and grants are the only way to share. Reader tokens that came from an invite keep working: the owner sees them in the list of readers (`source: invite`) and can remove them. They cannot receive a new key, so after a [key rotation](docs/link-less-sharing.md#73-key-rotation) such a friend has to connect as a friend and get a grant.

## Link-less sharing

The server stays blind: it never sees a share key. The protocol, threat model, API, error codes and test vectors are specified in [docs/link-less-sharing.md](docs/link-less-sharing.md). Apps detect support with `features: ["friends-v1"]` in the discovery answer, support for the emoji verification with `friends-sas-v1` and support for the write permission with `writes-v1`. Implemented so far (issues #26 to #31, in order):

- **Friends** (#27): a signed-in identity creates a single-use, expiring **friend code** (`POST /api/v1/friend-codes`, no key material inside), the other person resolves it (`GET /api/v1/friend-codes/{code}`, public keys and fingerprint of the issuer), sends a request (`POST /api/v1/friend-codes/{code}/requests`) and the issuer confirms (`POST /api/v1/friend-requests/{requestId}/accept`, or `decline`; the requester may cancel). Nothing happens automatically. Active and ended friendships are listed with `GET /api/v1/friendships`, `GET /api/v1/friendships/{friendshipId}` returns the peer's devices (keys and endorsements) and `DELETE` removes the friend.
- **Emoji verification** (#47): instead of 60 digits, two persons can [compare seven emojis](docs/link-less-sharing.md#38-emoji-verification-short-authentication-string). The server only relays the issuer's commitment (`sasCommitment` of the friend code), the requester's value (`sasNonce` of the request) and the issuer's reveal (`POST /api/v1/friend-requests/{requestId}/reveal`, settable once). It takes no part in the verification and cannot vouch for it; the values are deleted with their code and request. Clients without the feature keep working.
- **Identities** (#26): a device registers its X25519 and Ed25519 public keys (`POST /api/v1/identities`, with a registration proof), logs in with a challenge signature (`POST /api/v1/identities/challenges` and `/sessions`) and receives a 15 minute `it_…` session token. Further devices of a person register with an endorsement; `PUT /api/v1/identities/self/owner` binds a person to an owner (device token) so that it can share.

Every signed message contains the server base URL. **Set `PUBLIC_URL`** (including `BASE_PATH`) on every server that supports friends; if it is empty the server derives the URL from the request, which only works behind a proxy that passes the right host (`TRUST_PROXY`) and logs a warning at startup. The server never logs tokens, codes, grants or keys.

## Write permission

Friends are read-only by default. The owner allows one friend to submit write requests for one habit with `PUT /api/v1/shares/{shareId}/friends/{friendshipId}/write` and takes it back with `DELETE`. Removing the access of the friend, ending the friendship or ending the share removes the permission too. A reader sees it as `permissions` in `GET /api/v1/shares/{shareId}`.

With the permission, a friend's device submits a sealed and signed write request (`POST /api/v1/shares/{shareId}/write-requests`, identity session) and reads the answers with `GET` on the same path. The owner's devices fetch what is open with `GET /api/v1/write-requests?state=pending` and answer with `POST /api/v1/write-requests/{writeRequestId}/ack`. The server only relays ciphertext and checks permission and signatures; the owner's phone decides. See section 17 of the specification.

## Self-hosting

The image is published as `ghcr.io/improvemess/habits-server` (tags: `latest`, `X.Y.Z`, `X.Y`).

```yaml
# docker-compose.yml
services:
  habits-server:
    image: ghcr.io/improvemess/habits-server:latest
    restart: unless-stopped
    ports:
      - "3000:3000"
    environment:
      TRUST_PROXY: "1"
      # PUBLIC_URL: https://habits.example.com
    volumes:
      - ./data:/data
```

Put it behind a reverse proxy that terminates **HTTPS**, because the app only talks to `https` servers. With one proxy in front, set `TRUST_PROXY=1` so that rate limits see the real client IP and friends links use `https`. Back up the `/data` volume: it holds the SQLite database.

To serve the server below a path (e.g. `https://example.com/habits`), set `BASE_PATH=/habits`. Every route then moves below that path, including `/.well-known/improvemess-habits-server`, `/docs` and `/friend/…`. In the app, enter the full base URL `https://example.com/habits`.

## Android App Links

For Android to open a link of your domain (such as a friends link) directly in the app, the domain has to name the app in `/.well-known/assetlinks.json`. Set `ANDROID_APP_LINKS` to one or more `<package>:<fingerprint>` pairs, separated by commas; the fingerprint is the SHA-256 fingerprint of the signing certificate, as `keytool -list -v -keystore <keystore>` prints it (32 colon-separated bytes). Repeat the package for several certificates, for example:

```bash
ANDROID_APP_LINKS="com.improvemess.habits:<release fingerprint>,com.improvemess.habits.debug:<debug fingerprint>"
```

Without the variable the file does not exist. The app also has to declare your host in its manifest; for other hosts the landing page offers the app link instead.

Android only looks at the **root of the domain**. With `BASE_PATH=/habits` the server answers at `/habits/.well-known/assetlinks.json`, so let the reverse proxy rewrite `/.well-known/assetlinks.json` to that path.

## Configuration

All settings are environment variables; see [.env.example](.env.example).

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3000` | HTTP port |
| `BASE_PATH` | *(empty)* | Mount everything under a sub-path, e.g. `/habits` |
| `PUBLIC_URL` | *(empty)* | Public base URL incl. `BASE_PATH` for friends links and signed messages; empty = taken from the request (set it when friends are used) |
| `TRUST_PROXY` | `false` | Express `trust proxy` (`true`, `false`, hop count or subnet list) |
| `DATABASE_PATH` | `./data/habits.db` (`/data/habits.db` in Docker) | SQLite file. A `uhabits.db` from before the rename in the same directory is renamed to `habits.db` on start. |
| `APP_DOWNLOAD_URL` | GitHub releases of Improvemess Habits | Link shown on the friends link landing page |
| `ANDROID_APP_LINKS` | *(empty)* | Android apps for `/.well-known/assetlinks.json`, see [Android App Links](#android-app-links); empty = `404` |
| `MAX_PENDING_WRITE_REQUESTS` | `100` | Unanswered write requests per share |
| `RATE_LIMIT_WRITES` | `60` | Write requests per hour, identity and share |
| `RATE_LIMIT_API` | `600` | Requests per 15 minutes and IP for `/api` |
| `RATE_LIMIT_SECRETS` | `20` | **Failed** attempts per 15 minutes and IP on endpoints that check secrets |
| `RATE_LIMIT_IDENTITIES` | `10` | Registrations of identities per 15 minutes and IP (every request counts) |
| `CHALLENGE_TTL_SECONDS` | `120` | Lifetime of a login challenge |
| `SESSION_TTL_MINUTES` | `15` | Lifetime of an identity session token |
| `MAX_DEVICES_PER_PERSON` | `10` | Active devices (identities) of one person |
| `MAX_FRIEND_CODES_PER_IDENTITY` | `5` | Open (unused, unexpired) friend codes per identity |
| `MAX_PENDING_REQUESTS` | `20` | Pending incoming friend requests per person |
| `MAX_FRIENDS_PER_PERSON` | `200` | Active friendships per person |
| `GRANT_RETENTION_DAYS` | `90` | How long a sealed grant waits in the inbox of a friend's device |
| `IDENTITY_RETENTION_DAYS` | `365` | Days without use after which a device identity expires |
| `RATE_LIMIT_FRIEND_REQUESTS` | `10` | Friend requests per 15 minutes and IP (every request counts) |
| `CLEANUP_INTERVAL_HOURS` | `24` | How often the cleanup job runs (also once at start) |

### Retention

The cleanup job decides by timestamps only, never by content.

| Case | Rule | Variable (days) |
| --- | --- | --- |
| Share ended (or habit deleted) | Content deleted at once; tombstone (id, end date) deleted after **30 days** | `TOMBSTONE_RETENTION_DAYS=30` |
| No heartbeat from any owner device | Status `inactive` after **90 days**, share ended after **12 months** | `SHARE_INACTIVE_AFTER_DAYS=90`, `SHARE_DELETE_AFTER_DAYS=365` |
| Reader token not used | Expires after **6 months** and answers `reader_expired` for another **30 days**, then unknown; the use of the device identity behind a grant reader counts as use | `READER_RETENTION_DAYS=180`, `TOMBSTONE_RETENTION_DAYS=30` |
| Reader token revoked (access removed, friend removed, re-grant) | Answers `access_revoked` for **30 days**, then unknown | `TOMBSTONE_RETENTION_DAYS=30` |
| Device token not used | Deleted after **12 months**; the owner stays while any device is active | `DEVICE_RETENTION_DAYS=365` |
| Owner without devices and shares | Deleted (after a grace day) | — |

Link-less sharing (see the [spec](docs/link-less-sharing.md#11-retention-and-configuration)):

| Case | Rule | Variable |
| --- | --- | --- |
| Login challenge, identity session | Challenge **120 seconds**, session **15 minutes** (an expired session is forgotten one day later) | `CHALLENGE_TTL_SECONDS=120`, `SESSION_TTL_MINUTES=15` |
| Friend code not used | Expires after **24 hours** (the issuer may ask for up to 168 hours), deleted a day later | `FRIEND_CODE_TTL_HOURS=24` |
| Friend request pending | Expires after **7 days**; decided and expired requests stay visible for **30 days** | `FRIEND_REQUEST_TTL_DAYS=7`, `TOMBSTONE_RETENTION_DAYS=30` |
| Ended friendship | Tombstone for **30 days**, so both persons see what happened | `TOMBSTONE_RETENTION_DAYS=30` |
| Grant not redeemed | Expires after **90 days** (long enough for recipients that fetch their inbox rarely), deleted a day later; a redeemed grant keeps only an empty marker for **30 days** | `GRANT_RETENTION_DAYS=90`, `TOMBSTONE_RETENTION_DAYS=30` |
| Write request not answered | Deleted **14 days** after it arrived; also when the permission or access ends and at a key rotation | `WRITE_REQUEST_RETENTION_DAYS=14` |
| Write request answered | Deleted **7 days** after the last answer, or when the share or friendship ends | `WRITE_ACK_RETENTION_DAYS=7` |
| Identity key not used | Expires after **12 months** without a login or an authenticated request. Grants for it are deleted; when it was the last device of its person, the friendships end with `identity_expired` (tombstone for **30 days**) and their readers are revoked at once. The key row is deleted once nothing refers to it | `IDENTITY_RETENTION_DAYS=365` |

A share whose owner disappears becomes a tombstone first, so friends see "ended" for another 30 days before it goes.

## Development

Requires Node 26 or newer (the current LTS; the server uses the built-in `node:sqlite`).

```bash
npm install
cp .env.example .env
npm run dev          # tsx, no build needed
npm test             # build + vitest with coverage
npm run lint         # eslint, prettier, tsc, knip, markdownlint
```

See [CLAUDE.md](CLAUDE.md) for architecture and conventions.
