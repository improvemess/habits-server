# Design spike: automatic key hand-off to a trusted friend (mailbox)

> Historical spike, not implemented. Invite links, which it builds on, have been removed; see
> [link-less-sharing.md](../link-less-sharing.md).

Status: spike, no implementation. **Superseded by [link-less-sharing.md](../link-less-sharing.md)**, which puts the inbox on habits-server. Issue: improvemess/habits-server#22.
Recommendation: **no-go for now**, revisit after the MVP of the remote MCP server (see the end).

## Problem

A share is end-to-end encrypted. The share key only ever travels in the invite link fragment
(`#k=...`). To let a "friend" such as [habits-mcp-server](https://github.com/improvemess/habits-mcp-server)
read a share, the user has to copy the invite link out of the app and paste it into the friend
(`add_share` or its web page). The goal of the spike: let the app hand a share to a friend with
one tap, without habits-server ever learning a key.

What the friend needs per share is exactly what an invite link contains: habits-server base URL,
invite code and share key. The friend then redeems the invite itself and gets its own reader
token. So the payload to hand over is the invite link, not a long-lived secret of the owner.

## Protocol

### Friend card (trust anchor)

The friend publishes a **friend card**, shown to the user once (QR code or copyable text):

```text
habits-friend:v1  { name, pk, mailbox, fp }
```

- `pk`: the friend's X25519 public key (32 bytes, base64url).
- `mailbox`: HTTPS base URL of the mailbox that accepts hand-offs (see "Where does the mailbox live").
- `fp`: first 16 bytes of SHA-256(`pk`), shown as a short fingerprint so a user can compare it.

The app pins the card (stores `pk` next to the friend's name). The public key is **never fetched
from habits-server** and is not looked up by name; it only arrives out of band from the friend.
This is what defeats a server that substitutes keys.

### Sealed box

The app encrypts the invite link to `pk` with an anonymous sealed box. Use HPKE (RFC 9180,
base mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM) or an equivalent hand-rolled
construction on Node/WebCrypto primitives (ephemeral X25519, HKDF over the shared secret and both
public keys, AES-256-GCM). Both avoid a libsodium dependency; the lib already uses AES-GCM.

Plaintext (JSON, padded to a multiple of 256 bytes to hide length differences):

```json
{ "v": 1, "type": "invite", "url": "<invite link incl. #k=...>", "label": "Anna's habits",
  "iat": 1760000000, "exp": 1760086400, "nonce": "<16 random bytes>" }
```

The AEAD associated data binds the ciphertext to the recipient: `"habits-mailbox-v1" || fp || mailboxId`.
A box therefore cannot be replayed into another mailbox.

### Mailbox endpoints

Sketch, assuming the mailbox is hosted on a habits-server style API (paths are illustrative):

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `PUT /mailboxes/{mailboxId}` | proof of possession of the private key | Register or rotate a public key |
| `POST /mailboxes/{mailboxId}/items` | owner device token (app), or a hand-off token (see below) | Drop one sealed box; body is the opaque string `v1.<base64url>` |
| `GET /mailboxes/{mailboxId}/items` | signature by the friend's key | List pending boxes |
| `DELETE /mailboxes/{mailboxId}/items/{itemId}` | signature by the friend's key | Acknowledge after the friend processed the box |

- `mailboxId` = base64url(SHA-256(`pk`)) truncated to 128 bits. No accounts, matching the "no
  user database" principle.
- Friend auth: every request carries a short-lived signature (Ed25519 over method, path, timestamp
  and a server nonce). The signing key is a separate key from the X25519 key and is registered with
  it (`PUT`); it is a first-registration-wins record, rotation must be signed by the old key.
- Sender auth: a mailbox that accepts anonymous posts is a spam vector. Posting requires an
  existing owner device token of the habits-server the mailbox lives on, plus a per-mailbox rate
  limit and a size cap (for example 4 KiB per item, 50 items per mailbox).
- Expiry: every item has a server TTL (default 7 days, like `INVITE_TTL_DAYS`), and the invite
  inside it expires no later than that. The cleanup job removes expired items and unused
  mailboxes (no read for 90 days).

### Rotation and revocation

- Key rotation: the friend generates a new key pair, registers it with a signature by the old key,
  and publishes a new friend card. Apps re-pin after the user confirms the new fingerprint.
  Boxes sealed to the old key are dropped on rotation.
- Revocation of a friend: the user ends the reader token via the existing
  `DELETE /shares/{id}/readers/{readerId}`. Removing a friend card in the app only stops future
  hand-offs; it cannot take back a key that was already handed over (see threat model).

### Replay and expiry

- `exp` in the plaintext plus the server TTL bound the window.
- Invites are single-use at habits-server (`redeemed_at`), so replaying an already redeemed
  invite fails server-side. The friend also remembers recent `nonce` values until `exp`.
- `iat` and `exp` are checked by the friend with a small clock skew allowance.

### Where does the mailbox live

Two options; this matters more than any crypto detail:

1. **On habits-server.** The mailbox sits next to the shares. Problem: a share lives on whatever
   habits-server the *sender* uses, and the friend would have to register a mailbox and poll on
   every server any user might use. This does not scale for a multi-tenant friend.
2. **On the friend.** The friend card's `mailbox` URL points to the friend itself (for habits-mcp-server:
   a `POST /handoff/{mailboxId}` endpoint). The app posts the sealed box straight there.
   habits-server is not involved at all, and no polling is needed.

Option 2 is clearly the better fit for the MCP server and needs no habits-server change. Option 1
only makes sense for a friend that is a polling background process without an inbound HTTP endpoint
(for example a personal agent behind a NAT), which is not a use case today.

### Multi-tenant friend: whose mailbox?

habits-mcp-server holds no user database. A box must only be readable by the user it is for, so the
recipient key should be **per user**, not per server. Derive it from the connect code with HKDF
(`mailboxSk = HKDF(connectCode, "mailbox-v1")`), next to `blobId` and `blobKey`. The user gives
the app a friend card containing the derived public key; the server only holds the private key
while handling a request that carries the user's token, exactly like `blobKey` today. Boxes dropped
into `POST /handoff/{mailboxId}` stay as ciphertext until the user next connects with their tokens.
That keeps the "operator cannot read without the user's token" property for stored data.

## Threat model

| Actor | What it learns or can do | Mitigation |
| --- | --- | --- |
| habits-server (option 1 only) | Which owner posted to which mailbox, when, how big (padded), friend public key hash | Padding, TTL; the content is opaque. It never sees the key or invite plaintext |
| Network observer | Same metadata, as TLS only hides the content | Accept; the app already talks to habits-server |
| Malicious/compromised habits-server | Could drop, delay or reorder boxes; could try to swap the friend's public key | Pin `pk` from the out-of-band card, bind AAD to `fp` and `mailboxId`. A swap needs the user to accept a new fingerprint |
| Malicious friend | Reads everything in the share, forever, also after revocation of the token (it keeps the key) | Inherent to sharing a key with anyone. Show this in the app UI. Revocation only stops new data |
| Impersonated friend card (phishing) | The user pins an attacker's key and hands over shares | Show fingerprint and name, send the card only via the friend's own HTTPS page. Same weakness as pasting a link into a wrong site today |
| Anonymous spammer | Fills the mailbox | Sender auth, size and count caps, TTL |
| Stolen mailbox ciphertext | Nothing without the private key (and, for multi-tenant, the user's token) | Sealed box, per-user key |
| Compromised app device | Can hand shares to any friend already pinned | Same as today: the app holds the keys |

Honest limits: forward secrecy is only per box (ephemeral sender key) and not against a later leak
of the friend's long-term key, since old boxes can be decrypted if still stored. Delete on ack and
keep TTLs short. The mailbox does not change what a friend can see; it only removes copy-paste.

## Required changes per repository

- **habits-server** (option 1 only): migration for `mailboxes` and `mailbox_items`, a
  `MailboxService`, four routes with `operation()` entries in the OpenAPI spec, signature
  verification middleware, cleanup job, config (`MAILBOX_TTL_DAYS`, caps), tests. Option 2: nothing.
- **lib-habits-share**: `crypto` additions: `sealBox`/`openBox`, friend card encode/parse and
  fingerprint, signing helpers, a `FriendCard` type, tests with fixed vectors. Needs a decision on
  HPKE (a small dependency) versus the hand-rolled construction, plus a protocol version prefix.
- **Habits app (Android)**: "Friends" settings screen (add by QR or paste, show fingerprint,
  remove), a "Share with friend" action next to the existing invite link, creating an invite
  and posting the sealed box, error handling and retry, UI text that states a friend sees
  everything. Needs the lib above on the Kotlin side or a Kotlin port (check how the app consumes
  the lib today).
- **habits-mcp-server**: derive the per-user mailbox key from the connect code, a friend card page
  on the web UI, the `POST /handoff/{mailboxId}` endpoint with caps, processing of pending boxes
  on the user's next authenticated request (decrypt, redeem, store into the blob, following the
  existing "decrypt blob, then redeem, then write" order), and an operator-readable-by-design note
  in the docs. It must never log boxes, links or keys.
- **habits-share-server**: nothing; it stays a single-tenant reader without a mailbox.

## Alternatives considered

- **Keep copy-paste** (today). Zero code, universal (works with any friend, any channel). Costs a
  few taps on the same phone and is error-prone only for long links.
- **Deep link / share sheet.** The app opens `https://friend.example/add#invite=...` in the
  browser. The key stays in the fragment (never sent to a server), the friend's web page reads it
  and does the add. No new protocol, no mailbox, no public key, and it needs only an app button
  and a friend-side page that already exists (the web add-share page). This delivers about 80 % of
  the value for about 10 % of the effort, with the same trust as today.
- **Friend polls a server-side list of shares.** Would need the key on habits-server, which breaks
  blindness. Rejected.
- **Per-share key wrapped by a user master key** (friend holds the master key). Wider blast radius
  if the friend is compromised, because it unlocks all current and future shares. Rejected.
- **Out-of-band QR between two devices.** Fine for a local agent, useless for a hosted friend.

## Effort estimate

Ideal-days for one developer, including tests and docs, with option 2:

- lib-habits-share crypto and card format: 2 to 3
- habits-mcp-server (key derivation, endpoint, processing, UI): 3 to 4
- Android app (friends screen, share action, QR, retries): 4 to 5
- review, protocol vectors, security pass: 1 to 2

Total about 10 to 14 days across three repos. Option 1 adds roughly 3 to 4 days in habits-server.
The deep-link alternative is about 1 to 2 days (one app button, one friend page tweak).

## Recommendation: no-go for now, low priority

- The only benefit is skipping a paste. The deep-link alternative removes most of that friction
  with no new crypto and no new attack surface, so do that first if the friction hurts.
- The mailbox adds a long-lived key pair, rotation, a pinning UI and an inbound endpoint on a
  public server, which is a real new security surface for a small ergonomic win.
- It is only justified if friends become non-browser agents or the same user adds many shares
  often. Neither is known before the MVP is used.

Revisit after the MVP ships and real usage shows how people add shares. If the decision becomes
go: implement option 2 (mailbox on the friend, per-user derived key), start with the lib-habits-share
vectors, and ship the app change last.
