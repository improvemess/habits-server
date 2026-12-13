# Link-less sharing with sealed key grants

Status: **specification; implementation in progress (see section 16).** Issue:
[habits-server#25](https://github.com/improvemess/habits-server/issues/25), friends link:
[#30](https://github.com/improvemess/habits-server/issues/30). Implementation issues that build
against this document: [#26](https://github.com/improvemess/habits-server/issues/26) (identities),
[#27](https://github.com/improvemess/habits-server/issues/27) (friendships),
[#28](https://github.com/improvemess/habits-server/issues/28) (grants and inbox),
[#29](https://github.com/improvemess/habits-server/issues/29) (revocation and rotation),
[#31](https://github.com/improvemess/habits-server/issues/31) (expiry), emoji verification:
[#46](https://github.com/improvemess/habits-server/issues/46) (specification) and
[#47](https://github.com/improvemess/habits-server/issues/47) (server), write requests (section 17):
[#52](https://github.com/improvemess/habits-server/issues/52) (specification),
[#53](https://github.com/improvemess/habits-server/issues/53) and
[#54](https://github.com/improvemess/habits-server/issues/54) (server), plus the epic
[habits#36](https://github.com/improvemess/habits/issues/36), the library issues
[lib-habits-share#20 to #24](https://github.com/improvemess/lib-habits-share/issues) and the MCP
side, [mcp-as-friend.md](https://github.com/improvemess/habits-connect/blob/main/docs/mcp-as-friend.md).

It supersedes the spike [key-mailbox.md](design/key-mailbox.md) (a mailbox hosted by the friend);
this design puts the inbox on habits-server instead, which works for every kind of friend.

## 1. Goals and non-negotiables

The sharer picks a **friend** and the app uploads the share key **sealed to the friend's public
key** (a *grant*). The friend's device fetches it from its inbox. This is the **only** way to share:
the earlier invite links, which carried the share key in the fragment of one link per habit, have
been removed (section 14).

- **End-to-end encryption stays intact.** habits-server never sees a share key, a private key or any
  plaintext. A grant is ciphertext that only the recipient device can open.
- **habits-server stays blind.** Everything it stores is public keys, ciphertext, opaque ids and
  timestamps. Section 12 lists exactly which metadata it learns.
- **No second path.** There is no invite or other bearer link that gives access to a share.
- **Read-only by default.** A grant gives read access only, a friend gets one reader token per share
  and device, and reader tokens stay read-only. The owner may additionally allow a friend to **ask**
  for entries in one share (section 17): signed, end-to-end encrypted write requests which the owner's
  device checks and applies.

### Terms

| Term | Meaning |
| --- | --- |
| Identity | One device key pair set: an X25519 key (key agreement) and an Ed25519 key (signatures), registered together on one habits-server. The private keys never leave the device. |
| Person | A user as seen by friends: a root identity plus the devices it endorsed (section 4.4). Friendships are between persons. |
| Friend code | A single-use, expiring code that lets one identity ask a person for friendship. Contains no key material. |
| Friends link | A link or QR code that carries a friend code, the server and the issuer's fingerprint (section 8). |
| Grant | The share key of one share and key revision, sealed to one recipient device identity. |
| Inbox | The grants waiting for one identity. |
| Key revision | A positive integer that counts the share keys of a share (1, 2, ...). Bumped on rotation. |
| Fingerprint | The human-comparable digest of an identity's two public keys (section 3.2). |

## 2. Overview

```text
 Alice (sharer)                    habits-server                      Bob (recipient)
 ------------------------------------------------------------------------------------
 register identity ---------------> stores public keys <-------------- register identity
 create friend code --------------> stores code (hashed)
 friends link (code, fp) ---- chat / QR / app link -------------------> opens link
                                                  <---- resolve code -- compares fp with link
                                                  <---- friend request - (pins Alice's keys)
 confirms request (compares Bob's fp)
 pins Bob's keys ----------------> friendship active
 share habit with Bob:
   seal share key to each of Bob's devices, sign the grant
   POST grants --------------------> stores ciphertext (inbox of Bob's devices)
                                                  <---- GET inbox ------ later, any time
                                                        verify signature, unseal
                                                  <---- redeem --------- gets reader token
                                                  <---- read share ----- decrypts with share key
```

The server is a relay and a bulletin board for public keys. Trust in a friend's key comes from the
two humans comparing seven emojis (section 3.8) or the fingerprints, and from pinning (TOFU), never
from the server.

## 3. Cryptography

All primitives are available in Node's `crypto` and in Android's platform and Tink/BouncyCastle
without a new dependency: X25519 (RFC 7748), Ed25519 (RFC 8032), HKDF-SHA256 (RFC 5869),
AES-256-GCM, SHA-256.

### 3.1 Encodings and naming

- Public keys are the **raw 32-byte** values (X25519: RFC 7748 u-coordinate; Ed25519: RFC 8032
  public key), encoded as base64url without padding (43 characters) wherever they appear in JSON.
- Signatures are the raw 64-byte Ed25519 signature, base64url without padding (86 characters).
- Every context string starts with `improvemess-habits-share:v1`, the prefix that
  `ShareContextService` in lib-habits-share already uses for `meta` and `entry` AAD
  (`improvemess-habits-share:v1:meta:{shareId}`, `improvemess-habits-share:v1:entry:{shareId}:{date}`).
  The new contexts only add new labels after the prefix: `fingerprint`, `register`, `auth`,
  `endorse`, `grant`, `grant-sig`, `sas-commit`, `sas`, `write`, `write-sig`, `write-ack`,
  `write-ack-sig`. The legacy pre-rename prefix is **not** used for anything new.
- A new `ShareContextService.grantAad(shareId, keyRevision, recipientFingerprint)` returns the grant
  AAD; the other labels are built by the identity helpers in the new `friend-grant` domain
  (lib-habits-share#20 and #21).
- `{serverBaseUrl}` in signed messages is the habits-server base URL **including its base path,
  without trailing slash**, scheme and host in lowercase, default ports omitted, for example
  `https://habits.example.com/habits`. The server uses `PUBLIC_URL` when it is set. Operators who
  enable friends **must set `PUBLIC_URL`** (or a reverse proxy that passes the right host and
  `TRUST_PROXY`), otherwise the server cannot verify signatures bound to its own URL.

### 3.2 Fingerprint (safety number)

For an identity with raw public keys `X` (X25519) and `E` (Ed25519):

```text
enc    = UTF8("improvemess-habits-share:v1:fingerprint") || 0x00 || X || E
digest = SHA-256(enc || 0x00) || SHA-256(enc || 0x01)            (64 bytes)
group_i = decimal( uint40_bigendian(digest[5i .. 5i+5)) mod 100000 ), zero-padded to 5 digits,
          for i = 0 .. 11
canonical = group_0 || group_1 || ... || group_11                 (60 digits, no separators)
display   = the 12 groups separated by one space                  (6 groups per line, 2 lines)
```

- It covers **both** public keys in a fixed order, so swapping either key changes it.
- 12 groups of 5 digits carry about 199 bits, far more than needed for second-preimage resistance;
  it is long enough to resist grinding, short enough to read aloud or compare on two screens.
  The reduction `mod 100000` of a 40-bit value has a bias below one part in ten million.
- The canonical form (60 digits) is what goes into AADs, signed messages, the `fp` link parameter and
  the API. Apps display the spaced form. Comparison ignores whitespace and dashes the user typed.
- The two-block `digest` is used because one SHA-256 output has only 32 of the 60 bytes needed.
- The same keys on different servers have the same fingerprint (the fingerprint is not server-bound).

The fingerprint is the value in links (`fp`), pins, AADs and signed messages. For the comparison
between two humans, apps show the emojis of section 3.8 and keep the 60 digits available under
"Details" and as the fallback. **Never map the fingerprint itself to a short code:** it is static, so
an attacker could generate keys offline until a short form of it matches.

The fingerprint of a **person** is the fingerprint of its root identity. Test vectors:
[link-less-sharing-vectors.json](link-less-sharing-vectors.json), `fingerprint.cases`.

### 3.3 Grant (sealed share key)

A grant seals the 32-byte share key to one recipient device's X25519 public key `R`:

1. Generate a fresh ephemeral X25519 key pair `(e, E)` **per grant**.
2. `shared = X25519(e, R)`. The recipient rejects a grant whose shared secret is all zeros
   (RFC 7748 section 6.1).
3. `wrapKey = HKDF-SHA256(ikm = shared, salt = E || R, info = UTF8("improvemess-habits-share:v1:grant:key"), L = 32)`.
   `E || R` is 64 bytes (ephemeral public key, then recipient public key).
4. `nonce` = 12 random bytes.
5. `ciphertext || tag = AES-256-GCM(key = wrapKey, nonce, aad, plaintext = shareKey)`, 32 + 16 bytes.
6. Wire format: `g1.` + base64url(`E` (32) || `nonce` (12) || `ciphertext` (32) || `tag` (16)), without
   padding, 92 bytes, 126 characters in total. Parsers reject every other length and every other
   prefix. It is the sibling of the `v1.` payloads (`v1.` + base64url(nonce || ciphertext || tag)).

**AAD** (the grant is bound to one share, one key revision and one recipient device):

```text
improvemess-habits-share:v1:grant:{shareId}:{keyRevision}:{recipientFingerprint}
```

- `shareId` is the lowercase UUID, `keyRevision` the decimal integer, `recipientFingerprint` the
  canonical 60-digit fingerprint of the **recipient device identity**.
- **Deviation from the proposed AAD:** `{keyRevision}` is added. A rotated key (section 7.3) must not
  be replaceable by an older grant of the same share, and the server must not be able to relabel a
  grant with another revision. The plaintext stays the bare 32-byte key, so there is no framing to
  parse before authentication.

Opening: parse, derive the same `wrapKey` from the recipient's X25519 private key and `E`, and
decrypt with the AAD built from the **inbox item's** `shareId` and `keyRevision` and the recipient's
**own** fingerprint. Any failure (wrong device, wrong share, wrong revision, tampering) is the same
error and discloses nothing.

Forward secrecy is per grant (ephemeral sender key) but not against a later leak of the recipient's
long-term X25519 key, which can open every grant that is still stored. Redeemed grants are deleted
at once and unredeemed ones after 90 days; that is the mitigation.

### 3.4 Sender signature on a grant

A sealed box is anonymous: anybody, including a malicious server, can seal a key of their choice to a
public key. So **every grant carries a detached Ed25519 signature of the sharer's device identity**,
verified by the recipient against the pinned keys of the friend (section 5.5):

```text
message = "improvemess-habits-share:v1:grant-sig" LF {serverBaseUrl} LF {shareId} LF {keyRevision}
          LF {senderFingerprint} LF {recipientFingerprint} LF {grant}
```

`LF` is a single `0x0A`, `{grant}` the complete `g1.` string, `{senderFingerprint}` the canonical
fingerprint of the signing device. A recipient **must not** unseal or redeem a grant whose signature
or sender it cannot verify. Without this, a server could inject a grant with a key it knows and then
serve forged habits.

### 3.5 Challenge signature (authentication of an identity)

An identity proves possession of its Ed25519 key in two steps (API in section 9.1):

1. The server issues a **challenge** `{ challengeId, nonce }`: `challengeId` a UUID v4, `nonce` 32
   random bytes (base64url, 43 characters), valid for `CHALLENGE_TTL_SECONDS` (120), **single use**.
2. The client signs and sends the signature. The exact message (UTF-8, `LF` = `0x0A`, no trailing
   newline):

   ```text
   improvemess-habits-share:v1:auth LF {serverBaseUrl} LF {identityId} LF {challengeId} LF {nonce}
   ```

The server verifies with the identity's registered Ed25519 key, **deletes the challenge on the first
verification attempt, successful or not**, and answers with a **session token** (`it_` prefix,
256-bit random, stored as SHA-256 hash only, `SESSION_TTL_MINUTES`, default 15). The session token
is used as a bearer token on identity endpoints, like a device token on owner endpoints.

**Replay protection:** the nonce is random and server-chosen, the challenge is single use and short
lived, and the message contains the server URL and the identity id, so a signature cannot be replayed
against another server, another identity or a later challenge. A network observer learns a spent
challenge and a signature, which are useless. A malicious server cannot use a signature obtained from a
client on a different server, because the URL differs. A client signs only a challenge it just
requested for the server it talks to.

**Registration proof** (also an Ed25519 signature, over the new public keys; it proves the
registrant holds the Ed25519 private key):

```text
improvemess-habits-share:v1:register LF {serverBaseUrl} LF {x25519PublicKey} LF {ed25519PublicKey}
```

Both keys are in base64url exactly as sent. The X25519 key is bound by the fingerprint, which friends
compare, so a registered pair with somebody else's X25519 key would merely show a different
fingerprint and could not open anything.

### 3.6 Device endorsement (multi-device)

A second device of the same person is accepted by friends only if an already known device **endorses**
it: the endorser's Ed25519 key signs

```text
improvemess-habits-share:v1:endorse LF {serverBaseUrl} LF {endorserFingerprint} LF {endorsedFingerprint}
```

Friends verify the chain **on the client** from the pinned root keys. The server only relays
endorsements and can neither forge nor drop one silently without friends noticing missing devices.

### 3.7 Test vectors

[link-less-sharing-vectors.json](link-less-sharing-vectors.json) contains fixed, **test-only** keys
and nonces and the expected values for fingerprints, a grant seal (every intermediate value) and
unseal, six negative grant cases, the sender signature, a challenge signature (including a replay on
another server), a registration proof, an endorsement, the three friends link forms and the emoji
verification (`sas`: commitment, digest, indices, negative cases, bit extraction, links with `sas=1`
and the emoji table), and write requests and acknowledgements with their negative cases
(`writeRequest`, `writeAck`, section 17). It is
generated by `scripts/generate-link-less-vectors.mjs` using only Node `crypto`. The test
`src/link-less-sharing-vectors.test.ts` recomputes everything independently from the JSON in CI.
Implementations in the app (Kotlin) and lib-habits-share **must pass these vectors** before release.

Excerpt (all values test-only):

```text
fingerprint (sharer)  15858 57809 51736 17315 71900 13803 37019 81759 44679 86322 68051 95473
grant AAD             improvemess-habits-share:v1:grant:9f8e7d6c-5b4a-4f3e-a2d1-c0b9a8f7e6d5:2:084723888308934708575006657291598409693060654272711481412300
grant                 g1.DBSR8PrafMc6wFK1hpLcdwGO514sEsKpFGLgnZ1NOGKxI7rUmyqiUkd8UceJXWhPrG47GQ-Vo1W3rzoh5rpF6iAEUtmQqppMYbQ36YNJAzk-rmajers6EEqVzrw
```

### 3.8 Emoji verification (short authentication string)

Two persons verify each other by comparing **seven emojis** instead of 60 digits. This is possible
with so few symbols only because both sides contribute a random value and the issuer **commits** to
its value before it sees the other one. An attacker in the middle, the server included, then has one
guess per attempt and cannot search offline.

Roles: the **issuer** created the friend code, the **requester** sent the friend request with it.
`rI` and `rR` are their values: 32 random bytes each, encoded as base64url without padding
(43 characters). The encoded string is what is hashed; receivers reject any other shape.

#### Messages

| Step | Who | Sends | Where |
| --- | --- | --- | --- |
| 1 | issuer | commitment `c` to `rI` and its own keys | `sasCommitment` of `POST /friend-codes`; the server returns it with the resolved code |
| 2 | requester | `rR` | `sasNonce` of `POST /friend-codes/{code}/requests` |
| 3 | issuer | `rI` (the **reveal**), only after it has `rR` | `POST /friend-requests/{requestId}/reveal` |
| 4 | both | nothing: each computes the emojis itself and asks its user | |

```text
c      = base64url( SHA-256( "improvemess-habits-share:v1:sas-commit" LF {serverBaseUrl} LF
                             {issuerFingerprint} LF {rI} ) )
digest = SHA-256( "improvemess-habits-share:v1:sas" LF {serverBaseUrl} LF {code} LF
                  {issuerFingerprint} LF {requesterFingerprint} LF {rI} LF {rR} )
emoji_i = table[ bits [6i, 6i+6) of digest ], for i = 0 .. 6
```

- Strings are UTF-8, `LF` is `0x0A`, no trailing newline. `{serverBaseUrl}` is the normalized URL
  of section 3.1, `{code}` the friend code exactly as in the link.
- The fingerprints are the canonical 60 digits of the identity that **created the code** and the
  identity that **sent the request**, each **computed by the client** from the public keys it uses
  (never the server's `fingerprint` field). So the emojis cover both X25519 and both Ed25519 keys, and
  these are the keys that are pinned.
- Bits are read from the start of the digest, most significant bit first: the first 6 bytes as a
  48-bit big-endian integer, `index_i = (value >> (42 - 6i)) & 63`. Seven indices are 42 bits, without
  modulo bias.
- Test vectors: [link-less-sharing-vectors.json](link-less-sharing-vectors.json), `sas`.

#### Client rules (security relevant)

The server enforces some of these too, but a client must **never rely on the server** for them.

Issuer:

1. A **new `rI` for every friend code**, never reused. Store `{server, code, own fingerprint, rI, c}`
   durably before showing the code. Keep it at least until the code expired and any request made with
   it expired or was decided (with the default lifetimes: 24 h plus 7 days).
2. Add `sas=1` to the friends link **only if the create response echoed the same `sasCommitment`**
   (an older server silently drops the field).
3. A request belongs to the stored entry whose `c` equals `sas.commitment`. **Before** sending the
   reveal, store atomically and durably `c -> (requester fingerprint, rR)`. This lock is set **once**.
   A later view with the same `c` and another fingerprint or `rR` is `sas_conflict`: show no emojis,
   warn, and do not offer to accept. Sending the reveal again for the locked pair is fine. A client
   with concurrent sessions (web pages) needs a compare-and-set; if the lock cannot be stored, do not
   reveal. Without this lock a server could learn `rI` with one value and then grind another `rR`.
4. Reject a request whose requester fingerprint is one of the own ones (reflection).
5. Reveal as soon as the request is seen and before offering the answer. Revealing is not a trust
   decision. Then show the emojis.

Requester:

1. Resolve the code, check the link `fp` (section 5.2), then draw `rR`. Store
   `{server, code, issuer keys, c, rR}` durably, then send the request.
2. **A new `rR` every time `c` is read again.** Only the byte-identical request may be repeated with
   the same `rR` (a network retry). A reused `rR` lets a server answer with a second commitment that
   it computed after seeing `rR`.
3. The response must echo `sas.commitment == c` and `sas.requesterNonce == rR`, and the issuer keys
   must be the resolved ones. Otherwise cancel the request (`sas_downgraded`).
4. When `sas.issuerNonce` appears in the outgoing request, recompute `c` from the **stored** issuer
   fingerprint and the revealed value. A mismatch is `sas_commitment_mismatch`: cancel the request or
   remove the friendship, drop the pin and warn. Only a matching reveal leads to emojis.
5. Look for the reveal in pending **and accepted** requests. The server deletes decided requests after
   `TOMBSTONE_RETENTION_DAYS`, so store the seven indices with the pin once computed; the comparison
   can then happen at any later time.

Both sides **pin exactly the keys that went into the digest**, and "verified" refers to those keys
only. If the answer of `accept`, a later request list or the friendship shows other keys for that
identity, pin nothing new and treat it as `peer_key_changed` (section 5.5). Clients therefore create
codes and requests with the root device (section 16).

The stored values are bound to the device identity like its private keys: they are **not part of an
export or backup**.

#### Sequence

```text
 issuer                                habits-server                               requester
 -------------------------------------------------------------------------------------------
 draw rI, c
 POST friend-codes {c} --------------> stores c
 show link (code, fp, sas=1) ------------------------- QR code / chat ------------------> open
                                       <---------------------------- resolve: keys, c --- check fp
                                                                                         draw rR
                                       <------------------------------ request {rR} ----
 (possibly much later)
 list requests: keys, c, rR <---------
 lock (requester, rR), reveal {rI} --> stores rI
 SHOW EMOJIS                           list requests: rI ----------------------------->  c == commit(rI)?
                                                                                         SHOW EMOJIS
 "They match" / "They don't match"                                                       same question
```

Both persons need not be online at the same time. The reveal waits for the issuer to open the app
(or page), the requester sees the emojis at its next refresh after that. While both screens are open
(one shows the code, the other scans it), clients poll the request list every few seconds.

**Connected service (MCP or HTTP API).** It can only act during a request of its user and is always the issuer.
It draws `rI` when its `/friend` page creates the code and keeps `rI` and the lock in the vault. The
next time the user loads the page with a pending request, it locks, reveals and shows the emojis;
the user refreshes the phone, compares and answers on the page. Nothing needs a background task.

#### Before and after the comparison

| State | Issuer | Requester |
| --- | --- | --- |
| Request sent, no reveal yet | shows the request and the chosen display name; reveals, then shows emojis | "waiting for your friend"; no emojis |
| Emojis available | **They match**: accept and mark verified. **They don't match**: decline. A secondary "compare later" accepts and leaves the friend **unverified** | **They match**: mark verified. **They don't match**: cancel or remove. Not answering leaves the friend unverified |
| Unverified friend | marked as such everywhere; the comparison (emojis or digits) can be done at any time; before sharing a habit, warn and ask for explicit confirmation | marked as such; shared habits can be received |

- "Verified" is **local state of one device**: each side marks the other only on the answer of its
  own user. It is never derived from the link, from the server or from the other side's answer.
- The question is "Does your friend see exactly these seven, in this order?" The answer is only
  meaningful if the two persons compare **over a channel they trust**: in person or in a call where
  they know each other's voice. Tell the user so.
- **They don't match:** end it (decline, cancel or remove the friendship, delete the pin and the
  stored values), and explain that the connection may be intercepted or that the other phone is not
  the friend's. A habit already shared with that friend needs a key rotation (section 7.3). After a
  second mismatch or aborted attempt with the same person, advise to meet in person.
- Every new attempt needs a new friend code.

#### Fallback to the 60 digits, and downgrade

Comparing the 60 digits of both fingerprints stays valid and stays under "Details". It is **as secure**
as the emojis, just more tedious, so a fallback never weakens a comparison that is made. It must not
happen silently, and a server must not be able to make a skipped comparison look like a done one.

| Situation | Client behaviour |
| --- | --- |
| Link has `sas=1`, the resolved code has no `sasCommitment` | Requester: **do not send the request** (`sas_downgraded`) |
| No `sasCommitment`, no `sas=1` (older issuer or server, or code typed by hand on an older one) | Requester: digits, with the reason ("the emoji check is not available") |
| Code has `sasCommitment` | Requester: emoji mode, whether the link says `sas=1` or not |
| Request response lacks the echo, or echoes other values | Requester: cancel the request (`sas_downgraded`) |
| Friendship accepted, but no reveal | Requester: stays unverified, "the emoji check did not happen", digits offered |
| Create response without echo, or `friends-sas-v1` missing in discovery | Issuer: digits, no `sas=1`. If this server offered the feature before, warn |
| Request without `sas`, without `requesterNonce`, or with a commitment this device did not create (older requester, other device of the issuer, or tampering) | Issuer: digits, with the notice "the other side did not take part in the emoji check. If it shows emojis, do not accept" |

The result: if the server strips anything, at least one side says that the emoji check is not
available, and the worst it achieves is the digit comparison. Emojis on one screen and digits on the
other cannot be "compared", and both apps say that this is a reason not to accept blindly.
Verification status is never granted by a fallback without the user's answer.

#### Emoji table

64 entries. **Index, order, id and emoji are part of the protocol** and never change; a new table
needs a new label and feature flag. The selection is the SAS emoji table of the
[Matrix specification](https://spec.matrix.org/latest/client-server-api/#sas-method-emoji)
(Apache 2.0), chosen to be distinct across platforms; its published translations can be reused,
keyed by index. The same table is in the vectors file (`sas.emojiTable`).

- Show all seven, in order, large, each with its **name in the user's language** below it (two rows:
  four and three). Do not truncate or scroll one of them out of view.
- Translations are keyed by `id` (string resources such as `sas_emoji_dog`).
- Screen readers announce the position and the **name** ("1 of 7: dog"), not the platform's
  description of the glyph. The glyph itself is hidden from accessibility.
- Platforms draw emojis differently; the name makes the comparison unambiguous.

| # | Emoji | Id | English name |
| --- | --- | --- | --- |
| 0 | 🐶 | `dog` | Dog |
| 1 | 🐱 | `cat` | Cat |
| 2 | 🦁 | `lion` | Lion |
| 3 | 🐎 | `horse` | Horse |
| 4 | 🦄 | `unicorn` | Unicorn |
| 5 | 🐷 | `pig` | Pig |
| 6 | 🐘 | `elephant` | Elephant |
| 7 | 🐰 | `rabbit` | Rabbit |
| 8 | 🐼 | `panda` | Panda |
| 9 | 🐓 | `rooster` | Rooster |
| 10 | 🐧 | `penguin` | Penguin |
| 11 | 🐢 | `turtle` | Turtle |
| 12 | 🐟 | `fish` | Fish |
| 13 | 🐙 | `octopus` | Octopus |
| 14 | 🦋 | `butterfly` | Butterfly |
| 15 | 🌷 | `flower` | Flower |
| 16 | 🌳 | `tree` | Tree |
| 17 | 🌵 | `cactus` | Cactus |
| 18 | 🍄 | `mushroom` | Mushroom |
| 19 | 🌏 | `globe` | Globe |
| 20 | 🌙 | `moon` | Moon |
| 21 | ☁️ | `cloud` | Cloud |
| 22 | 🔥 | `fire` | Fire |
| 23 | 🍌 | `banana` | Banana |
| 24 | 🍎 | `apple` | Apple |
| 25 | 🍓 | `strawberry` | Strawberry |
| 26 | 🌽 | `corn` | Corn |
| 27 | 🍕 | `pizza` | Pizza |
| 28 | 🎂 | `cake` | Cake |
| 29 | ❤️ | `heart` | Heart |
| 30 | 😀 | `smiley` | Smiley |
| 31 | 🤖 | `robot` | Robot |
| 32 | 🎩 | `hat` | Hat |
| 33 | 👓 | `glasses` | Glasses |
| 34 | 🔧 | `spanner` | Spanner |
| 35 | 🎅 | `santa` | Santa |
| 36 | 👍 | `thumbs_up` | Thumbs Up |
| 37 | ☂️ | `umbrella` | Umbrella |
| 38 | ⌛ | `hourglass` | Hourglass |
| 39 | ⏰ | `clock` | Clock |
| 40 | 🎁 | `gift` | Gift |
| 41 | 💡 | `light_bulb` | Light Bulb |
| 42 | 📕 | `book` | Book |
| 43 | ✏️ | `pencil` | Pencil |
| 44 | 📎 | `paperclip` | Paperclip |
| 45 | ✂️ | `scissors` | Scissors |
| 46 | 🔒 | `lock` | Lock |
| 47 | 🔑 | `key` | Key |
| 48 | 🔨 | `hammer` | Hammer |
| 49 | ☎️ | `telephone` | Telephone |
| 50 | 🏁 | `flag` | Flag |
| 51 | 🚂 | `train` | Train |
| 52 | 🚲 | `bicycle` | Bicycle |
| 53 | ✈️ | `aeroplane` | Aeroplane |
| 54 | 🚀 | `rocket` | Rocket |
| 55 | 🏆 | `trophy` | Trophy |
| 56 | ⚽ | `ball` | Ball |
| 57 | 🎸 | `guitar` | Guitar |
| 58 | 🎺 | `trumpet` | Trumpet |
| 59 | 🔔 | `bell` | Bell |
| 60 | ⚓ | `anchor` | Anchor |
| 61 | 🎧 | `headphones` | Headphones |
| 62 | 📁 | `folder` | Folder |
| 63 | 📌 | `pin` | Pin |

## 4. Identities

### 4.1 Registration

A client generates the two key pairs on the device (Android Keystore where possible; the private keys
are never exported or sent), signs the registration proof (section 3.5) and registers. The server

- checks both keys have 32 bytes, the proof verifies, and neither key pair is registered yet
  (`identity_exists`);
- assigns `identityId` (UUID v4) and computes the fingerprint (the client **must recompute it** and
  ignore the server's value);
- optionally binds the identity to an **owner** (section 4.3);
- creates a new person with this identity as its root, unless an endorsement is given (section 4.4).

One key pair may be registered on several servers (it then has the same fingerprint everywhere).
A client that wants unlinkable identities uses a distinct pair per server; **the MCP server does
this** (section 13). No handle, e-mail address or display name is required; an optional `name`
(at most 40 characters) is a label the owner chooses for the device, shown only to the person's own
devices.

### 4.2 Authentication and sessions

Identity endpoints accept `Authorization: Bearer it_...`. Every successful session creation and
every identity request updates the identity's `lastUsedAt` (the input of the expiry in section 11).
`authenticate(owners, ...kinds)` in `src/middleware/auth.ts` gains the kind `identity`. A reader or
device token on an identity endpoint is `403` like today, an unknown token `401` without code, an
expired session `401` with code `session_expired`.

### 4.3 Binding to an owner

Sharing needs both facts: *this device is Alice's identity* and *Alice owns this share*. The owner
side authenticates with a device token (`dt_`, existing), the friend side with an identity session.
They are joined by an **owner binding**:

- `POST /api/v1/identities` accepts an optional `deviceToken`; if present, the identity is bound to
  that device token's `ownerId` (sets the person's `ownerId`).
- `PUT /api/v1/identities/self/owner` (session auth) binds an existing identity later, for a user who
  only received shares so far and now starts to share. It needs the `deviceToken` in the body, so
  both proofs are present in one request.
- A person has at most one `ownerId`. Endorsed devices inherit it.
- Only friendships of a **bound** person can hold grants **from** that person; a person without owner
  only receives. A recipient needs no owner at all, which is why the MCP server never has one.

### 4.4 Multiple devices of one person

- The first identity registered becomes the **root** of a new person; `personId` is the root's
  `identityId`. The root's keys are what friends pin.
- Further devices register with an `endorsement` `{ endorserIdentityId, signature }` (section 3.6)
  produced by an existing device of the same person after it scanned the new device's public keys
  (QR or pasted code; the pairing UI is phase 2 of the epic, the protocol is fixed here). The server
  verifies the signature and adds the device to the person. At most `MAX_DEVICES_PER_PERSON` (10).
- A device removes another device (or itself) with `DELETE /api/v1/identities/{identityId}`
  authenticated by a session of the same person.
- Friends fetch the device list of a friendship (section 5.4) and only seal to devices whose
  endorsement chain verifies from the pinned root. An unverifiable device is ignored and shown as
  warning.
- A device that gets lost: remove it from another device, or let it expire (section 11). There is no
  recovery of private keys: **no key backup in the MVP.**

### 4.5 Lost private key

If the only device is lost, the identity cannot be used again. There is no backup and no server-side
recovery. The user registers a **new identity** and re-connects with friends (new friends link).
Grants and friendships of the old identity expire server-side (section 11); the **sharer shares
again** (re-grant). The new key of the same friend arrives as a *new* friend request; the app warns
when its display name matches an existing friend with a different key (section 5.5) and recommends
removing the old entry. This is deliberate: no mechanism transfers trust to a new key without the humans
re-verifying.

## 5. Friendships

### 5.1 Friend code

A signed-in identity creates a friend code (`POST /api/v1/friend-codes`):

- 128-bit random, base64url (22 characters), stored as SHA-256 hash only.
- **Single use** (consumed when a request is created, whatever the outcome) and **expiring**:
  `FRIEND_CODE_TTL_HOURS`, default **24 h**; the issuer may ask for a shorter or longer ttl up to 168 h.
- At most `MAX_FRIEND_CODES_PER_IDENTITY` (5) unexpired unused codes per identity.
- The issuer can list and delete its open codes.
- The code names no person and carries no key. Anyone holding it can **ask once**; they cannot obtain
  access. It is a capability to knock, not a secret that protects data (a leaked code is bounded by
  the issuer's confirmation and the fingerprint check).
- **No discoverable handles:** there is no search, no list of identities and no lookup by name,
  e-mail or id. Identity ids are random UUIDs, never exposed except to the person itself and to its
  friends.

### 5.2 Request

1. The requester **resolves** the code: `GET /api/v1/friend-codes/{code}` returns the issuer's
   public keys, fingerprint, optional display name and `sasCommitment` (no auth, rate limited).
   Nothing changes yet.
2. The requester's app computes the fingerprint from the returned keys and compares it with the
   `fp` of the link. Mismatch: abort and warn (`fingerprint_mismatch`, client side). A code typed by
   hand has no `fp`: the emoji comparison of section 3.8 covers it, or, on the digit fallback, the
   app asks the user to compare the fingerprint with the issuer's screen before continuing.
3. The requester sends the request (`POST /api/v1/friend-codes/{code}/requests`, identity session)
   with an optional `displayName` (at most 40 characters, a label the requester chooses) and, in
   emoji mode, its random value `sasNonce`. That is all it carries; the request details are the
   requester's two public keys (already registered), the display name, the value and timestamps. No
   message text, no phone number, no avatar. The code is now used.
4. The requester pins the issuer's keys **provisionally**.
5. The issuer sees the pending request (`GET /api/v1/friend-requests`) with the requester's
   fingerprint and display name, reveals its value (section 3.8) and **confirms every request**
   (accept or decline), after comparing the emojis (or digits) with the other person. Nothing is
   accepted automatically, not even for a known display name.
6. On accept the issuer pins the requester's keys, and the friendship becomes active. On decline,
   cancel or expiry the provisional pin is dropped.

The state machines:

```text
friend code:     active --request created--> used          active --ttl--> expired
                 active --issuer deletes--> deleted (unknown code afterwards)

friend request:  pending --accept--> accepted (creates the friendship)
                 pending --decline--> declined          pending --requester cancels--> cancelled
                 pending --FRIEND_REQUEST_TTL_DAYS (7)--> expired

friendship:      active --either person removes--> ended (removed)
                 active --every device of a person expired--> ended (identity_expired)
```

Both terminal friendship states are visible to both persons for `TOMBSTONE_RETENTION_DAYS` (30) so
the app can say *what happened*, then the row is deleted. An ended friendship cannot be revived: a new
friend code starts a new friendship.

### 5.3 Spam resistance

- A request needs a **valid, unused code**, which the issuer handed out deliberately; there is no
  other way to contact a person. One code allows exactly one request.
- At most `MAX_PENDING_REQUESTS` (20) pending incoming requests per person; further requests fail with
  `rate_limited`. Declined or expired requests free the slot.
- At most `MAX_FRIENDS_PER_PERSON` (200) friendships (`friend_limit_reached`).
- IP rate limits (express-rate-limit, as for the owner secret): the failed attempts of resolve, request,
  session and redeem endpoints count against `RATE_LIMIT_SECRETS`; registration and request creation
  use the new `RATE_LIMIT_IDENTITIES` and `RATE_LIMIT_FRIEND_REQUESTS` (default 10 per 15 minutes
  and IP each).
- The issuer can block further spam by deleting its open codes. A person that declines a request
  learns nothing more about the requester than its keys and display name.
- Friend requests never trigger a push or e-mail from the server; the app shows them when it syncs.

### 5.4 Friendship data

`GET /api/v1/friendships/{friendshipId}` returns the peer person and its **devices**: for each
`identityId`, both public keys, fingerprint, `endorsement` (for non-root devices) and `state`
(`active` or `expired`). The root's keys are what the app pinned. Because the server only relays
this list, a missing device is an availability problem, never a confidentiality one.

### 5.5 Pinning and changed keys (TOFU)

Each app keeps, per friend: `personId`, the **root** X25519 and Ed25519 public keys, the fingerprint,
the display name, the server, and the date it was pinned. Rules:

1. **First contact:** pin from the keys of the request or resolved code (checked against the link
   `fp`); the friend is **verified** only after the user compared emojis (section 3.8) or digits.
2. **Every sync** of a friendship compares the root keys returned by the server with the pins.
   A difference is `peer_key_changed` (client side): the app **blocks** sealing grants to, accepting
   grants from and displaying shares of that friend, shows old and new fingerprint and offers only
   "remove friend" or "verify and re-pin" (an explicit action after the user compared fingerprints
   in person; emojis exist only for the first contact, so re-pinning compares digits).
3. A grant is accepted only if its sender device verifies from the pinned root (the sender is the
   root itself or an endorsed device, section 3.6).
4. A **new friend request** whose display name equals an existing friend's but with different keys
   shows a prominent warning ("a friend with this name already exists, with a different key").
5. Manual comparison of the fingerprint always remains available in the friend's detail screen; the
   fingerprint in a link only helps if the link arrived unmodified (section 8.5).

## 6. Grants, inbox and redeem

### 6.1 Sharing a habit with a friend

The sharer's app, for share `S` at key revision `r` and friend `F`:

1. Fetches `GET /friendships/{id}` (session) and verifies the pinned root and each device's endorsement.
   Ended friendship: `friendship_ended`; peer identity expired: `identity_expired`.
2. For every **active, verified** peer device `d`: builds the AAD with `d`'s fingerprint, seals the
   share key (section 3.3), signs (section 3.4).
3. Sends all grants in one request: `POST /api/v1/friendships/{friendshipId}/grants` with the device
   token. The server checks: the device token's owner owns share `S` and is bound to a member person
   of the friendship; the friendship is active; each `identityId` is an active device of the **peer**
   person; `keyRevision` equals the share's current one; the signature verifies with the sender's
   registered key; the `grant` has the `g1.` shape. It stores each grant as an opaque string.
4. A second grant for the same share and recipient device **replaces** a pending one. If the device
   already redeemed one, the new grant is delivered as usual and its redemption replaces the earlier
   reader token (the old token then answers `access_revoked`). This is the **re-grant** that recovers
   from a lost device, a lost reader token or a rotation.

Multi-device recipients receive **one grant per device key**, so a device only ever needs its own
private key. A device registered *after* the grant was made gets nothing until the sharer shares
again; the app can offer "share with new device of Bob" when the device list changes.

### 6.2 Inbox

`GET /api/v1/inbox` (session of the recipient device) lists the grants addressed to **this identity**
that are not redeemed: `grantId`, `friendshipId`, `shareId`, `keyRevision`, `grant`,
`senderIdentityId`, `senderSignature`, `createdAt`, `expiresAt`. The server returns at most 200 items,
oldest first. The recipient app, per item:

1. Fetch the friendship (pins, devices, endorsement), find the sender device, check the sender signature.
2. Unseal with its X25519 private key and the AAD built from the item's `shareId`, `keyRevision`
   and **its own** fingerprint.
3. Only then **redeem**; on an unverifiable item show it as suspicious and offer `DELETE /inbox/{grantId}`.
4. Store the share key, reader token, `keyRevision` and server together, atomically on the device
   (and for the MCP server in its vault, section 13), before treating the share as added.

### 6.3 Redeem

`POST /api/v1/inbox/{grantId}/redeem` (session) is **single use**:

- It deletes the grant ciphertext, creates a reader for `(share, recipient device)` bound to the
  grant's `keyRevision`, and returns the `readerToken` once (`rt_...`, stored as hash).
- It fails with `grant_already_redeemed` (410) on a second call, `grant_expired`, `grant_not_found`
  (also for grants of another identity), `friendship_ended`, `share_ended`, or `key_rotated` when the
  share has meanwhile moved to a newer key revision (the stale grant is deleted by this attempt; wait
  for the newer one).
- A crash between redeem and storing the result loses the reader token. Recovery is a **re-grant**;
  the client order in 6.2 keeps the window as small as possible.

### 6.4 Reading

Reading a share is unchanged: `GET /api/v1/shares/{shareId}?since=` with the reader token. The share
response gains `keyRevision`. After a new key revision a reader **must reset its cache and read from
`since=0`**: the server deleted all entries at rotation (section 7.3).

## 7. Revocation and rotation

### 7.1 Remove access of a friend to one share

`DELETE /api/v1/shares/{shareId}/friends/{friendshipId}` (device token of the owner):

- deletes the pending grants of that friend for that share;
- revokes all readers of that friend's devices for that share (the rows stay as tombstones for
  `TOMBSTONE_RETENTION_DAYS`, the data is gone at once);
- a reader request with such a token answers **401 `access_revoked`**; once the tombstone is cleaned
  up the token is simply unknown (`401` without code). The same happens for
  `DELETE /shares/{id}/readers/{readerId}` of a reader from an earlier invite link (an additive change of that endpoint).

This stops **new data**. It cannot take back what the friend already decrypted, and the friend keeps
the old share key. Say so in the app UI.

### 7.2 Remove a friend

`DELETE /api/v1/friendships/{friendshipId}` by either person: the friendship ends; all grants between
the two persons are deleted; **all readers of both directions are revoked** (tombstones answer
`access_revoked` as above). The other person sees `friendship_ended` (410) on every friendship call
and `state: ended, endedReason: removed` in lists.

A friendship that ends with `identity_expired` (the last device of a person expired or was removed,
section 11) revokes the readers of both directions in the same way and at once: their tokens answer
`access_revoked`.

### 7.3 Key rotation (real exclusion)

Exclusion needs a new key, because a friend holds the old one:

1. The owner's app generates a new share key and re-encrypts `meta` and all entries locally.
2. `POST /api/v1/shares/{shareId}/key-rotation` with `{ keyRevision: r+1, meta }` (device token). The
   server requires `keyRevision == current + 1` (`key_revision_conflict` otherwise), sets it, **replaces
   `meta`, deletes all entries** and increments the sync `revision`. From then on every reader whose
   `keyRevision` is older (readers from earlier invite links included) is *stale*: it gets `key_rotated` instead of any
   ciphertext. Pending grants of older revisions stay until a newer grant for the same device
   replaces them, or until a redeem attempt answers `key_rotated` and deletes them.
3. The app uploads all entries re-encrypted with the new key (`PUT .../entries`).
4. The app seals the **new** key to every remaining friend device (section 6.1, new `keyRevision`) and
   posts grants.

What readers see:

- A reader token of an older revision gets **409 `key_rotated`** on `GET /shares/{id}` (it receives no
  ciphertext any more). The app shows "stale key, waiting for a new grant". Removed friends stay in
  this state until a grant arrives. Friends **removed before** the rotation have revoked tokens and
  get `access_revoked`; they never receive a new grant, so they stay excluded.
- A fresh grant for a **known share** with a higher `keyRevision` is an *update*: the reader unseals,
  redeems (new reader token), replaces key, token and revision, and re-syncs from `since=0`.
- A reader that never sees the grant (the friend stays online-less, the MCP server between requests)
  stays `key_rotated` until it fetches its inbox.
- Readers from earlier invite links cannot be re-granted: they have no identity. After a rotation
  they stay `key_rotated` until they connect as friends and get a grant.

## 8. Friends link

### 8.1 Forms

A friends link carries **no key material**: the habits-server base URL, a single-use friend code, the
issuer's fingerprint, a version and optional hints. There are two https forms and one custom-scheme form; apps,
the library helper `parseFriendLink` (lib-habits-share#24) and the landing page must understand all.

| Form | Shape | Hosted by |
| --- | --- | --- |
| A, server-hosted (canonical for people using habits-server) | `https://<server><base-path>/friend/<code>#fp=<fingerprint>&v=1` | habits-server itself; the server is the origin plus base path |
| B, third-party-hosted | `https://<host>/friend#s=<server base URL>&c=<code>&fp=<fingerprint>&v=1` | any web origin that serves a static `/friend` page, for example the MCP server, which issues links of its own origin for an identity registered on a different habits-server |
| C, custom scheme | `improvemess-habits://friend?s=<server base URL>&c=<code>&fp=<fingerprint>&v=1` | the app; no web host involved |

Example values (from the vectors, code and fingerprint are test values):

```text
A  https://habits.example.com/habits/friend/Zq3v1mT0cX8yWb2nA5rK4g#fp=158585780951736173157190013803370198175944679863226805195473&v=1
B  https://mcp.example.org/friend#s=https%3A%2F%2Fhabits.example.com%2Fhabits&c=Zq3v1mT0cX8yWb2nA5rK4g&fp=158585780951736173157190013803370198175944679863226805195473&v=1
C  improvemess-habits://friend?s=https%3A%2F%2Fhabits.example.com%2Fhabits&c=Zq3v1mT0cX8yWb2nA5rK4g&fp=158585780951736173157190013803370198175944679863226805195473&v=1
```

Rules for all forms:

- Parameters: `s` the habits-server base URL of the identity (https only, the normalization of
  section 3.1), `c` the friend code (`[A-Za-z0-9_-]{16,64}`), `fp` the canonical 60-digit fingerprint
  of the **issuer's identity** (section 3.2), `v` the format version (`1`). `s` and the others are
  percent-encoded as `application/x-www-form-urlencoded` (what `URLSearchParams` produces); parsers
  decode.
- **Optional `kind`:** `kind=mcp` says that the issuer is an MCP server rather than a person, so that
  the app can word its screens accordingly. Without `kind` the issuer is a person, and any other value
  counts as absent. It is **only a display hint and not trusted**: anybody can add or remove it, so it
  must never change what is verified, confirmed or shared. It sits next to the other parameters, in the
  fragment of forms A and B (`...&v=1&kind=mcp`) and in the query of form C. The version stays `v=1`,
  because parsers ignore parameters they do not know.
- **Optional `sas=1`:** says that the issuer committed to a value for the emoji verification
  (section 3.8), so that a requester can tell when the server drops it. Any other value counts as
  absent. It sits next to `kind` (`...&v=1&sas=1`), the version stays `v=1`, and parsers that do not
  know it ignore it.
- In the https forms the parameters are in the **fragment**, so they never reach any server log or
  `Referer` of the host. Form C has no host and uses a query.
- **Form A resolution:** `s` is not repeated, it is the page's origin and base path (everything
  before `/friend/<code>`). The server hosting the page therefore *is* the habits-server that holds the
  code.
- **Form B resolution:** the host serving the page is irrelevant for trust; `s` names the habits-server.
  The page cannot check the state of the code (cross-origin) and just offers the app link. Hosts
  must serve it with the same hardening as the landing page of section 8.2 (no external resources, strict CSP,
  `Referrer-Policy: no-referrer`).
- **Versioning:** `v` is mandatory. A parser that sees an unknown `v` fails with a typed error; it
  does not guess. New versions must keep `s`, `c`, `fp` meaningful or use new parameter names.
- **Single use and expiry:** the code is single use and expires (default 24 h) as in section 5.1;
  the link is therefore harmless once used or expired. It can be pasted into a chat or shown as a QR code.
- The scheme is **new**: `improvemess-habits://` only. There is no legacy-named alias.
- The user **confirms each request** in the app (issuer side, section 5.2); the link never creates
  a friendship by itself.

### 8.2 Landing page `/friend/<code>`

`GET /friend/{code}` on habits-server (form A):

- HTML, no share or person content, no issuer name. Hardened headers (CSP with nonce,
  `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `robots: noindex`, `de`/`en`).
- States by status: valid 200, used 410 (`friend_code_used`), expired 410 (`friend_code_expired`),
  unknown 404 (`friend_code_not_found`); the state is derived from the code hash. Each state names the
  next step: ask for a new link; a used link also offers to open the app, for the person who used it.
- For a valid code, JavaScript reads `fp`, `v`, `kind` and `sas` from the fragment, derives the server
  base URL from `location` and shows "Open in Improvemess Habits", which links to form C
  (`improvemess-habits://friend?s=<base>&c=<code>&fp=<fp>&v=<v>`, hints appended), plus the app download link. A
  missing `fp` in the fragment is allowed (the link still works, the app asks for a manual
  comparison); a missing code cannot happen because it is in the path.
- The Android app registers an App Link for `https://habits.improvemess.com/friend/*` and (form B)
  for the hosts it knows; other self-hosted servers reach the app through the page and form C.
- `/friend` without a code on habits-server answers 404; form B pages are the third party's.

### 8.3 Issuing a link

`POST /api/v1/friend-codes` returns `code`, the form A `url` (without fragment;
the client appends `#fp=...&v=1`), `fingerprint` and `expiresAt`. A client that hosts its own page (MCP)
builds form B from the same `code`, `fingerprint` and the habits-server URL.

### 8.4 Behaviour of the app

1. Parse (any form). Unknown `v`, wrong shape, `s` not https: show "invalid friends link".
2. Resolve the code on `s`, compute the fingerprint of the returned keys, compare with `fp`.
3. Show the fingerprint (and the issuer's display name) and send the request only after the user taps.
4. Wait for the issuer's confirmation.

### 8.5 What the fingerprint in the link does and does not do

The fingerprint lets the app pin the issuer's keys from the first contact **only if the link reached
the user unmodified**. An attacker who can rewrite the link can replace code, server and fingerprint
together (a malicious habits-server can do so on its own landing page, which builds form C).
Therefore the manual comparison (emojis of section 3.8, or the fingerprints, in person or in a call)
stays recommended, in both directions, and the issuer's side is **always** manual. `fp` and `sas=1`
are helpers for the requester; they never mark a friend as verified.

### 8.6 Format decisions and implementation notes (#30)

The format of section 8.1 is final for `v=1`; the vectors cover all three forms. Decisions taken
while implementing the landing page:

| Topic | Decision |
| --- | --- |
| Code shape | `[A-Za-z0-9_-]{16,64}` (issued codes have 22 characters). A path segment of another shape is `unknown` (404) without a database lookup |
| Page script | Reads `fp`, `v`, `kind` and `sas` from the fragment. Only `kind=mcp` and `sas=1` are passed on, as the last parameters. A `fp` that is not exactly 60 digits is dropped (the app then asks for a manual comparison), a `v` that is not 1 to 3 digits becomes `1`; a well-formed unknown `v` is passed on unchanged, because only the app may reject a version. Form C is built with `URLSearchParams` in the order `s`, `c`, `fp`, `v`, `kind`, `sas` |
| What the page shows | Only the state of the code, the next step and generic text about the app (design: improvemess/habits, `docs/design/friends`). No issuer name, no fingerprint, no server-side data of a person; a missing `fp` shows a hint that the fingerprint has to be compared in person |
| Hardening | `src/routes/landing-page.ts`: CSP with a nonce, no external resources, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `noindex`, `de`/`en` by `Accept-Language` |
| Rate limit | The page counts failed attempts (unknown, used, expired) against `RATE_LIMIT_SECRETS`, like `GET /friend-codes/{code}`; a valid view never counts. |
| `/friend` | Without a code (also `/friend/`) it is the generic `404` JSON of the server; hosts of form B serve their own page |
| Logs | `redactCodes` already replaces the code in the access log for `/friend/<code>` |
| Single use and expiry | Enforced by the friend code itself (sections 5.1 and 16), not by the page: the code is consumed when a request is created, expires after `FRIEND_CODE_TTL_HOURS`, and the issuer confirms every request. Viewing the page changes nothing, so a link preview by a messenger cannot use the code up |
| Threats | Link tampering and key swap at first contact: section 8.5 and the first row of 12.2 (the fingerprint in the link helps only if the link is unmodified, the manual comparison stays, the issuer side is always manual). Spam: only holders of an unused code can ask, pending cap and limits (5.3). Phishing page: the page carries no secret and the app asks the user to confirm |

## 9. API sketch

JSON bodies use **camelCase** (like the existing API: `ownerId`, `deviceToken`, `readerToken`);
timestamps are ISO 8601 with offset; errors are `{ "error": "...", "code": "..." }`
(section 10). All paths below are under the base path. New zod schemas live in `src/schemas.ts`, new
`operation()` entries in the route modules, and the contract test in `src/openapi.test.ts` applies.

Auth kinds: `none`; `session` = `Bearer it_...`; `device` = `Bearer dt_...` (existing owner device);
`reader` = `Bearer rt_...`. "Failed" in rate limit means failed attempts only (`secretLimit`).

### 9.1 Endpoints

| Method and path | Auth | Purpose | Issue |
| --- | --- | --- | --- |
| `POST /api/v1/identities` | none (proof of possession in body), limit | Register an identity (root or endorsed device); optional owner binding | #26 |
| `POST /api/v1/identities/challenges` | none, failed-limit | Issue a challenge | #26 |
| `POST /api/v1/identities/sessions` | none, failed-limit | Verify the signature, return a session token | #26 |
| `GET /api/v1/identities` | session | List the devices of the caller's person | #26 |
| `DELETE /api/v1/identities/{identityId}` | session (same person) | Remove a device (ends friendships if it was the last) | #26 |
| `PUT /api/v1/identities/self/owner` | session | Bind the caller's person to an owner (needs `deviceToken` in body) | #26 |
| `POST /api/v1/friend-codes` | session | Create a friend code | #27 |
| `GET /api/v1/friend-codes` | session | List own open codes | #27 |
| `DELETE /api/v1/friend-codes/{codeId}` | session | Delete an open code | #27 |
| `GET /api/v1/friend-codes/{code}` | none, failed-limit | Resolve a code: issuer public keys | #27 |
| `POST /api/v1/friend-codes/{code}/requests` | session, limit | Send a friend request (consumes the code) | #27 |
| `GET /api/v1/friend-requests?direction=incoming\|outgoing` | session | List requests | #27 |
| `POST /api/v1/friend-requests/{requestId}/reveal` | session (identity that created the code) | Reveal the issuer value of the emoji verification | #47 |
| `POST /api/v1/friend-requests/{requestId}/accept` | session (issuer) | Confirm; creates the friendship | #27 |
| `POST /api/v1/friend-requests/{requestId}/decline` | session (issuer) | Decline | #27 |
| `DELETE /api/v1/friend-requests/{requestId}` | session (requester) | Cancel | #27 |
| `GET /api/v1/friendships` | session | List friendships (ended ones too, with `endedReason`) | #27 |
| `GET /api/v1/friendships/{friendshipId}` | session | Peer person and its devices with keys and endorsements | #27 |
| `DELETE /api/v1/friendships/{friendshipId}` | session | Remove a friend; revokes everything between the two | #27, #29 |
| `GET /friend/{code}` (HTML, no `/api`) | none | Landing page | #30 |
| `POST /api/v1/friendships/{friendshipId}/grants` | device | Upload sealed grants (one per recipient device) | #28 |
| `GET /api/v1/shares/{shareId}/grants` | device | List pending grants of a share | #28 |
| `GET /api/v1/inbox` | session | Pending grants of the caller's device | #28 |
| `POST /api/v1/inbox/{grantId}/redeem` | session | Redeem: returns a reader token | #28 |
| `DELETE /api/v1/inbox/{grantId}` | session | Discard a grant | #28 |
| `DELETE /api/v1/shares/{shareId}/friends/{friendshipId}` | device | Revoke a friend's access to one share | #29 |
| `POST /api/v1/shares/{shareId}/key-rotation` | device | Start key revision r+1 | #29 |

Additive changes to existing endpoints:

- `GET /.well-known/improvemess-habits-server` gains `features: ["friends-v1"]` so apps detect
  support (older servers omit it), and `friends-sas-v1` once the server relays the emoji
  verification (section 9.7). The legacy discovery alias is untouched.
- `GET /api/v1/shares/{shareId}` gains `keyRevision` (1 for all existing shares).
- `GET /api/v1/shares/{shareId}/readers` entries gain optional `friendshipId`, `identityId`,
  `keyRevision` and `source` (`invite` or `grant`).
- Reader requests and `DELETE /shares/{id}/readers/{readerId}` gain the codes `access_revoked`,
  `reader_expired` and `key_rotated` (section 10).

### 9.2 Identities

`POST /api/v1/identities`

```json
{
  "x25519PublicKey": "QJ1DMDxFd9yzUmDfZrGNxF09mb3lzV8PuUYSNrEYoDQ",
  "ed25519PublicKey": "vVM1BBdMcA75oBJVVwq8IHz1qYIKBZAFAGWk86EkWcU",
  "signature": "<registration proof, 86 chars>",
  "name": "Pixel 8",
  "deviceToken": "dt_...",
  "endorsement": { "endorserIdentityId": "<uuid>", "signature": "<86 chars>" }
}
```

`name`, `deviceToken` and `endorsement` are optional. `201`:

```json
{
  "identityId": "c2a7e5d4-1b3f-4e6a-8d9c-0f1e2d3c4b5a",
  "personId": "c2a7e5d4-1b3f-4e6a-8d9c-0f1e2d3c4b5a",
  "fingerprint": "084723888308934708575006657291598409693060654272711481412300",
  "ownerId": null,
  "createdAt": "2026-12-01T10:00:00.000Z"
}
```

`POST /api/v1/identities/challenges` `{ "identityId": "<uuid>" }` returns `201`:

```json
{
  "challengeId": "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
  "nonce": "YFKeldgH-KBK04ZWAugX807UsXa2Exa_DuhX2kWOZzA",
  "expiresAt": "2026-12-01T10:02:00.000Z"
}
```

`POST /api/v1/identities/sessions` `{ identityId, challengeId, signature }` returns `201`
`{ "sessionToken": "it_...", "expiresAt": "..." }`.

`GET /api/v1/identities` returns `{ "identities": [{ identityId, personId, name, fingerprint, state,
createdAt, lastUsedAt }] }`. `PUT /api/v1/identities/self/owner` `{ "deviceToken": "dt_..." }` returns
`{ "ownerId": "<uuid>" }`.

### 9.3 Friend codes, requests, friendships

`POST /api/v1/friend-codes` `{ "displayName": "Alice", "ttlHours": 24 }` (both optional) returns `201`:

```json
{
  "codeId": "5b0c3c1e-8a5f-4d7e-9a3b-2f1c6d7e8f90",
  "code": "Zq3v1mT0cX8yWb2nA5rK4g",
  "url": "https://habits.example.com/habits/friend/Zq3v1mT0cX8yWb2nA5rK4g",
  "fingerprint": "158585780951736173157190013803370198175944679863226805195473",
  "expiresAt": "2026-12-02T10:00:00.000Z"
}
```

`GET /api/v1/friend-codes/{code}` returns `200`:

```json
{
  "issuer": {
    "identityId": "...",
    "x25519PublicKey": "...",
    "ed25519PublicKey": "...",
    "fingerprint": "...",
    "displayName": "Alice"
  },
  "expiresAt": "2026-12-02T10:00:00.000Z"
}
```

`POST /api/v1/friend-codes/{code}/requests` `{ "displayName": "Bob" }` returns `201`
`{ "requestId", "state": "pending", "issuer": { same as above }, "expiresAt" }`.

`GET /api/v1/friend-requests?direction=incoming` returns:

```json
{
  "requests": [
    {
      "requestId": "...",
      "direction": "incoming",
      "state": "pending",
      "peer": {
        "identityId": "...",
        "x25519PublicKey": "...",
        "ed25519PublicKey": "...",
        "fingerprint": "...",
        "displayName": "Bob"
      },
      "createdAt": "...",
      "expiresAt": "..."
    }
  ]
}
```

`accept` returns `200` `{ "friendshipId": "<uuid>", "peer": { as above } }`; `decline` and cancel return `204`.

`GET /api/v1/friendships` returns
`{ "friendships": [{ friendshipId, state: "active" | "ended", endedReason: null | "removed" | "identity_expired", peer: { personId, displayName, fingerprint }, createdAt, endedAt }] }`.

`GET /api/v1/friendships/{friendshipId}`:

```json
{
  "friendshipId": "...",
  "state": "active",
  "peer": {
    "personId": "...",
    "displayName": "Bob",
    "devices": [
      {
        "identityId": "...",
        "x25519PublicKey": "...",
        "ed25519PublicKey": "...",
        "fingerprint": "...",
        "endorsement": null,
        "state": "active"
      }
    ]
  }
}
```

The first device with `endorsement: null` is the root. `displayName` is whatever the peer chose; apps show the
user's own label first.

### 9.4 Grants and inbox

`POST /api/v1/friendships/{friendshipId}/grants` (device token):

```json
{
  "shareId": "9f8e7d6c-5b4a-4f3e-a2d1-c0b9a8f7e6d5",
  "keyRevision": 2,
  "senderIdentityId": "<uuid of the signing device of the sharer>",
  "grants": [
    {
      "identityId": "<recipient device uuid>",
      "grant": "g1....",
      "signature": "<section 3.4, 86 chars>"
    }
  ]
}
```

At most 10 grants per request. `201`: `{ "grants": [{ "grantId", "identityId", "expiresAt" }] }`.

`GET /api/v1/inbox`:

```json
{
  "items": [
    {
      "grantId": "...",
      "friendshipId": "...",
      "shareId": "...",
      "keyRevision": 2,
      "grant": "g1....",
      "senderIdentityId": "...",
      "senderSignature": "...",
      "createdAt": "...",
      "expiresAt": "..."
    }
  ]
}
```

`POST /api/v1/inbox/{grantId}/redeem` (optional body `{ "displayName": "Bob" }`)
returns `201`:
`{ "shareId", "readerId", "readerToken": "rt_...", "keyRevision": 2, "status": "active" }`.

`GET /api/v1/shares/{shareId}/grants` returns
`{ "grants": [{ grantId, friendshipId, identityId, keyRevision, createdAt, expiresAt }] }` (owner view; the
ciphertext is not returned).

### 9.5 Revocation and rotation

`DELETE /api/v1/shares/{shareId}/friends/{friendshipId}` returns `204`.

`POST /api/v1/shares/{shareId}/key-rotation` `{ "keyRevision": 3, "meta": "v1...." }` returns
`200` `{ "keyRevision": 3, "revision": 41 }`.

### 9.6 Data model (for the implementation issues)

New tables, each with a new migration (never edit released ones): `identities` (id, person_id,
x25519_pub, ed25519_pub, fingerprint, name, owner_id nullable, endorsed_by nullable, endorsement,
created_at, last_used_at, expired_at), `challenges`, `sessions` (token hash), `friend_codes` (code
hash), `friend_requests`, `friendships` (person_a, person_b, state, ended_reason, timestamps), `grants`
(recipient identity, share, key_revision, sealed string, sender id and signature, created_at,
redeemed_at), plus on `shares` the column `key_revision` (default 1) and on `readers` the columns
`identity_id`, `friendship_id`, `key_revision`, `revoked_at`, `revoked_reason`. Reader
rows of revoked or expired readers keep only the token hash and the reason until the tombstone
period ends.

### 9.7 Emoji verification fields

All fields are optional for clients; a client that does not know them sees no change in behaviour.
Values and commitments are 43 base64url characters; other shapes are a plain `400`. The server
stores and returns them unchanged and verifies neither: it takes no part in the verification and
cannot vouch for it.

| Endpoint | Field |
| --- | --- |
| `POST /friend-codes` | body `sasCommitment` (optional); response `sasCommitment` (the stored value or `null`) |
| `GET /friend-codes/{code}` | response `sasCommitment` (or `null`) |
| `POST /friend-codes/{code}/requests` | body `sasNonce` (optional, ignored if the code has no commitment); response `sas` |
| `GET /friend-requests` | per request `sas` |
| `POST /friend-requests/{requestId}/reveal` | body `{ "sasNonce": "<rI>" }`; `204` |

`sas` is `null` if the code had no commitment, otherwise
`{ "commitment": "...", "requesterNonce": "..." | null, "issuerNonce": "..." | null }`.

Rules of the server:

- Commitment and requester value are set only when the code and the request are created; there is no
  way to change them. The issuer value is set **once**: repeating the same value is `204`, another one
  `409 sas_already_revealed`.
- The reveal is allowed for a `pending` (unexpired) or `accepted` request, only for the identity that
  created the code, and only if the request has a commitment and a requester value
  (`409 sas_unavailable` otherwise, also for other devices of the issuer, which do not know the
  value). Declined or cancelled: `409 friend_request_not_pending`; expired: `410
  friend_request_expired`; not an incoming request of the caller: `404 friend_request_not_found`.
- The values live in the rows of the friend code and the request and are deleted with them
  (section 11); there is no separate retention.

## 10. Error codes

All failures use `{ "error": "<human readable>", "code": "<machine readable>" }`, the mechanism
used across the API. A code has exactly one HTTP status. Plain `400` for schema validation keeps
its current shape without code. Codes are **stable API**; messages are not.

| Status | `code` | Meaning and what the client does |
| --- | --- | --- |
| 410 | `share_ended` | existing: the owner ended the share (also on grant redeem and grant upload) |
| 400 | `invalid_public_key` | A key is not 32 bytes of base64url or is a low-order point |
| 400 | `endorsement_invalid` | The device endorsement does not verify or the endorser belongs to another person |
| 400 | `grant_invalid` | A grant string is not `g1.` + exactly 92 bytes, or a signature field has the wrong shape |
| 401 | `signature_invalid` | Challenge, registration, endorsement or grant signature does not verify. The challenge is spent |
| 401 | `session_expired` | The session token is expired: create a new challenge and session |
| 401 | `access_revoked` | A reader token was revoked (by the sharer, a friendship end or a re-grant). Show "access removed", offer to delete the share locally |
| 401 | `reader_expired` | A reader token was removed by retention (section 11); answered for `TOMBSTONE_RETENTION_DAYS`, afterwards the token is unknown (`401` without code). Ask the sharer to share again |
| 404 | `identity_not_found` | Unknown identity, or not part of this person or friendship |
| 404 | `challenge_not_found` | Unknown or already used challenge |
| 404 | `friend_code_not_found` | Unknown or deleted code |
| 404 | `friend_request_not_found` | Unknown request, or not yours |
| 404 | `friendship_not_found` | Unknown friendship, or not yours |
| 404 | `grant_not_found` | Unknown grant, or addressed to another identity |
| 404 | `share_not_found` | Unknown share, or not of this owner |
| 409 | `identity_exists` | This key pair is already registered on this server |
| 409 | `identity_limit_reached` | `MAX_DEVICES_PER_PERSON` reached |
| 409 | `owner_not_bound` | The person has no owner binding, or the device token's owner is not a member of the friendship |
| 409 | `cannot_befriend_self` | The code is the caller's own, or both identities are the same person |
| 409 | `already_friends` | An active friendship exists |
| 409 | `friend_limit_reached` | `MAX_FRIENDS_PER_PERSON` reached |
| 409 | `friend_request_not_pending` | The request was already accepted, declined, cancelled |
| 409 | `key_revision_conflict` | Owner side: `keyRevision` is not what the server expects (grant upload: current revision; rotation: current + 1) |
| 409 | `sas_already_revealed` | Another issuer value was revealed for this request already. Treat as `sas_conflict` |
| 409 | `sas_unavailable` | The request has no emoji verification, or this device did not create the code |
| 409 | `key_rotated` | Reader side: the reader token or grant belongs to an older key revision. Stale key: wait for a new grant |
| 410 | `identity_expired` | This identity expired (unused), or the peer's person has no active device left |
| 410 | `challenge_expired` | The challenge is older than `CHALLENGE_TTL_SECONDS` |
| 410 | `friend_code_expired` | The code is older than its ttl |
| 410 | `friend_code_used` | The code was already used for a request |
| 410 | `friend_request_expired` | The pending request was not decided within `FRIEND_REQUEST_TTL_DAYS` |
| 410 | `friendship_ended` | The friendship ended (removed or expired); see `endedReason` on the friendship |
| 410 | `grant_already_redeemed` | The grant was redeemed already. Recovery: ask the sharer to share again |
| 410 | `grant_expired` | The grant outlived `GRANT_RETENTION_DAYS` |
| 403 | `write_not_allowed` | The identity may not write to this share (section 17). Hide the write controls |
| 404 | `write_request_not_found` | Unknown or cleaned up write request, or not of this owner |
| 409 | `request_id_conflict` | The `requestId` is used by another identity in this share: draw a new one |
| 409 | `write_already_acked` | Another owner device acknowledged first. Keep its answer |
| 429 | `rate_limited` | Too many requests or pending requests. The existing plain `429` gains this code |

Client-side conditions (never an HTTP status, listed so apps and the library use the same strings
in typed errors): `fingerprint_mismatch` (link `fp` differs from the resolved keys), `peer_key_changed`
(section 5.5), `grant_unseal_failed`, `grant_sender_unverified`, `friend_link_invalid`,
`friend_link_version_unsupported`, and of section 3.8: `sas_downgraded` (the link or the request
promised the emoji verification and the server did not deliver it), `sas_commitment_mismatch` (the
revealed value does not match the commitment), `sas_conflict` (another request or value for a
commitment that is already locked).

Order of checks on reader requests: unknown token `401` without code, then revoked `401
access_revoked`, expired `401 reader_expired`, stale `409 key_rotated`, otherwise normal answers.
For rate limited and not-found cases the server must not reveal more than the table says; for example
`grant_not_found` for a grant of another identity.

lib-habits-share maps these onto typed errors (`GrantRedeemError`, `ShareSyncError` subclasses with a
`reason`, lib-habits-share#22 and #23).

## 11. Retention and configuration

The cleanup job (timestamps only) gains the rows below. New variables extend `Retention` and the
README table; defaults in bold.

| Case | Rule | Variable |
| --- | --- | --- |
| Friend code unused | Expires after **24 h**, deleted a day later | `FRIEND_CODE_TTL_HOURS=24` |
| Friend request pending | Expires after **7 days** | `FRIEND_REQUEST_TTL_DAYS=7` |
| Grant not redeemed | Deleted after **90 days** (long enough for recipients that only fetch their inbox during a user request, such as the MCP server) | `GRANT_RETENTION_DAYS=90` |
| Grant redeemed | Ciphertext deleted at redeem | none |
| Identity not used | Expires after **12 months** without session creation or identity request; grants for it are deleted, friendships end with `identity_expired` | `IDENTITY_RETENTION_DAYS=365` |
| Ended friendship, revoked or expired reader | Tombstone for **30 days**, so peers see why | `TOMBSTONE_RETENTION_DAYS=30` (existing) |
| Reader token | Expires after **6 months** only if neither the reader nor its identity was used in that time (the identity's use refreshes it). Its token answers `reader_expired` for `TOMBSTONE_RETENTION_DAYS`, then it is unknown | `READER_RETENTION_DAYS=180` (existing) |
| Challenge, session | Challenge **120 s**, session **15 min** | `CHALLENGE_TTL_SECONDS=120`, `SESSION_TTL_MINUTES=15` |
| Write request not acknowledged | Deleted **14 days** after it arrived | `WRITE_REQUEST_RETENTION_DAYS=14` |
| Write request acknowledged | Deleted **7 days** after the last acknowledgement | `WRITE_ACK_RETENTION_DAYS=7` |

Limits (defaults): `MAX_FRIEND_CODES_PER_IDENTITY=5`, `MAX_PENDING_REQUESTS=20`,
`MAX_FRIENDS_PER_PERSON=200`, `MAX_DEVICES_PER_PERSON=10`, `RATE_LIMIT_IDENTITIES=10` and
`RATE_LIMIT_FRIEND_REQUESTS=10` (per 15 minutes and IP), `MAX_PENDING_WRITE_REQUESTS=100` (per
share) and `RATE_LIMIT_WRITES=60` (per hour, identity and share).

**Expiry of identities (#31):**

- *Use* of an identity is a successful session creation or an authenticated identity request (not
  being named by a friend). Unused identities expire after `IDENTITY_RETENTION_DAYS` and are
  deleted with their sessions, open codes, requests and pending grants.
- A person lives while any of its devices is active; its root key row is kept as long as the person
  is referenced. When the last device expires, all friendships of the person end with
  `endedReason: identity_expired` and **both sides see a clear "identity gone" state** (a `410
  identity_expired` when a sharer tries to grant). Tombstones go after 30 days.
- When a friendship ends with `identity_expired`, the readers of both directions are revoked at once
  (section 7.2). As long as the person still has an active device, the friendship stays, and the
  reader tokens of the expired device are cleaned by the reader rule above.
- **The MCP server's vault identity falls under this like any other:** if its vault is deleted by
  its retention cleanup or the connect code is lost, the private key is gone, nobody can deregister it, and
  habits-server removes the identity after 12 months without use. Every request of a user refreshes it.

## 12. Threat model

### 12.1 Metadata that habits-server learns (accepted, documented)

Beyond today's (owner ids, share ids, entry dates, ciphertext sizes, timestamps, IP addresses in
transit) the friends feature gives the **server operator**:

- the **friend graph**: which person is friends with which, when the friendship started and ended;
- **who received which share**: which person got a grant for which share id, when it was uploaded and
  redeemed, and from which of the sharer's devices;
- which **devices** a person has, their public keys, optional device names, `lastUsedAt` and when a
  device syncs its inbox;
- optional display names chosen for friend codes and requests (not verified, not required);
- how often someone resolves codes or sends requests (rate limit data);
- **who may write to which share** (section 17), **who writes to which share and
  when**, the size of each request and acknowledgement (which can hint at its kind or status), and when
  which owner device answered.

It does **not** learn: share keys, private keys, habit names or contents, entry values, notes, the date,
value or outcome of a write request, or which
real-world person a key belongs to beyond what display names say. The app tells users that
sharing shows the server who is friends with whom; there is no way to share without that. Operators must not log request
bodies, and the privacy statement of a hosted instance must name this metadata.

### 12.2 Attacker table

| Threat | What happens | Mitigation |
| --- | --- | --- |
| **Malicious or compromised server, key swap at first contact** | Serves its own public keys for a friend, so the sharer seals to the server | Fingerprint in the link (pins from first contact), emoji or digit comparison on both sides, pinning, `peer_key_changed` blocking. A swap after pinning is detected. If both the link and the first resolve are controlled by the attacker, only manual comparison helps |
| Man in the middle searches for matching emojis | It must produce the same seven emojis on both sides with its own keys | Commit before reveal: towards the requester it commits before it sees `rR`, towards the issuer it sends its value before it sees `rI`. Either way one side is unpredictable, so one attempt succeeds with probability 2^-42. No offline search, over keys neither (12.4) |
| Man in the middle retries or aborts | It learns in some message orders that an attempt fails and hides the reveal or drops the request | It gains no new guess: each needs a new friend code and a new request started by a human, or one of the codes the issuer has open (at most `k` x 2^-42). Missing emojis are never a success; apps advise meeting in person after repeated failures |
| Man in the middle replays a value or commitment | Learns `rI`, then offers another `rR`; or a second commitment after seeing `rR` | The issuer locks each commitment to one `(requester, rR)`; the requester draws a new `rR` for every commitment it reads (3.8) |
| Server forces the digit comparison | Drops commitment or values | `sas=1` in the link, echo checks, visible notices; the digit comparison is equally secure (3.8) |
| Users answer "match" without comparing, or compare over the channel the attacker controls | The verification is worthless | UI: all seven with names, explicit question, advice to compare in person or in a call. No protocol can prevent it |
| Malicious server injects or replaces grants | It can seal a key it knows to the recipient | Sender signature (3.4) checked against pinned keys; unverifiable grants are not redeemed |
| Malicious server withholds, delays or reorders grants or devices | Denial of service only | Accepted; re-share. The sharer sees pending grants (`GET /shares/{id}/grants`) |
| Malicious server reads grants | It sees ciphertext | Sealed to the device X25519 key, never stored in the clear. A later leak of that device key opens still-stored grants (3.3) |
| Network attacker | Same as the server on the wire | TLS only; the app talks to `https` servers only |
| **Lost or stolen device** | The thief holds private keys and can open stored grants, read shares, request grants only by being a friend | Remove the device from another device or let it expire; sharer rotates the key (7.3) for real exclusion; Android Keystore, device lock |
| Lost private key (no backup) | Identity unusable | New identity, new friend codes, sharer shares again (4.5); old data expires (section 11) |
| **Replay** of a signature or request | Reusing a captured challenge response, grant or friend code | Single-use random challenge, bound to server URL and identity (3.5); grant AAD binds share, revision and recipient; friend codes single use; redeem single use |
| Cross-server replay | A signature for server A used on B | Server URL inside every signed message |
| **Spam through friend requests** | Flood of requests to a person | Only holders of an unused code can ask, once; pending cap; IP limits; no discoverability (5.3) |
| Brute-forcing codes or ids | Guess a friend code | 128-bit random codes, hashed at rest, failed-attempt limits, short expiry, single use |
| Phishing a friend code (a link that is a bad site) | The user opens a wrong page | The page has no secret; the fingerprint check and the issuer's confirmation remain; the landing page is static and fragment-only |
| Impersonation by display name | A request named "Mom" | Names are labels; the request shows the fingerprint; warn on same name with new key (5.5); the user confirms every request |
| Malicious friend | Keeps the old share key and everything it decrypted | Inherent. Rotation excludes them from **new** data |
| Compromised sharer device | Can grant any share to a friend already pinned | The app already holds the keys; same as today |
| Account takeover through owner binding | Bind someone's identity to an owner | Needs the device token (owner proof) and the identity session; both in one request |
| Device enumeration | Learn which devices a person has | Visible to friends only (and the server) |
| Identity key reuse across servers | Link a person across servers | Optional; the MCP server and privacy-minded clients use a pair per server |
| Grinding fingerprints | Attacker generates keys until the fingerprint resembles the target | 199-bit fingerprint over both keys, compared in full |
| Reader token after revocation | Old token still used | Tombstones answer `access_revoked`; rotation makes older readers receive no ciphertext |
| Server learns key revisions | `keyRevision` is plaintext | Accepted metadata (a counter) |
| A reader, or anybody with a share key, writes | Every reader can seal a payload | The share key is never enough: a request needs the signature of a device that chains to the pinned root of a friend with write permission (17.3, 17.6) |
| Server forges, moves or replays a write request | Another share, revision, owner, sender or server | All of them are signed, AAD binds share, revision and `requestId`; the owner remembers `requestId`s and requests expire after at most 7 days |
| Server fakes or changes the answer | Sender believes "applied" | Acknowledgements are signed by an owner device (17.5). The server can only withhold one, or keep showing `applied` instead of `undone` |
| Friend with write permission writes nonsense | Wrong entries in days the owner left open | Owner's entry wins, date range, limits, notification with undo, permission off by default and removable |

### 12.3 Limits

- The emojis authenticate the keys between the two devices that run the protocol. A device or app
  that is compromised, and a friend who is not the person you think, are out of their reach.

- A friend with a share key can copy everything it decrypted. Revocation stops new data, rotation
  stops new data being readable with the old key.
- The server cannot prevent a sharer from sharing a friend's data onward.
- The server operator can deny service, delete data, observe the metadata above and **tamper with
  device lists**; none of this exposes a key.
- A reader token is a bearer credential. Lose it and anybody with it can read ciphertext only; without the
  share key that is useless, but the sharer should revoke it.

### 12.4 Why seven emojis are enough

Seven indices are 42 bits. Without a commitment that would be hopeless: a static value (such as the
fingerprint, or a hash of both fingerprints) can be matched by generating keys offline, about 2^42
tries for a chosen target and about 2^21 per side for a collision. With the commitment an attacker
has to fix everything it can choose on one side before it learns that side's random value:

- towards the **requester** it plays issuer: its keys and `rI'` are fixed by `c'` before `rR` exists
  for it;
- towards the **issuer** it plays requester: its keys and `rR'` are fixed by the request before `rI`
  is revealed.

Whichever side it completes first, the other digest still contains a fresh random value of an honest
device that it does not know when it makes its last choice. The chance to match is 2^-42 per attempt
pair, and attempts are bounded by humans creating codes and sending requests.

## 13. The MCP server as a friend

[habits-connect](https://github.com/improvemess/habits-connect) uses the same mechanism as a
friend whose identity key lives in its vault.

- **Identity per server, created lazily.** When a user adds a habits-server, the MCP server generates
  a fresh key pair **for that habits-server**, stores it in the user's vault and registers it
  (`POST /identities`, no owner binding). One vault is one identity per habits-server, shared by all
  clients of that connect code.
- **Vault.** Private keys are inside the vault sealed with `blobKey`, which exists only in the user's
  tokens (mcp-as-friend.md, vault format v2). The operator of the MCP server cannot unseal grants offline.
- **Sessions.** The MCP server can only sign during a user request. It does the challenge
  signature, opens a session (`it_...`, 15 min) and fetches the inbox then, throttled; it never needs
  a long-lived credential at habits-server.
- **Friends link.** The user opens `/friend` on the MCP server, which creates a friend code through the
  API (a client, signed in with its identity session, with a commitment of section 3.8) and shows form B
  of the link (`https://<mcp>/friend#s=<habits-server>&c=...&fp=...&v=1&kind=mcp&sas=1`, a page of the MCP server's own origin
  that points at the habits-server in `s`) and a QR code. The Habits app opens it (App Link on a
  known host, else form C), resolves the code on `s` and sends the request.
- **Confirmation.** The request is confirmed **by the user on the MCP server's page** while their
  request is running (they compare the emojis shown there with the ones in the app, section 3.8, or the
  digits), and the pin of the phone's keys goes into the vault. Pending requests live 7 days, so there is
  time. A form B page passes `kind` and `sas` on to form C.
- **Grants wait.** Grants for the MCP identity are fetched only during a request, so they must wait:
  `GRANT_RETENTION_DAYS=90`. If a grant outlives that, the sharer shares again.
- **Lost vault.** If the connect code or vault is lost, the private key is gone; habits-server
  expires the identity after `IDENTITY_RETENTION_DAYS` (12 months), friendships end with
  `identity_expired`, the user reconnects and the sharer shares again. The user can deregister
  voluntarily (`DELETE /identities/{id}`, `DELETE /friendships/{id}`) before deleting their vault;
  retention cleanup cannot, because it has no `blobKey`.
- **Rotation and revocation.** `access_revoked` becomes status `revoked` and `key_rotated` becomes
  `stale-key` in the MCP tools. A fresh grant for a known share (higher `keyRevision`) *updates* key
  and token in the vault instead of being rejected as a duplicate.
- **Invite links** no longer exist, so the MCP server gets shares only through grants; its
  `add_share` tool for invite links cannot work any more (mcp-as-friend.md).

## 14. Backward compatibility

- **Write requests are additive** (section 17): permission is off for everybody, apps offer it only with
  the feature `writes-v1`, and older readers ignore `permissions` and the metadata field `kind`.
- **Invite links are removed** (breaking change): `POST /shares/{id}/invites`,
  `POST /invites/{code}/redeem`, `GET /invite/{code}`, their error codes (`invite_not_found`,
  `invite_already_redeemed`, `invite_expired`) and `INVITE_TTL_DAYS` no longer exist; the endpoints
  answer `404`. Open invites cannot be redeemed any more.
- **Reader tokens from invites keep working.** Their rows stay, they read as before, the owner lists
  them (`source: invite`) and can remove them, and the retention rules apply to them. They end being
  useful at a key rotation (section 7.3).
- No data is dropped: the `invites` table stays, unused; its rows go with their share's tombstone.
- Old apps keep calling the other existing endpoints, but can neither invite nor accept invites.
  Responses only gain
  fields (`keyRevision`, extra reader fields, `features`), and reader requests of revoked tokens answer
  `401` with an extra `code`.
- A client checks `features` in the discovery answer before offering friends; an old server simply
  lacks the endpoints.
- The emoji verification is additive: old clients send no commitment or value and ignore the new
  response fields, old servers ignore the new request fields. Grants, pins and links keep their
  format (`sas=1` is an ignorable hint). Friends made before keep their verification state.
- Migrations are additive; existing shares get `key_revision = 1` and existing readers
  `key_revision = 1`, no identity.
- The naming rule (no legacy names outside the app) holds: only the new `improvemess-habits://`
  scheme and the `improvemess-habits-share:v1` context prefix are used; the legacy AAD prefix is not
  extended.
- `meta` and entries keep their `v1.` format; only grants use `g1.`. A future grant format uses
  `g2.`; parsers reject unknown prefixes.

## 15. Decisions, resolved open points and deviations

Taken as the project owner's decisions: two key pairs per device (X25519 and Ed25519) registered
together; fingerprint over both keys, 12 groups of 5 digits; single-use expiring friend code
(24 h) with confirmation and TOFU pinning; ephemeral X25519 plus HKDF-SHA256 plus AES-256-GCM
`g1.` grants; one grant per recipient device; no key backup, re-grant for recovery; unused identities
expire after 12 months; read-only permission by default, with an opt-in per friend and share to
request entries (section 17); friend graph metadata accepted and documented; the MCP
server as a friend with 90 days grant retention; revocation by removal and, for real exclusion,
rotation; machine-readable codes; the friends link.

Where this document goes beyond or differs from the proposal, and why:

| Topic | Choice | Reason |
| --- | --- | --- |
| AAD | `...:grant:{shareId}:{keyRevision}:{recipientFingerprint}` | The proposed AAD has no revision; without it an older grant could be replayed after a rotation and the server could relabel a grant. The key revision is the key id |
| Sender authenticity | A detached Ed25519 `grant-sig` over the grant | An anonymous sealed box lets a malicious server inject a key it knows. This is the reason the sharer needs a signing key at all |
| Fingerprint | SHA-256 twice with a counter, 60 bytes | One SHA-256 has too few bytes for 12 groups of 5 digits at full resolution |
| Friendships between persons | Root identity plus endorsed devices, verified on the client | "One grant per recipient device" needs the sharer to learn the friend's devices without trusting the server |
| Session tokens | One challenge signature returns a 15 minute bearer token | One signature per request is more code for every client and no extra security under TLS; the challenge is single use, bound to the URL |
| Link form | Two https forms plus a scheme | `/friend/<code>` lets the server render the state; form B is needed for hosts that are not the habits-server (the MCP server). The `s` in the proposed single form is kept for form B and C |
| Reader tombstones | Revoked and expired readers keep a hash row for 30 days | Needed to answer `access_revoked` and `reader_expired` instead of an anonymous 401 |
| `PUBLIC_URL` | Required when friends are enabled | Every signed message contains the server URL, which the server must know |
| Registered key pair per server | Optional reuse, MCP uses distinct pairs | Unlinkability across servers for those who want it; no protocol cost |
| Readers from earlier invite links on rotation | Become `key_rotated` until they connect as friends | They have no identity to grant to; rotation must cut them off |

No point of the proposal was found technically unsound.

Decisions on the emoji verification (#46):

| Topic | Choice | Reason |
| --- | --- | --- |
| Number and table | Seven of 64 emojis (42 bits), the Matrix SAS table | One online guess per human attempt makes 42 bits ample; the table is tested for distinctness and already translated |
| Commitment content | Server URL, issuer fingerprint and `rI`; not the code | The server assigns the code after receiving the commitment; the code is part of the emoji digest instead |
| Keys in the digest | Both fingerprints computed by the client | They cover all four public keys with about 199 bits and are what is pinned |
| Reveal | Own endpoint, before accept; also allowed on an accepted request | Both persons compare before the issuer decides; a lost response or a "compare later" must not strand the requester |
| Server checks | No verification of commitment or reveal | A server check adds no security (the server is the adversary) and clients check anyway |
| Accept without comparison | Allowed, friend stays unverified, warning before sharing | The persons are often not together when the request arrives; blocking would lead to rubber-stamping |
| Downgrade | Link hint `sas=1`, echo checks, notices; digits stay | A server cannot touch the link sent person to person, and the fallback is not weaker |
| Downgrade of one side | Not blocked, except when `sas=1` or an echo was promised | Older clients must keep working |
| Devices | Only the device that created the code (and the one that sent the request) shows emojis | The values are not synchronized between devices; others use digits |

### Work that follows from this document

- **habits-server:** #26 to #29, #31 and the landing page of #30 implement sections 4 to 9 and 11.
  The contract test in `src/openapi.test.ts` covers every new route.
- **lib-habits-share:** #20 (identity, fingerprint, signatures), #21 (grant seal and unseal, `grantAad`),
  #22 (inbox, redeem, session helpers), #23 (revoked, rotated), #24 (`parseFriendLink` for all three
  forms). All must pass the vectors.
- **Habits app and MCP server:** key storage, pinning UI, friends link handling, inbox sync, vault v2.
- **Emoji verification:** habits-server#47, lib-habits-share#35, habits#345 and #347,
  habits-connect#50.

## 16. Implementation notes (decisions taken while implementing habits-server)

Where the implementation had to choose, the smallest sensible decision was taken and is recorded
here. This section is part of the specification.

| Topic | Decision |
| --- | --- |
| `PUBLIC_URL` | Not enforced at startup (deployments that existed before have none). When it is empty, `{serverBaseUrl}` is derived from the request (`protocol://host` plus `BASE_PATH`, normalized as in 3.1), which is only correct behind a proxy that passes the right host and `TRUST_PROXY`. The server logs a warning at startup when `PUBLIC_URL` is empty. Operators of public servers **must** set it |
| Legacy discovery alias | `GET /.well-known/uhabits-server` answers exactly as before and has no `features`; only the new path gains `features: ["friends-v1"]` ("the legacy alias is untouched", 9.1) |
| Endorsement failures | Every endorsement failure (unknown or removed endorser, endorser of another person, wrong signature) answers `400 endorsement_invalid`, never `signature_invalid`, so a client can tell a bad endorsement from a bad registration proof. The unknown endorser is not told apart from a wrong signature, so an anonymous caller cannot probe identity ids |
| Check order of `POST /identities` | key shape and low-order check (`invalid_public_key`), registration proof (`signature_invalid`), `identity_exists`, then the endorsement and device limit, then the device token (`401` without code when unknown) |
| Low-order keys | X25519: a key is low-order if a Diffie-Hellman with a fixed private key yields all zeros (clamping makes this exact for the points of order dividing 8). Ed25519: the y coordinates of the points of order 1, 2, 4 and 8, or a key OpenSSL cannot import |
| Owner binding of a person | Stored on every device row of the person and kept equal. `PUT /identities/self/owner` for another owner than the bound one, and an endorsed registration that brings the device token of another owner, answer `409 owner_not_bound`. Binding the same owner again is a no-op. Several persons may be bound to the same owner |
| Removed devices | `DELETE /identities/{id}` deletes sessions and challenges and marks the row expired (`state: expired` in `GET /identities`); the public keys stay because friends may need the root key and endorsement chain. A removed or expired identity answers `410 identity_expired` on challenge requests; deleting it again is a no-op `204` |
| Order of devices | Devices are listed in registration order, so the root is always first |
| Failed-attempt limit | `RATE_LIMIT_SECRETS` counts the failed requests of `POST /identities/challenges` and `/sessions` (every non-2xx answer); registrations count every request against `RATE_LIMIT_IDENTITIES` |
| Expired sessions | An expired session token answers `401 session_expired` until the cleanup job forgets it one day after its expiry; afterwards the token is unknown (`401` without code) |
| Friend code limit | More than `MAX_FRIEND_CODES_PER_IDENTITY` open codes answer `429 rate_limited` (no dedicated code exists in section 10) |
| When is the code consumed | The code is consumed only when a request was created. A request that fails a check (`cannot_befriend_self`, `already_friends`, `friend_limit_reached`, pending cap) leaves the code usable. `DELETE /friend-codes/{codeId}` deletes only open codes; a used or expired code answers `friend_code_not_found` |
| Who owns requests | Codes belong to an identity, requests and friendships to persons. Any active device of the issuing person lists and decides incoming requests; any device of the requester person lists and cancels outgoing ones. The peer shown for a request is the identity that created the code (incoming: the identity that sent the request), so clients should create codes and requests with the root device, whose keys they pin. `GET /friendships` shows the fingerprint of the peer's root |
| `GET /friend-requests` | `direction` is optional (both when omitted). Decided and expired requests stay visible for `TOMBSTONE_RETENTION_DAYS`; `state` is `pending`, `accepted`, `declined`, `cancelled` or `expired` (a pending request past its expiry). The pending cap counts only unexpired pending requests of the issuer person |
| Request errors | A decided request answers `409 friend_request_not_pending`, an undecided expired one `410 friend_request_expired`; accepting a request whose requester identity was removed (its person lives on) answers `410 identity_expired`; removing the last device of a person cancels its pending requests |
| Friend limit | Checked for the requester when the request is created, and for both persons again at accept |
| Friendship devices | `endorsement` is `{ endorserIdentityId, signature }` (or `null` for the root) so a client can verify the chain; removed or expired devices stay in the list with `state: expired` |
| Friend names | `displayName` of a friendship peer is the label that person chose in its friend code (issuer) or request (requester); it is fixed for the friendship |
| Cleanup | Friend codes are deleted a day after their expiry, decided and expired requests and ended friendships after `TOMBSTONE_RETENTION_DAYS` |
| Grant upload | Needs the device token of the share's owner **and** a sending identity bound to that owner (`owner_not_bound` otherwise) that is part of the friendship. The sender signature (3.4) is verified against the registered key of that identity; the order of checks is: shape (`grant_invalid`), share (`share_not_found`, `share_ended`), sender (`identity_not_found`, `identity_expired`, `owner_not_bound`), friendship (`friendship_not_found`, `friendship_ended`), `key_revision_conflict`, then per grant the recipient (`identity_not_found` if it is no device of the peer person, `identity_expired`) and `signature_invalid`. The whole request is one transaction: one failure stores nothing |
| Emoji verification | Columns `friend_codes.sas_commitment` and `friend_requests.sas_commitment`, `sas_requester_nonce`, `sas_issuer_nonce` (the commitment is copied to the request, because the code row goes first). No own expiry or cleanup: the values go with their rows. A repeated reveal of the same value is `204`; the check order is: own incoming request (`friend_request_not_found`), state (`friend_request_expired`, `friend_request_not_pending`), `sas_unavailable`, `sas_already_revealed` |
| Grant shape | Exactly `g1.` plus 123 canonical base64url characters (92 bytes); the signature 86 characters. A wrong shape is `400 grant_invalid`. The server cannot check the sealed content and does not try |
| Pending grants per device | At most 200 undelivered grants per recipient device (the page size of the inbox); a further one answers `429 rate_limited`. A replacement of an existing grant for the same share does not count twice |
| Redeemed grants | Redeeming empties `sealed` and `signature` and keeps the row as a marker for `TOMBSTONE_RETENTION_DAYS`, so a second call answers `410 grant_already_redeemed` instead of `404`. An expired grant answers `410 grant_expired` for one more day after `expires_at` and is deleted then |
| Grants of an ended friendship or share, of an expired device | Deleted at once, so they answer `404 grant_not_found` |
| Reader created by a grant | `displayName` of the redeem body, else the label the recipient person chose in the friendship; a reader this device already had for the share is deleted (its token becomes unknown, #29 turns this into `access_revoked`) |
| Share `key_revision` | Column on `shares` (default 1); `GET /shares/{id}` returns it as `keyRevision`. Rotation itself is #29 |
| Revoked readers | A revoked reader (owner removal, `DELETE /shares/{id}/friends/{friendshipId}`, friend removal, re-grant) keeps only its token hash, key revision and `revoked_at`/`revoked_reason` (`access_removed`, `friendship_removed`, `identity_expired`, `regranted`); display name is cleared, it is not listed any more. Its token answers `401 access_revoked` for `TOMBSTONE_RETENTION_DAYS`, then it is unknown. The "reader not used" rule applies only to readers that are not revoked, so a tombstone cannot vanish early. This also holds for the removal of a reader from an earlier invite link (`DELETE /shares/{id}/readers/{readerId}`) |
| Revoking one friend | `DELETE /shares/{id}/friends/{friendshipId}` needs the device token of the share's owner, and the owner must be bound to one of the two persons (`owner_not_bound` otherwise, `friendship_not_found` for an unknown id). It deletes the pending grants of that friendship for the share and revokes the friendship's readers of the share. Idempotent: `204` also when nothing was left; an ended friendship that still exists is accepted |
| Friendship end and readers | Every end of a friendship (`removed` and `identity_expired`) revokes the readers of both directions (they carry the `friendship_id`) and deletes its grants. The reason is stored as `friendship_removed` or `identity_expired`; both answer `access_revoked` |
| Re-grant | Redeeming a grant revokes the earlier reader of the same device and share (reason `regranted`): its token answers `access_revoked` |
| `key_rotated` | Answered by `GET /shares/{id}` only; `DELETE /subscriptions/self` still works for a stale reader. The order of checks is the one of section 10: unknown token `401`, revoked `401`, stale `409` |
| Rotation request | `POST /shares/{id}/key-rotation` with `keyRevision` (at least 2, must be current + 1, else `key_revision_conflict`) and `meta` in the usual `v1.` shape. It replaces `meta`, deletes all entries, sets the new revision and advances the sync revision by one. Pending grants of older revisions stay (see 7.3); the sharer cannot upload new ones for the old revision any more (`key_revision_conflict`) |
| `reader_expired` | A reader removed by the "reader not used" rule becomes a tombstone like a revoked one (`revoked_reason` `expired`, display name cleared, not listed any more, cannot be revoked again). This needs no new column, so `readers.expired_at` of 9.6 does not exist. The tombstone period starts with the cleanup run that expires the reader. Readers deleted before this are simply unknown |
| Use of an identity | `last_used_at` is set at registration, at every successful session creation and at every authenticated identity request (including the inbox). Being named by a friend, resolving a code or having a reader read does not count. The cleanup job expires an identity whose `last_used_at` is `IDENTITY_RETENTION_DAYS` old |
| Expiring an identity | The same procedure as removing a device (`DELETE /identities/{id}`): sessions, challenges, open codes and grants addressed to it are deleted, the row is marked expired and stays. When it was the last active device of its person, all friendships of the person end with `identity_expired` and its pending requests are cancelled; friends see `state: ended, endedReason: identity_expired` and the peer device with `state: expired`. A sharer who tries to upload grants to such a friendship gets `410 identity_expired` (not `friendship_ended`); `GET /friendships/{id}` keeps answering `friendship_ended` |
| Deleting key rows | An expired identity row is deleted after `TOMBSTONE_RETENTION_DAYS` only if its person has no active device and no friendship, request, reader or pending grant refers to it. Until then friends can still verify endorsement chains. Readers keep their `identityId`, so a grant reader is not mistaken for a reader from an earlier invite link |
| Readers of an expired identity | Revoked when its friendship ends (last device of the person). While the person has another active device they are not revoked: the reader rule of section 11 applies, and the use of the identity counts as use of a grant reader, so the reader of a device that logs in often is not deleted although the token itself was not used |
| Retention of unredeemed grants | `GRANT_RETENTION_DAYS` (90) is independent of the identity: a grant waits in the inbox of an identity that is used at least once within `IDENTITY_RETENTION_DAYS`. With the defaults an MCP server that only fetches its inbox during a user request neither loses its identity nor its grants within 90 days |

## 17. Write requests and acknowledgements

A friend (a person or a connected service, there is no difference in protocol, permission or checks) can
record an entry in a shared habit. The server only relays; **the owner's device decides**. The friend
sends a **write request**, the owner's device answers with an **acknowledgement**. Both are sealed with
the share key **and** signed with a device identity: every reader has the share key, so only the
signature says who wrote. Nothing here changes what a reader token can do.

### 17.1 Permission

- Per friendship and share, **off by default**. The owner's app keeps the authoritative list; the
  server's copy is a gate against spam and a hint for the friend.
- The owner also chooses the **days** that may be written: the number of days ending with the owner's
  today, `2..7`, default `2` (today and yesterday). Only the owner's app knows this number; neither
  the server nor the sender learns it. A sender offers today and yesterday by default, may go back up
  to 7 days and handles `rejected` with the reason `date`.
- The permission belongs to the friendship, so it covers every device that chains to the friend's
  pinned root and has a reader for the share. Removing access, the friendship, the share or the
  identity removes it; a key rotation does not.

### 17.2 Habit kind in the metadata

The plaintext of `meta` gains the optional field `kind`. It says what an entry is; `type` and all
other fields stay as they are.

| `kind` | When (the first that applies) | `type` |
| --- | --- | --- |
| `YES_NO` | yes/no habit, also a habit to quit | `YES_NO` |
| `TIME_OF_DAY` | entries are a time of day | `NUMERICAL` |
| `DURATION` | entries are a duration in minutes (also record only, see `recordOnly`) | `NUMERICAL` |
| `RECORD_ONLY` | a number without a target | `NUMERICAL` |
| `MEASURABLE` | a number with a target | `NUMERICAL` |

Without `kind` a reader derives it: `type: YES_NO` is `YES_NO`, `NUMERICAL` is `RECORD_ONLY` if
`recordOnly` is true and `MEASURABLE` otherwise. A writer offers no write controls for an unknown
`kind`.

### 17.3 Write request

Plaintext (UTF-8 JSON; receivers ignore unknown fields and reject another `v`; the order of fields is
not significant):

```json
{
  "v": 1,
  "requestId": "3f2a9c1e-7b4d-4e8a-9c2f-5a6b7c8d9e0f",
  "shareId": "9f8e7d6c-5b4a-4f3e-a2d1-c0b9a8f7e6d5",
  "keyRevision": 2,
  "date": "2026-12-12",
  "op": "set",
  "state": "YES",
  "timeOfDay": 435,
  "createdAt": "2026-12-12T07:20:00.000Z",
  "expiresAt": "2026-12-19T07:20:00.000Z"
}
```

| Field | Rule |
| --- | --- |
| `requestId` | Lowercase UUID v4, drawn once per intended write and reused for every retry |
| `shareId`, `keyRevision`, `requestId` | Equal to the values outside the ciphertext, otherwise the request is invalid |
| `date` | `YYYY-MM-DD`, a calendar day of the owner |
| `op` | `set` replaces the entry of the day; `add` adds an amount to it |
| `state` | `YES`, `NO`, `UNKNOWN` (clear the entry) or `VALUE`; there is no `SKIP` |
| `value` | JSON number, present exactly for `VALUE`, in the unit of the shared entries, `0 <= value <= 1000000` |
| `timeOfDay` | Optional integer `0..1439`, minutes since midnight at which the habit was done. Only with `YES` or `VALUE`, never for `TIME_OF_DAY`. The owner uses it as given and never fills in the time of applying |
| `createdAt`, `expiresAt` | ISO 8601 with offset; `createdAt < expiresAt <= createdAt + 7 days` |

| `kind` | `op: set` | `op: add` |
| --- | --- | --- |
| `YES_NO` | `YES`, `NO`, `UNKNOWN` | not allowed |
| `MEASURABLE`, `RECORD_ONLY` | `VALUE`, `UNKNOWN` | `VALUE` with `value > 0` |
| `DURATION` (`value` = minutes) | `VALUE`, `UNKNOWN` | not allowed |
| `TIME_OF_DAY` (`value` = integer `0..1439`, minutes since midnight) | `VALUE`, `UNKNOWN` | not allowed |

For habits to quit, `YES` means the day was a success (abstained) and `NO` a relapse. Notes, habit
settings and pauses cannot be written.

**Sealing** uses the format of `meta` and entries: `payload = "v1." + base64url(nonce (12) ||
AES-256-GCM ciphertext || tag (16))`, without padding, key = share key of `keyRevision`, random nonce,
and

```text
AAD = improvemess-habits-share:v1:write:{shareId}:{keyRevision}:{requestId}
```

**Signature** with the Ed25519 key of the sending device (`LF` = `0x0A`, no trailing newline, encodings
as in section 3.1):

```text
message = "improvemess-habits-share:v1:write-sig" LF {serverBaseUrl} LF {shareId} LF {keyRevision}
          LF {senderFingerprint} LF {ownerFingerprint} LF {requestId} LF {payload}
```

`{senderFingerprint}` is the signing device, `{ownerFingerprint}` the fingerprint of the owner's
**person** (the root the sender has pinned), because every device of the owner may answer.

### 17.4 Applying a request (owner's device)

The request is checked in this order. The first matching line decides.

1. The sender device does not chain to the pinned root of the friend, the pin has a changed key, or
   the signature does not verify: **ignore** it (no acknowledgement, it expires on the server).
2. The `requestId` was processed already: do not apply again, send the stored answer again.
3. `rejected`, with the first matching `reason` of the table below.
4. `expired`: now is after `expiresAt`.
5. `superseded` (`set` only): a `set` of the same friend with a later `createdAt` was applied to this
   date. Requests are processed in `createdAt` order.
6. `conflict`: **the owner's entry wins.** `set` (clearing included) applies only if the day has no
   entry, or its entry was written by the same friend and not changed since. `add` applies to any
   day except a skipped one and only ever increases the total.
7. Otherwise apply it: `applied`. The owner can undo; undo restores the previous entry if the day still
   holds what the request wrote, and answers `undone`.

"No entry" means no manual entry: automatic check marks do not block a write.

| `reason` of `rejected` | Meaning | What the sender shows |
| --- | --- | --- |
| `key_rotated` | `keyRevision` of the request is not current | other |
| `invalid` | Does not open, or breaks a rule of 17.3 | other |
| `not_allowed` | No permission for this friendship and share | no permission |
| `habit_archived` | The habit is archived | other |
| `date` | In the future, before `historyStart` or older than the allowed days | date |
| `limit_reached` | The app's limit of applied writes per friend and day | other |

### 17.5 Acknowledgement

```json
{ "v": 1, "requestId": "3f2a9c1e-7b4d-4e8a-9c2f-5a6b7c8d9e0f", "status": "applied", "appliedValue": 2.5 }
```

| Field | Rule |
| --- | --- |
| `status` | `applied`, `rejected`, `conflict`, `superseded`, `expired` or `undone` |
| `reason` | Required with `rejected`, absent otherwise: a code of 17.4. Senders treat unknown codes as "other" |
| `appliedValue` | Only with `applied` of a `VALUE` request: the value of the day afterwards (for `add` the new total) |

Sealed like the request, with the share key of the **current** revision at the time of answering
(`keyRevision` of the acknowledgement, which may be newer than that of the request):

```text
AAD = improvemess-habits-share:v1:write-ack:{shareId}:{keyRevision}:{requestId}

message = "improvemess-habits-share:v1:write-ack-sig" LF {serverBaseUrl} LF {shareId} LF {keyRevision}
          LF {ownerDeviceFingerprint} LF {senderFingerprint} LF {requestId} LF {payload}
```

`{ownerDeviceFingerprint}` is the signing device of the owner, `{senderFingerprint}` the device that
sent the request.

The sender **accepts an acknowledgement only** if the signing device chains to the pinned root of the
owner, the signature verifies over the values of its own request, the payload opens and the inner
`requestId` matches. Anything else counts as no answer. `undone` is final: a sender that has seen it
never goes back to `applied`.

### 17.6 API

The discovery answer gains the feature `writes-v1`.

| Method and path | Auth | Purpose | Issue |
| --- | --- | --- | --- |
| `PUT /api/v1/shares/{shareId}/friends/{friendshipId}/write` | device | Allow writing. No body; repeating it is harmless. `204` | #53 |
| `DELETE /api/v1/shares/{shareId}/friends/{friendshipId}/write` | device | Forbid writing, drops the friend's pending requests. `204`, also if not allowed before | #53, #54 |
| `POST /api/v1/shares/{shareId}/write-requests` | session | Submit a request | #54 |
| `GET /api/v1/shares/{shareId}/write-requests` | session | The caller's own requests of the share with their answers | #54 |
| `GET /api/v1/write-requests?state=pending` | device | Pending requests of all shares of the owner, oldest first, at most 200 | #54 |
| `POST /api/v1/write-requests/{writeRequestId}/ack` | device | Answer a request | #54 |

- Ownership checks of the permission endpoints are those of
  `DELETE /shares/{shareId}/friends/{friendshipId}` (section 16); `PUT` also needs an active friendship
  (`friendship_ended`). The permission is also removed with the friend's last reader of the share.
- `GET /api/v1/shares/{shareId}` with a reader token gains `permissions`, `["read"]` or
  `["read", "write"]`, a hint for the friend's interface.
- **Submit** body `{ requestId, keyRevision, payload, signature }`, `payload` at most 1024 characters.
  It needs an identity with a reader of this share that is not revoked, was created by a grant of the
  current revision, and whose friendship has the permission. `201` with the request as listed below.
  Repeating a `requestId` as the same identity returns `200` with the stored request and changes
  nothing. Checks in this order: shape (plain `400`), repeated `requestId` (`request_id_conflict` for
  another identity), `share_ended`, `write_not_allowed` (also for an unknown share), `key_rotated`,
  `signature_invalid` (the server verifies 17.3 with the sender's registered key and the owner
  person's root), `rate_limited` (pending or hourly limit of section 11).
- **Sender list** `{ "writeRequests": [...] }`, each
  `{ writeRequestId, requestId, shareId, keyRevision, payload, signature, state: "pending" | "acked",
  createdAt, ack: null | { keyRevision, signerIdentityId, payload, signature, ackedAt } }`.
  `createdAt` and `ackedAt` are server times. The list needs only the session, also after the permission
  ended.
- **Owner list** `{ "writeRequests": [...] }`, each `{ writeRequestId, requestId, shareId, friendshipId,
  senderIdentityId, keyRevision, payload, signature, createdAt }`. `state=pending` is the only value.
- **Answer** body `{ signerIdentityId, keyRevision, payload, signature }`; `204`. The signing identity
  must be active, bound to the owner of the share and part of the friendship of the request
  (`owner_not_bound` otherwise), `keyRevision` must be current (`key_revision_conflict`), and the
  server verifies the signature (`signature_invalid`). **The first answer wins.** Only the identity
  that gave it may replace it (that is how `undone` arrives); others get `write_already_acked`.
- The server deletes pending requests when the permission or the friend's access is removed, the
  friendship or share ends, the sending identity is removed or expires, and at a key rotation.
  Acknowledged ones stay until retention (section 11) or the end of the share or friendship. A request
  that disappears from the sender list without an answer was not applied as far as the sender knows;
  after a new grant it may submit the same `requestId` again.

### 17.7 Test vectors

`writeRequest` and `writeAck` in [link-less-sharing-vectors.json](link-less-sharing-vectors.json) use
the sharer as owner, the recipient as sender and the share, revision and share key of `grant`. Each has
the plaintext, AAD, nonce, payload, signed message and signature, `negativeSignature` cases (another
server, share, revision, owner, sender, request id, payload, label or signer; none may verify) and
`negativeOpen` cases (none may open). Implementations **must pass them** before release.
