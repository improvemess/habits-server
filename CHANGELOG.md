## [2.5.0](https://github.com/improvemess/habits-server/compare/v2.4.0...v2.5.0) (2026-12-12)

### Features

* relay write requests and acknowledgements ([#57](https://github.com/improvemess/habits-server/issues/57)) ([70487b4](https://github.com/improvemess/habits-server/commit/70487b4c87a997bae1942dd5575fe751a44c33f5))

## [2.4.0](https://github.com/improvemess/habits-server/compare/v2.3.0...v2.4.0) (2026-12-12)

### Features

* per-friend write permission on a share ([#55](https://github.com/improvemess/habits-server/issues/55)) ([6c966af](https://github.com/improvemess/habits-server/commit/6c966af346d5a634bafc741ee1344cf0b9eaab16))

## [2.3.0](https://github.com/improvemess/habits-server/compare/v2.2.0...v2.3.0) (2026-12-12)

### Features

* friends link landing page in the new design ([#51](https://github.com/improvemess/habits-server/issues/51)) ([069cba4](https://github.com/improvemess/habits-server/commit/069cba4e5857de671553d7d00db166eff3b6ccf2))

## [2.2.0](https://github.com/improvemess/habits-server/compare/v2.1.0...v2.2.0) (2026-12-12)

### Features

* relay commitment and reveal for the emoji verification ([#50](https://github.com/improvemess/habits-server/issues/50)) ([4ae17e1](https://github.com/improvemess/habits-server/commit/4ae17e1a8a543660de8ca9450f7cd82f2c4d2b2d)), closes [#47](https://github.com/improvemess/habits-server/issues/47)

## [2.1.0](https://github.com/improvemess/habits-server/compare/v2.0.0...v2.1.0) (2026-12-12)

### Features

* answer reader_expired for readers removed by retention ([#43](https://github.com/improvemess/habits-server/issues/43)) ([a58ac9f](https://github.com/improvemess/habits-server/commit/a58ac9fe925fba5c7f6156bf2c4329e8eaac7a9e))
* pass the kind=mcp hint of friends links on to the app ([#44](https://github.com/improvemess/habits-server/issues/44)) ([971d3c7](https://github.com/improvemess/habits-server/commit/971d3c7f6d6d1c92603b85ba941645e80baa4b33))
* revoke readers when a friendship ends with identity_expired ([#41](https://github.com/improvemess/habits-server/issues/41)) ([367f293](https://github.com/improvemess/habits-server/commit/367f2930c2f4d84fcc23149cfb1c29de1bd1494f))
* serve /.well-known/assetlinks.json for Android App Links ([#45](https://github.com/improvemess/habits-server/issues/45)) ([06267ab](https://github.com/improvemess/habits-server/commit/06267ab107953ac8565289aee849e2cfa8b73962))

## [2.0.0](https://github.com/improvemess/habits-server/compare/v1.8.0...v2.0.0) (2026-12-12)

### ⚠ BREAKING CHANGES

* POST /api/v1/shares/{shareId}/invites, POST /api/v1/invites/{code}/redeem,
the landing page /invite/{code} and INVITE_TTL_DAYS are removed. Reader tokens issued for
invites keep working and can still be revoked; no data is dropped.

Co-authored-by: Oliver Lorenz <oliver.lorenz@example.com>
Co-authored-by: Claude Sonnet 5.5 <noreply@anthropic.com>

### Features

* remove habit invite links, friends and grants are the only way to share ([#40](https://github.com/improvemess/habits-server/issues/40)) ([f4a9cac](https://github.com/improvemess/habits-server/commit/f4a9cacfdcfd61a89107061ec44469d046b05a59))

## [1.8.0](https://github.com/improvemess/habits-server/compare/v1.7.0...v1.8.0) (2026-12-11)

### Features

* expire unused identity keys and orphaned friendships ([409ff27](https://github.com/improvemess/habits-server/commit/409ff27ecde9f41eb39182966821fe25e840a24c)), closes [#31](https://github.com/improvemess/habits-server/issues/31)

## [1.7.0](https://github.com/improvemess/habits-server/compare/v1.6.0...v1.7.0) (2026-12-11)

### Features

* revoke a friend's access and rotate the share key ([2ac4021](https://github.com/improvemess/habits-server/commit/2ac4021d92b8c47c50bda33f42dba9ed210e7ace)), closes [#29](https://github.com/improvemess/habits-server/issues/29)

## [1.6.0](https://github.com/improvemess/habits-server/compare/v1.5.0...v1.6.0) (2026-12-11)

### Features

* friends link landing page at /friend/{code} ([ca1119f](https://github.com/improvemess/habits-server/commit/ca1119f4580c8aac48c9c7a19cb854f9f6c0297c)), closes [#30](https://github.com/improvemess/habits-server/issues/30)

### Bug Fixes

* do not export languageOf of the landing page helpers ([8408bd8](https://github.com/improvemess/habits-server/commit/8408bd818948bc37b943cf8b9aacca7ecd9148bb))

## [1.5.0](https://github.com/improvemess/habits-server/compare/v1.4.0...v1.5.0) (2026-12-11)

### Features

* grants inbox with per-friend reader tokens ([#35](https://github.com/improvemess/habits-server/issues/35)) ([4e40d9f](https://github.com/improvemess/habits-server/commit/4e40d9fc54e2441e49d5ecdd43825a3c43a49b5b)), closes [#28](https://github.com/improvemess/habits-server/issues/28)

## [1.4.0](https://github.com/improvemess/habits-server/compare/v1.3.0...v1.4.0) (2026-12-11)

### Features

* friend codes, requests and friendships ([#34](https://github.com/improvemess/habits-server/issues/34)) ([8133e54](https://github.com/improvemess/habits-server/commit/8133e5451b337bac6541bd55deeeb48881a47f19))

## [1.3.0](https://github.com/improvemess/habits-server/compare/v1.2.0...v1.3.0) (2026-12-11)

### Features

* identities with challenge-signature authentication ([#33](https://github.com/improvemess/habits-server/issues/33)) ([ab1d03d](https://github.com/improvemess/habits-server/commit/ab1d03df450fbcb7aebf6d483268143a5daab1c2))

## [1.2.0](https://github.com/improvemess/habits-server/compare/v1.1.0...v1.2.0) (2026-12-11)

### Features

* add machine-readable error codes to invite redemption failures ([#23](https://github.com/improvemess/habits-server/issues/23)) ([96f2bb8](https://github.com/improvemess/habits-server/commit/96f2bb860344f72f89212b4d08d28da9ab0dfea2))

## [1.1.0](https://github.com/improvemess/habits-server/compare/v1.0.1...v1.1.0) (2026-12-11)

### Features

* rename to Improvemess Habits with new discovery path and habits.db ([#18](https://github.com/improvemess/habits-server/issues/18)) ([315320d](https://github.com/improvemess/habits-server/commit/315320ded69410058cbf7a514082770922b2ae7a)), closes [improvemess/habits-share-server#6](https://github.com/improvemess/habits-share-server/issues/6)

## [1.0.1](https://github.com/improvemess/habits-server/compare/v1.0.0...v1.0.1) (2026-11-24)

### Bug Fixes

* accept the versioned ciphertext format of the app ([#9](https://github.com/improvemess/habits-server/issues/9)) ([1587b31](https://github.com/improvemess/habits-server/commit/1587b31d7522513e221abec28988a6090468715f)), closes [improvemess/habits#30](https://github.com/improvemess/habits/issues/30)

## 1.0.0 (2026-11-24)

### Features

* sharing server with owners, devices, shares, invites and cleanup ([#4](https://github.com/improvemess/habits-server/issues/4)) ([50098ff](https://github.com/improvemess/habits-server/commit/50098ff7f5794f7007cdef03e51aa8e86161f5dd)), closes [#1](https://github.com/improvemess/habits-server/issues/1) [#2](https://github.com/improvemess/habits-server/issues/2) [#3](https://github.com/improvemess/habits-server/issues/3)
