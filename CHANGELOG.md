# Changelog

All notable changes to this project will be documented in this file.

<!-- next-header -->

## [Unreleased] - ReleaseDate

### Features

- Add additive `*_with_rng` variants to every key-generation entry point
  (`Account::new`, `Account::generate_one_time_keys`,
  `Account::generate_fallback_key`, `Account::create_inbound_session`,
  `Account::create_outbound_session`, `Account::to_dehydrated_device`,
  `Session::encrypt`, `Session::decrypt`, `Session::next_message_key`,
  `Sas::new`, `GroupSession::new`, `Ecies::new`, `Ecies::with_info`,
  `PkEncryption::encrypt`, `HpkeRecipientChannel::new`,
  `HpkeRecipientChannel::with_info`, `HpkeSenderChannel::establish_channel`,
  `UnidirectionalRecipientChannel::establish_bidirectional_channel`, plus the
  `Curve25519Keypair`/`Curve25519SecretKey`/`Ed25519Keypair`/
  `Ed25519SecretKey`/`PkDecryption` constructors). These accept a
  caller-supplied `impl CryptoRng` so randomness can be injected for
  deterministic testing, reproducible builds and custom/hardware entropy
  sources. The existing methods now use `SysRng` (the OS RNG) instead of the
  thread-local RNG. ([#379](https://github.com/matrix-org/vodozemac/pull/379),
  [#409](https://github.com/matrix-org/vodozemac/pull/409))

## [0.12.0] - 2026-12-02

### Features

- **BREAKING** The `TryFrom<&str>` implementations for `olm::Message`,
  `PreKeyMessage`, `MegolmMessage`, `SessionKey`, and `ExportedSessionKey` have
  been changed to `FromStr` implementations.
  ([#433](https://github.com/matrix-org/vodozemac/pull/433))
- The minimally supported Rust version was bumped to 1.96.0.
  ([#424](https://github.com/matrix-org/vodozemac/pull/424))
- Add `Session::from_root_key_material_inbound()`, behind the `low-level-api`
  feature, the receiving counterpart of `Session::from_root_key_material()`. It
  builds the session that decrypts the first messages of a sender whose root
  and chain keys were derived outside of Olm.
  ([#442](https://github.com/matrix-org/vodozemac/pull/442))
- Add `Account::curve25519_secret_key()` and `Account::find_one_time_key()`,
  behind the `low-level-api` feature, so that a handshake run outside of Olm can
  use the account's identity key and its one-time or fallback keys.
  ([#442](https://github.com/matrix-org/vodozemac/pull/442))

## [0.11.2] - 2026-11-05

### Security fixes

- Fix a panic in `Ed25519PublicKey::from_base64()` and
  `Ed25519SecretKey::from_base64()` when decoding malformed input. Previously,
  both functions panicked if the input decoded to 31 or 33 bytes instead of the
  expected 32.
  ([#453](https://github.com/matrix-org/vodozemac/pull/453)) (Medium,
  [GHSA-pqp6-f7wc-6498](https://github.com/matrix-org/vodozemac/security/advisories/GHSA-pqp6-f7wc-6498))
- Enable the `zeroize` feature on the RustCrypto crates that vodozemac depends
  on. Without it, sensitive data in those crates was not fully zeroized.
  ([#448](https://github.com/matrix-org/vodozemac/pull/448)) (Low,
  [GHSA-mxcm-mrw6-c446](https://github.com/matrix-org/vodozemac/security/advisories/GHSA-mxcm-mrw6-c446))
- Zeroize the output of the Olm root key ratchet after use. Previously, each
  ratchet step left a copy of the new root key and chain key in freed heap
  memory.
  ([#446](https://github.com/matrix-org/vodozemac/pull/446)) (Low,
  [GHSA-v27v-f96q-qhjq](https://github.com/matrix-org/vodozemac/security/advisories/GHSA-v27v-f96q-qhjq))

### Bug fixes

- Expand the per-message Olm and Megolm cipher keys directly into a
  heap-allocated value instead of using an intermediate stack value, which
  could leave key material behind on the stack.
  ([#447](https://github.com/matrix-org/vodozemac/pull/447))

## [0.11.1] - 2026-09-30

### Bug fixes

- Fixed the HPKE check code derivation to match MSC4388. The exporter info is
  now the byte concatenation `"MATRIX_QR_CODE_LOGIN_CHECKCODE" || Gp || Sp`
  using the raw public keys, instead of `|`-separated base64-encoded keys. Check
  codes are not compatible with those produced by vodozemac 0.11.0.
  ([#425](https://github.com/matrix-org/vodozemac/pull/425))

## [0.11.0] - 2026-09-11

### Features

- **BREAKING** Bumped the minimal supported Rust version to 1.89 as the AES
  crate requires this Rust version.
  ([#399](https://github.com/matrix-org/vodozemac/pull/399))
- **BREAKING** Bump the Base64 crate version. This changes the
  `DecodeError::InvalidLastSymbol` error variant from a tuple variant to a
  struct variant. This type is contained inside the `KeyError::Base64Error` enum
  variant. ([#399](https://github.com/matrix-org/vodozemac/pull/399))
- **BREAKING** Added support for Hybrid Public Key Encryption (HPKE) to enable
  standards-based public-key encryption in Matrix. The implementation uses
  X25519 for key encapsulation (KEM) and ChaCha20-Poly1305 for authenticated
  encryption (AEAD). This modifies the `CheckCode::to_digit()` method. The
  method now takes an argument controlling if a leading zero is allowed in the
  resulting digits. ([#377](https://github.com/matrix-org/vodozemac/pull/377))
- Add a new default-enabled `precomputed-tables` feature flag which controls
  curve25519-dalek's precomputed base-point tables. Size-sensitive builds can
  now disable the default features to drop roughly 40 KB of lookup tables from
  the final binary, at the cost of slower key generation and Ed25519 signing.
  ([#369](https://github.com/matrix-org/vodozemac/pull/369))
- Add a new `olm::Session` constructor which allows the 3DH step to be skipped.
  ([#341](https://github.com/matrix-org/vodozemac/pull/341))

### Bug fixes

- Fix an off-by-one error in the one-time key id counter in
  `Account::from_libolm_pickle()`, which caused the first
  `generate_one_time_keys()` call after an import to overwrite the newest
  imported one-time key. If that key had already been published, pre-key
  messages using it could no longer be decrypted.
  ([#382](https://github.com/matrix-org/vodozemac/issues/382))

## [0.10.0] - 2026-04-13

### Features

- [**BREAKING**] Support for SessionConfig::V2 has been moved behind the
  `experimental-session-config` feature flag.
  ([#300](https://github.com/matrix-org/vodozemac/pull/300)).
- [**BREAKING**] The `Curve25519SecretKey.diffie_hellman()` method now returns
  an `Option`. This change makes the `Account::create_outbound_session()` and
  `Session::encrypt()` methods fallible. Thanks @soatok for raising.
  ([#298](https://github.com/matrix-org/vodozemac/pull/298)).
- [**BREAKING**] Remove the `strict-signatures` feature flag. Strict Ed25519
  signature checking is now the default. Support for non-strict signature
  verification has been removed. This will not affect honestly generated
  signatures but could start newly rejecting maliciously generated signatures.
  ([#299](https://github.com/matrix-org/vodozemac/pull/299)).

### Bug fixes

- [**BREAKING**] The `Account::create_inbound_session()` method now requires a
  `SessionConfig` as the first argument.
  ([#300](https://github.com/matrix-org/vodozemac/pull/300)).
- [**BREAKING**] The `default()` implementations for `olm::SessionConfig` and
  `megolm::SessionConfig` have been updated to generate a version 1
  `SessionConfig`
  ([#287](https://github.com/matrix-org/vodozemac/pull/287)).

## [0.9.0] - 2025-01-31

### Features

- Added support for
  [MSC3814](https://github.com/matrix-org/matrix-spec-proposals/pull/3814/),
  allowing users to export an Olm Account in a serialized format. The serialized
  account can be uploaded to a server for safekeeping until needed.

## [0.8.1] - 2024-10-08

### Bug fixes

- Fix the compilation when the default features are disabled

## 0.8.0 - 2024-09-20

### Features

- Apply the const keyword to many methods
  ([#167](https://github.com/matrix-org/vodozemac/pull/167)).

- [**BREAKING**] The `Account::sign()` method now accepts an `impl AsRef<[u8]>`
for the message instead of a `&str`. This has been streamlined to be like
most of our other methods accepting a message to be encrypted. This
change is mostly backwards compatible as the method will continue to
accept a string.

The `OlmMessage::from_parts()` and `OlmMessage::to_parts()` methods now accept
and return an `&[u8]` and `Vec<u8>` exclusively for the ciphertext. The
`base64_encode()` and `base64_decode()` methods can be used to achieve the
previous behavior ([#176](https://github.com/matrix-org/vodozemac/pull/176)).

- Add support for the libolm PkEncryption feature. This allows Matrix clients to
implement the
[m.megolm_backup.v1.curve25519-aes-sha2](https://spec.matrix.org/v1.11/client-server-api/#backup-algorithm-mmegolm_backupv1curve25519-aes-sha2)
room key backup algorithm. Please note that this algorithm contains a critical
flaw and should only be used for compatibility reasons
([#171](https://github.com/matrix-org/vodozemac/pull/171))
([#180](https://github.com/matrix-org/vodozemac/pull/180)).

### Refactor

- Remove the pkcs7 crate from the list of dependencies
  ([#164](https://github.com/matrix-org/vodozemac/pull/164)).

- Remove Debug implementations for the libolm compat structs
  ([#184](https://github.com/matrix-org/vodozemac/pull/184)).

## 0.7.0 - 2024-07-17

### Features

- Add an [Elliptic Curve Integrated Encryption
  Scheme](https://en.wikipedia.org/wiki/Integrated_Encryption_Scheme). This
  scheme can be used to establish a secure _ephemeral_ encrypted channel, in
  situations for which Olm may be unsuitable due to complexity or the
  unavailability of long-term identity keys. There is also support for
  out-of-band authentication of the receiver side. The scheme was designed
  primarily for purposes of implementing Matrix QR code login.
  ([#151](https://github.com/matrix-org/vodozemac/pull/151)).

### Security

- Use a constant-time Base64 encoder for secret key material to mitigate
side-channel attacks leaking secret key material
([#156](https://github.com/matrix-org/vodozemac/pull/156)) (Low,
[CVE-2024-40640](https://www.cve.org/CVERecord?id=CVE-2024-40640),
[GHSA-j8cm-g7r6-hfpq](https://github.com/matrix-org/vodozemac/security/advisories/GHSA-j8cm-g7r6-hfpq)).

## [0.6.0] - 2024-05-06

### Security fixes

- Re-enable zeroization in the Dalek crates
([#130](https://github.com/matrix-org/vodozemac/pull/130)) (Low,
[CVE-2024-34063](https://www.cve.org/CVERecord?id=CVE-2024-34063),
[GHSA-c3hm-hxwf-g5c6](https://github.com/matrix-org/vodozemac/security/advisories/GHSA-c3hm-hxwf-g5c6))

### Features

- Track the number of Diffie-Hellman ratchet advances in the Olm Session. This
  number is useful only for debugging purposes and will be included in the Debug
  output of the Olm `Session`
  ([#134](https://github.com/matrix-org/vodozemac/pull/134)).

### Testing

- Add mutation tests ([#136](https://github.com/matrix-org/vodozemac/pull/136))
  ([#138](https://github.com/matrix-org/vodozemac/pull/138))
  ([#140](https://github.com/matrix-org/vodozemac/pull/140))
  ([#139](https://github.com/matrix-org/vodozemac/pull/139))
  ([#144](https://github.com/matrix-org/vodozemac/pull/144))
  ([#143](https://github.com/matrix-org/vodozemac/pull/143)), special thanks to
  [Johannes Marbach](https://github.com/Johennes) for that.
- Enable mutation tests on CI
  ([#147](https://github.com/matrix-org/vodozemac/pull/147)).

## [0.5.1] - 2024-02-05

### Features

- Include the ratchet key in the Debug output of the Session

## [0.5.0] - 2023-10-06

### Features

- Add support for exporting an Account to a libolm pickle
  ([#111](https://github.com/matrix-org/vodozemac/pull/111))
- Add base64 decoding and encoding methods to the public interface
  ([#112](https://github.com/matrix-org/vodozemac/pull/112))

## [0.4.0] - 2023-05-31

### Bug fixes

- Use the next key id from the libolm pickle instead of guessing

### Features

- Add a prettier display/debug implementation for Ed25519Signature
- Introduce an upgrade method to the InboundGroupSession struct
- Expose the version of vodozemac
- Make Debug representation of the public key types prettier
- Add a method to calculate the Session ID from a pre-key message
- [**breaking**] Return the created and discarded one-time keys when generating
new ones ([#100](https://github.com/matrix-org/vodozemac/pull/100))
- [**breaking**] Return the fallback key which was removed when generating a new
one
- Expose the build-time git commit hash and description as static vars
- Expose the Curve25519SecretKey type

### Refactor

- Rename the key_id field to next_key_id for clarity
- Use the matrix-pickle crate for libolm unpickling support

### Testing

- Ensure signing_key_verified is handled when upgrading.

## [0.3.0] - 2022-09-13

### Bug fixes

- Accept a byteslice for the pickle key
- Hide the remove_one_time_key method
- Abort unpickling if we have too many one-time keys
- Use overflowing addition when incrementing key ids

### Documentation

- Fix some typos and improve the InboundGroupSession docs
- Clarify wording in OTK comment

### Features

- Add Debug and PartialEq implementations to MegolmMessage
- Add a bunch of missing Eq imlpementations
- Add TryFrom implementations for session keys
- Allow GroupSessions to be unpickled from libolm pickles
- Encode/decode bytes directly in Olm (no string wrapping)
- Encode/decode bytes directly in megolm (no string wrapping)
- Allow megolm messages to be cloned
- Add a method to check if two inbound group sessions are connected
- Add a method to compare two inbound group sessions
- Add support to not truncate MAC tags when encrypting messages
- Implement Display for the public key types
- Implement zeroize for the SessionKey

### Refactor

- Remove the encoded public key from the curve25519 types
- Remove the encoded public key methods
- Remove the encoded one-time keys method
- Create a LibolmEd25519Keypair struct
- Move the libolm RatchetPickle to a common module
- Move the libolm unpickling structs out of the method
- Improve the Debug implementation for SessionKeys
- Refrain from repeating method call.
- Group the session key methods correctly
