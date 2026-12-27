//! Split-factor offline recovery kit renderer and decoder (zero plaintext `holder_seed` PDFs): default zero-secret `C-KIT-COMPANION-SHEET` (WCAG 2.2 AA printable HTML/PDF and identical structured UTF-8 CLI/`IC-10` parity + anti-reset warning + blank analog ink passphrase box) and optional `C-KIT-ENCRYPTED-PAPER-QR` (lossless encrypted binary record for QR v12–16 EC M/Q + pure-Rust `<= 65`-char chunked BIP-350 Bech32m `0x2bc830a3` + blank analog passphrase box), paired with coverage-guided fuzz target `offline_kit` (`fuzz/fuzz_targets/offline_kit.rs`).
//!
//! Cross-references:
//! - Intra-package: [`crate::error`], [`crate::recovery_bundle`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`]
//! - Cryptographic inner port: [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`]
//!
//! This in-process offline-kit folder sits above [`crate::error`] and [`crate::recovery_bundle`] inside `concrete-identity-stage` with zero sibling-concrete, peer-stage, OS-filesystem, print-spooler, or third-party Bech32/QR crate dependencies, measures and reports zero durations, and exposes zero vendor error types (`IW-05`, `IC-10`, `CR-07`, `XA-01`).
//! Plaintext `holder_seed` PDFs, plaintext QR codes, and single-string multi-hundred-byte Bech32m bundles are structurally excluded: every `SecretWrapper` from [`boundary_wrappers::secret_wrapper`] is refused fail-closed with `OfflineKitRefusal::PlaintextHolderSeedForbidden` without reading secret bytes, default `C-KIT-COMPANION-SHEET` carries only public commitment metadata, a `hashing-port` `.ctrecovery.json` `bytes64` fingerprint, a storage checklist, an anti-reset warning, and a blank analog ink passphrase box, and optional `C-KIT-ENCRYPTED-PAPER-QR` serializes only the authenticated encrypted binary record (carrying `CMT-4` `key_commitment` and all public AAD fields, omitting `pq_provenance`) into QR v12–16 EC M/Q capacity plus pure-Rust `<= 65`-char chunked BIP-350 Bech32m (`0x2bc830a3`).
//! Every intake, capacity, framing, Bech32m, and rendering failure surfaces through secret-free `OfflineKitRefusal` and `IdentityLifecycleError` from [`crate::error`], while `HashingError` from [`hashing_port::error`] boxes unchanged into `IdentityLifecycleError::Hashing` preserving opaque member-source downcasting.
//!
//! Requirements:
//! - `IW-05`
//! - `IC-10`
//! - `CR-07`
//! - `XA-01`
//!
//! Architectural surface — QR v12–16 capacities, BIP-350 Bech32m bounds, binary record framing, and companion-sheet limits:
//! - Encrypted paper QR binary record framing and ISO/IEC 18004 byte-mode capacities (`IW-05`, `XA-01`):
//!   - `OFFLINE_KIT_FORBIDDEN_PLAINTEXT_TAG: u8 = 0x00_u8` (reserved leading byte refused as `OfflineKitRefusal::PlaintextHolderSeedForbidden` so zeroed buffers or plaintext-seed sentinels never decode as valid paper records) and `OFFLINE_KIT_QR_RECORD_VERSION_V1: u8 = 0x01_u8`.
//!   - `MIN_QR_RECORD_BYTES: usize = 293` (exact minimum valid `v1` binary record: `1` B version + `1` B flags + `1` B `principal_id_form` + `20` B `EvmBytes20` + `2` B `signing_scheme` + `1` B `handshake_commitment_form` + `64` B `handshake_commitment` + `1` B `pq_anchor_commitment_form` + `64` B `pq_anchor_commitment` + `1` B `caip2_len` + `3` B min `caip2_chain_id` + `32` B `RecoveryKeyKmac256` salt + `1` B `cipher_profile` + `12` B `nonce` + `8` B `created_at_utc_secs` + `32` B `CMT-4` `key_commitment` + `49` B holder-only ciphertext).
//!   - ISO/IEC 18004 byte-mode capacities across QR versions `12`–`16`:
//!     - `QrErrorCorrectionLevel::Medium` (`M`): `QR_V12_EC_M_BYTES = 287`, `QR_V13_EC_M_BYTES = 331`, `QR_V14_EC_M_BYTES = 362`, `QR_V15_EC_M_BYTES = 412`, `MAX_QR_V16_EC_M_BYTES = 450`.
//!     - `QrErrorCorrectionLevel::Quartile` (`Q`): `QR_V12_EC_Q_BYTES = 203`, `QR_V13_EC_Q_BYTES = 241`, `QR_V14_EC_Q_BYTES = 258`, `QR_V15_EC_Q_BYTES = 292`, `MAX_QR_V16_EC_Q_BYTES = 322`.
//! - Pure-Rust chunked BIP-350 Bech32m framing constants (`IW-05`, `XA-01`, `CR-07`):
//!   - `BECH32M_CONST: u32 = 0x2bc8_30a3` (BIP-350 checksum constant preserving 4-error BCH detection up to `89` chars), `OFFLINE_KIT_BECH32M_HRP: &str = "ctrk1"` (`5` ASCII chars), and `BECH32M_CHECKSUM_CHARS: usize = 6`.
//!   - `MAX_BECH32M_LINE_CHARS: usize = 65` (strict per-line ceiling: `5` HRP + `1` `'1'` separator + `<= 53` 5-bit data chars + `6` checksum = `<= 65` chars, holding `<= 33` raw bytes per chunk).
//!   - `BECH32M_CHUNK_HEADER_BYTES: usize = 6` (`[chunk_index: u8, total_chunks: u8, record_tag: [u8; 4]]`, where `record_tag` is the big-endian BIP-350 polymod digest of the complete binary record binding every chunk to one backup), `BECH32M_CHUNK_DATA_BYTES: usize = 27` (`6 + 27 = 33` B), `MAX_BECH32M_CHUNKS: u16 = 32` (bounding untrusted line-sequence intake while covering `MAX_QR_V16_EC_M_BYTES` `450` B in `17` chunks).
//! - Companion-sheet fingerprinting and `IC-10` rendering bounds (`IW-05`, `IC-10`, `CR-07`):
//!   - `OFFLINE_KIT_BUNDLE_FINGERPRINT_DOMAIN: &[u8] = b"CT-OFFLINE-KIT-BUNDLE-FP-V1"` (`27`-byte non-empty `hashing-port` `DomainSeparated` tag isolating `.ctrecovery.json` `BYTES64_DIGEST_BYTE_LENGTH` (`64` B) bundle fingerprints under `HashingIdentifier::CtMerkle` and `HashingSecurityTier::PostQuantumCategory5` from [`hashing_port::declaration`]).
//!   - `MAX_COMPANION_SHEET_LABEL_BYTES: usize = 128` (optional non-secret physical storage label ceiling, printable UTF-8 with zero ASCII control bytes), `MAX_COMPANION_SHEET_HTML_BYTES: usize = 32_768`, and `MAX_COMPANION_SHEET_TEXT_BYTES: usize = 8_192`.
//!   - `COMPANION_SHEET_ANTI_RESET_WARNING: &str` and `COMPANION_SHEET_BLANK_PASSPHRASE_BOX_MARKER: &str` (canonical `IC-10` plain-language warning and empty analog ink write-in box constants shared verbatim across HTML and UTF-8 CLI outputs).
//!
//! Architectural surface — closed identifiers, rendered kit records, pure encoders/decoders, and hashing-backed renderers:
//! - Closed boundary-admitted identifier enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` and nonzero `u8` `wire_code` order (`0_u8` reserved and refused), total lowercase snake-case `const fn name(self) -> &'static str`, and fallible `try_from_name(name: &str) -> Result<Self, OfflineKitRefusal>` (delegated by `TryFrom<&str>`):
//!   - `OfflineKitKind` (`CompanionSheet`, `EncryptedPaperQr`; `"companion_sheet"`, `"encrypted_paper_qr"`, wire codes `1_u8`, `2_u8`).
//!   - `QrErrorCorrectionLevel` (`Medium`, `Quartile`; `"medium"`, `"quartile"`, wire codes `1_u8`, `2_u8`, plus `const fn max_v16_bytes(self) -> usize` returning `450` or `322`).
//!   - `QrSymbolVersion` (`Twelve`, `Thirteen`, `Fourteen`, `Fifteen`, `Sixteen`; `"v12"`..`"v16"`, wire codes `12_u8..=16_u8`, plus `const fn capacity_bytes(self, ec_level: QrErrorCorrectionLevel) -> usize`).
//!   - `OfflineKitRenderFormat` (`HtmlPrint`, `Utf8Cli`; `"html_print"`, `"utf8_cli"`, wire codes `1_u8`, `2_u8`).
//! - Owned secret-free kit data objects and parameter structs (zero production `Default`, zero secret bytes):
//!   - `OfflineKitHashDeps<'a> { pub hashing: &'a HashingCallDeps }` over [`hashing_port::call`].
//!   - `CompanionSheetRenderParams<'a> { pub canonical_bundle_json: &'a [u8], pub storage_label: Option<&'a str>, pub forbidden_plaintext_secret: Option<&'a SecretWrapper> }` and `CompanionSheetWithFingerprintParams<'a> { pub bundle: &'a AdmittedRecoveryBundle, pub bundle_fingerprint: [u8; BYTES64_DIGEST_BYTE_LENGTH], pub storage_label: Option<&'a str>, pub forbidden_plaintext_secret: Option<&'a SecretWrapper> }`.
//!   - `RenderedCompanionSheet` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; private fields): holds `kit_kind: OfflineKitKind` (`CompanionSheet`), `bundle_fingerprint_hex: String` (`128` lowercase hex chars), `html_document: String` (WCAG 2.2 AA semantic HTML5 with print CSS, `lang="en"`, landmarks, escaped metadata, anti-reset warning, storage checklist, and empty analog passphrase box), and `utf8_cli_text: String` (structured `NO_COLOR`-safe UTF-8 CLI text with exact field-for-field `IC-10` parity), exposing read-only accessors.
//!   - `EncodedEncryptedPaperQrRecord` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; private fields): holds `symbol_version: QrSymbolVersion`, `ec_level: QrErrorCorrectionLevel`, and `record_bytes: Vec<u8>` (`MIN_QR_RECORD_BYTES..=ec_level.max_v16_bytes()`), exposing read-only accessors.
//!   - `EncryptedPaperQrKitRenderParams<'a> { pub canonical_bundle_json: &'a [u8], pub ec_level: QrErrorCorrectionLevel, pub storage_label: Option<&'a str>, pub forbidden_plaintext_secret: Option<&'a SecretWrapper> }`.
//!   - `RenderedEncryptedPaperQrKit` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; private fields): holds `kit_kind: OfflineKitKind` (`EncryptedPaperQr`), `companion_sheet: RenderedCompanionSheet`, `qr_record: EncodedEncryptedPaperQrRecord`, `bech32m_lines: Vec<String>` (each `<= 65` chars), `html_document: String` (WCAG 2.2 AA printable HTML embedding QR metadata, `1.1.1` monospace `<pre>` chunked Bech32m text alternative, anti-reset warning, and blank analog passphrase box), and `utf8_cli_text: String` (exact `IC-10` UTF-8 CLI parity), exposing read-only accessors.
//! - Direct two-arm return aliases (`Result<..., OfflineKitRefusal>` or `Result<..., IdentityLifecycleError>` with zero per-function wrapper structs) and public functions:
//!   - `reject_plaintext_seed_export(secret: &SecretWrapper) -> OfflineKitPlaintextGuardReturn` (`Result<(), OfflineKitRefusal>`)
//!   - `select_qr_version(payload_bytes: usize, ec_level: QrErrorCorrectionLevel) -> OfflineKitQrVersionReturn` (`Result<QrSymbolVersion, OfflineKitRefusal>`)
//!   - `encode_encrypted_paper_qr_record(bundle: &AdmittedRecoveryBundle, ec_level: QrErrorCorrectionLevel) -> OfflineKitQrRecordEncodeReturn` (`Result<EncodedEncryptedPaperQrRecord, OfflineKitRefusal>`)
//!   - `decode_encrypted_paper_qr_record(raw_bytes: &[u8]) -> OfflineKitQrRecordDecodeReturn` (`Result<AdmittedRecoveryBundle, OfflineKitRefusal>`)
//!   - `encode_chunked_bech32m_lines(record_bytes: &[u8]) -> OfflineKitBech32mEncodeReturn` (`Result<Vec<String>, OfflineKitRefusal>`)
//!   - `decode_chunked_bech32m_lines(lines: &[&str]) -> OfflineKitBech32mDecodeReturn` (`Result<Vec<u8>, OfflineKitRefusal>`)
//!   - `render_companion_sheet_with_fingerprint(params: CompanionSheetWithFingerprintParams<'_>) -> OfflineKitCompanionSheetPureReturn` (`Result<RenderedCompanionSheet, OfflineKitRefusal>`)
//!   - `render_companion_sheet(deps: &OfflineKitHashDeps<'_>, params: CompanionSheetRenderParams<'_>) -> OfflineKitCompanionSheetReturn` (`Result<RenderedCompanionSheet, IdentityLifecycleError>`)
//!   - `render_encrypted_paper_qr_kit(deps: &OfflineKitHashDeps<'_>, params: EncryptedPaperQrKitRenderParams<'_>) -> OfflineKitEncryptedPaperQrReturn` (`Result<RenderedEncryptedPaperQrKit, IdentityLifecycleError>`)
//!
//! Test-support, `proptest`, and coverage-guided fuzzing contract (`XA-01`):
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `CompanionSheetRenderParams`, `CompanionSheetWithFingerprintParams`, `EncryptedPaperQrKitRenderParams`, `EncodedEncryptedPaperQrRecord`, and `OfflineKitRegressionCase`.
//!   - Multi-sample seeded `proptest` valid generator `arb_valid_offline_kit_bundle` (returning `ValidOfflineKitBundleStrategy` `BoxedStrategy` alias): covers `EvmBytes20` and `ProtocolBytes64` principals, `Argon2idV0x13` and `RecoveryKeyKmac256`, `UnboundAtExport` and `BoundAtExport`, with and without `publisher_derivation_seed`, across both `Medium` and `Quartile` QR capacities and valid storage labels.
//!   - Shrinking malformed-input `proptest` generator `arb_malformed_offline_kit_input` (returning `MalformedOfflineKitInputStrategy` `BoxedStrategy` alias): composes `0x00_u8` plaintext-seed sentinels, oversized `> 450` B QR records, truncated/corrupted binary record headers, invalid `Argon2id` bounds in binary records, `> 65`-char Bech32m lines, mixed-case/bad-HRP/corrupted-checksum/non-zero-padding Bech32m strings, duplicate or missing chunk indices, mismatched `record_tag` chunks across distinct backups, and control-character or overlong companion-sheet labels.
//!   - Persisted regression fixture `OfflineKitRegressionCase` replayed deterministically by unit tests (`FileFailurePersistence::SourceParallel("proptest-regressions")`).
//! - One coverage-guided fuzz target in `packages/concrete-identity-stage/fuzz/Cargo.toml` (`XA-01`):
//!   - Binary `offline_kit` (`fuzz/fuzz_targets/offline_kit.rs`): exercises `decode_encrypted_paper_qr_record`, `encode_chunked_bech32m_lines`, `decode_chunked_bech32m_lines`, `render_companion_sheet_with_fingerprint`, `select_qr_version`, and all closed identifier `try_from_name` admissions over arbitrary untrusted byte and UTF-8 line inputs, seeded from `arb_malformed_offline_kit_input`, configured with a `65_536`-byte maximum input length and bounded run count/duration, persisting reduced failing inputs as `OfflineKitRegressionCase` fixtures replayed by unit tests.
//!
//! Branches (canonical `Ord`, `ALL`, `name`, `wire_code`, and `try_from_name` across `OfflineKitKind`, `QrErrorCorrectionLevel`, `QrSymbolVersion`, and `OfflineKitRenderFormat`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `OfflineKitKind`, `QrErrorCorrectionLevel`, `QrSymbolVersion`, and `OfflineKitRenderFormat` is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every closed-set variant in strictly ascending `ALL` and nonzero `u8` `wire_code` order (`0_u8` reserved).
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//! - `BRANCH-OFFLINE-KIT-IDENTIFIER-SPELLING-AND-ADMIT`: Condition: any closed identifier variant is queried via `name(self)`, `wire_code(self)`, `max_v16_bytes(self)`, or `capacity_bytes(self, ec_level)`, or boundary text `name` is admitted via `try_from_name(name)` / `TryFrom<&str>`.
//!   Decision: exhaustive `match` returns canonical lowercase snake-case `&'static str`, nonzero `u8` code, exact ISO/IEC 18004 capacity, `Ok(variant)` on known spellings, or `Err(OfflineKitRefusal::InvalidBech32mEncoding)` on unknown spellings.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns canonical metadata, `Ok(variant)`, or `Err(OfflineKitRefusal::InvalidBech32mEncoding)`.
//!
//! Branches (`reject_plaintext_seed_export`):
//! - `BRANCH-REJECT-PLAINTEXT-SEED-EXPORT`: Condition: any `SecretWrapper` from [`boundary_wrappers::secret_wrapper`] (`HolderSeed`, `PublisherDerivationSeed`, or any other `SecretMaterialKind`) is presented to `reject_plaintext_seed_export`.
//!   Decision: refuses unconditionally without calling `SecretWrapper::expose_secret_bytes` or formatting secret content (`IW-05`, `CR-07`).
//!   Dependency: `SecretWrapper::form_descriptor`.
//!   Outcome: returns `Err(OfflineKitRefusal::PlaintextHolderSeedForbidden)`.
//!
//! Branches (`select_qr_version`):
//! - `BRANCH-QR-VERSION-EXCEEDS-V16-CAPACITY`: Condition: `payload_bytes > ec_level.max_v16_bytes()` (`450` for `Medium`, `322` for `Quartile`).
//!   Decision: refuses payloads that exceed QR version `16` byte-mode capacity under `ec_level` (`IW-05`, `XA-01`).
//!   Dependency: `QrErrorCorrectionLevel::max_v16_bytes`.
//!   Outcome: returns `Err(OfflineKitRefusal::QrCapacityExceeded { actual_bytes: payload_bytes, max_bytes: ec_level.max_v16_bytes() })`.
//! - `BRANCH-QR-VERSION-SELECTED`: Condition: `payload_bytes <= ec_level.max_v16_bytes()`.
//!   Decision: selects the smallest `QrSymbolVersion` in `QrSymbolVersion::ALL` (`Twelve`..=`Sixteen`) whose `capacity_bytes(ec_level) >= payload_bytes`.
//!   Dependency: `QrSymbolVersion::capacity_bytes`.
//!   Outcome: returns `Ok(QrSymbolVersion)`.
//!
//! Branches (`encode_encrypted_paper_qr_record`):
//! - `BRANCH-QR-ENCODE-CAPACITY-EXCEEDED`: Condition: deterministic binary serialization of `bundle` (omitting optional `pq_provenance`) yields `record_bytes.len() > ec_level.max_v16_bytes()` (for example, a `ProtocolBytes64` bundle under `Quartile` `322` B or a long `caip2_chain_id` exceeding `Medium` `450` B).
//!   Decision: computes exact capacity via `usize::checked_add` and checks `select_qr_version(record_bytes.len(), ec_level)` before emitting a QR payload (`IW-05`, `XA-01`).
//!   Dependency: `select_qr_version`, `usize::checked_add`, `AdmittedRecoveryBundle::{header, key_commitment, ciphertext}` ([`crate::recovery_bundle`]).
//!   Outcome: returns `Err(OfflineKitRefusal::QrCapacityExceeded { actual_bytes, max_bytes: ec_level.max_v16_bytes() })`.
//! - `BRANCH-QR-ENCODE-SUCCESS`: Condition: deterministic binary serialization of `bundle` yields `MIN_QR_RECORD_BYTES <= record_bytes.len() <= ec_level.max_v16_bytes()`.
//!   Decision: writes `OFFLINE_KIT_QR_RECORD_VERSION_V1` (`0x01_u8`), canonical `flags`, `PrincipalIdFormDescriptor::wire_code` ([`protocol_products::deployment_identity`]), `principal_id`, `SignatureSchemeId::wire_code`, `HandshakeKeyCommitmentFormDescriptor::wire_code`, `handshake_commitment`, `PqKeyCommitmentFormDescriptor::wire_code`, `pq_anchor_commitment` ([`protocol_products::key_commitment`]), `u8` `caip2_chain_id` length + bytes, `kdf_params`, `cipher_profile`, `nonce`, `created_at_utc_secs`, `CMT-4` `key_commitment`, and `ciphertext`, paired with the selected `QrSymbolVersion`.
//!   Dependency: `select_qr_version`, `PrincipalIdFormDescriptor::wire_code`, `SignatureSchemeId::wire_code`, `HandshakeKeyCommitmentFormDescriptor::wire_code`, `PqKeyCommitmentFormDescriptor::wire_code`.
//!   Outcome: returns `Ok(EncodedEncryptedPaperQrRecord)`.
//!
//! Branches (`decode_encrypted_paper_qr_record`):
//! - `BRANCH-QR-DECODE-FORBIDDEN-PLAINTEXT-TAG`: Condition: `!raw_bytes.is_empty()` and `raw_bytes[0] == OFFLINE_KIT_FORBIDDEN_PLAINTEXT_TAG` (`0x00_u8`).
//!   Decision: refuses reserved plaintext-seed sentinel byte fail-closed ahead of framing decode (`IW-05`, `CR-07`).
//!   Dependency: none.
//!   Outcome: returns `Err(OfflineKitRefusal::PlaintextHolderSeedForbidden)`.
//! - `BRANCH-QR-DECODE-CAPACITY-EXCEEDED`: Condition: `raw_bytes.len() > MAX_QR_V16_EC_M_BYTES` (`450`).
//!   Decision: enforces pre-decode QR v16 ceiling ahead of buffer allocation (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(OfflineKitRefusal::QrCapacityExceeded { actual_bytes: raw_bytes.len(), max_bytes: MAX_QR_V16_EC_M_BYTES })`.
//! - `BRANCH-QR-DECODE-MALFORMED-RECORD`: Condition: `raw_bytes` is empty, shorter than `MIN_QR_RECORD_BYTES`, has `raw_bytes[0] != OFFLINE_KIT_QR_RECORD_VERSION_V1`, has non-zero reserved flag bits (`flags & 0xF8 != 0`), carries unknown wire codes for `PrincipalIdFormDescriptor`, `SignatureSchemeId`, `HandshakeKeyCommitmentFormDescriptor`, `PqKeyCommitmentFormDescriptor`, or `RecoveryBundleCipherProfile`, fails length/trailing-byte checks, or fails `AdmittedRecoveryBundle` canonical admission (zero commitments/salts/nonces, invalid `caip2_chain_id`, out-of-bounds `Argon2id` parameters, or wrong ciphertext width).
//!   Decision: parses sequentially with checked cursor arithmetic (`usize::checked_add`) and validates the reconstructed bundle through [`crate::recovery_bundle`] admission rules so paper-QR intake enforces identical `XA-01` invariants to `.ctrecovery.json`.
//!   Dependency: `PrincipalIdFormDescriptor::try_from_wire_code` ([`protocol_products::deployment_identity`]), `SignatureSchemeId::try_from_wire_code`, `HandshakeKeyCommitmentFormDescriptor::try_from_wire_code`, `PqKeyCommitmentFormDescriptor::try_from_wire_code` ([`protocol_products::key_commitment`]), and `parse_and_admit_recovery_bundle_json` ([`crate::recovery_bundle`]).
//!   Outcome: returns `Err(OfflineKitRefusal::InvalidBech32mEncoding)`.
//! - `BRANCH-QR-DECODE-VALID`: Condition: all framing, wire-code, trailing-byte, and `AdmittedRecoveryBundle` invariants hold.
//!   Decision: returns the admitted `AdmittedRecoveryBundle` (`pq_provenance: None`) ready for `unseal_recovery_bundle` in [`crate::recovery_bundle`].
//!   Dependency: `parse_and_admit_recovery_bundle_json` ([`crate::recovery_bundle`]).
//!   Outcome: returns `Ok(AdmittedRecoveryBundle)`.
//!
//! Branches (`encode_chunked_bech32m_lines`):
//! - `BRANCH-BECH32M-ENCODE-EMPTY-OR-EXCEEDS-CAPACITY`: Condition: `record_bytes.is_empty()` or `record_bytes.len() > MAX_QR_V16_EC_M_BYTES` (`450`).
//!   Decision: refuses empty payloads with `InvalidBech32mEncoding` and oversized records above `MAX_QR_V16_EC_M_BYTES` with `QrCapacityExceeded` (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(OfflineKitRefusal::InvalidBech32mEncoding)` or `Err(OfflineKitRefusal::QrCapacityExceeded { actual_bytes: record_bytes.len(), max_bytes: MAX_QR_V16_EC_M_BYTES })`.
//! - `BRANCH-BECH32M-ENCODE-CHUNKED-LINES`: Condition: `1 <= record_bytes.len() <= MAX_QR_V16_EC_M_BYTES`.
//!   Decision: computes the `4`-byte big-endian BIP-350 `record_tag` over `record_bytes`, splits `record_bytes` into `total_chunks = record_bytes.len().div_ceil(BECH32M_CHUNK_DATA_BYTES)` (`<= 17 <= MAX_BECH32M_CHUNKS`) chunks of `1..=27` bytes, prefixes `[chunk_index, total_chunks, record_tag_4b]`, converts 8-to-5-bit groups with zero right-padding, and encodes each chunk in lowercase BIP-350 Bech32m (`HRP = "ctrk1"`, constant `0x2bc830a3`), guaranteeing every output line length `<= MAX_BECH32M_LINE_CHARS` (`65`).
//!   Dependency: pure-Rust BIP-350 polymod encoder.
//!   Outcome: returns `Ok(Vec<String>)`.
//!
//! Branches (`decode_chunked_bech32m_lines`):
//! - `BRANCH-BECH32M-DECODE-EMPTY-INPUT`: Condition: `lines.is_empty()`.
//!   Decision: refuses an empty chunk list as an incomplete sequence requiring at least one chunk (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(OfflineKitRefusal::IncompleteBech32mSequence { expected_chunks: 1, observed_chunks: 0 })`.
//! - `BRANCH-BECH32M-DECODE-LINE-LENGTH-EXCEEDED`: Condition: any line in `lines` has `line.len() > MAX_BECH32M_LINE_CHARS` (`65`).
//!   Decision: refuses overlong lines ahead of Bech32m decoding so BIP-350's 89-char 4-error BCH guarantee is never weakened (`IW-05`, `XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(OfflineKitRefusal::Bech32mLineLengthExceeded { actual_chars: line.len(), max_chars: MAX_BECH32M_LINE_CHARS })`.
//! - `BRANCH-BECH32M-DECODE-INVALID-ENCODING-OR-HEADER`: Condition: `lines.len() > usize::from(MAX_BECH32M_CHUNKS)` (`32`), or any line fails ASCII-only, single-case (rejecting mixed upper/lower), `OFFLINE_KIT_BECH32M_HRP` (`"ctrk1"`), `'1'` separator, Bech32 alphabet, BIP-350 `0x2bc830a3` checksum verification, strict 5-to-8-bit padding (`< 5` trailing zero bits), chunk header bounds (`total_chunks == 0`, `total_chunks > MAX_BECH32M_CHUNKS`, `chunk_index >= total_chunks`, empty chunk payload, duplicate `chunk_index`, mismatched `total_chunks` or `record_tag` across chunks), or post-reassembly `record_tag` verification.
//!   Decision: fails closed on any single-line or cross-chunk integrity violation without returning partial plaintext or ciphertext bytes (`IW-05`, `XA-01`).
//!   Dependency: pure-Rust BIP-350 polymod verifier.
//!   Outcome: returns `Err(OfflineKitRefusal::InvalidBech32mEncoding)`.
//! - `BRANCH-BECH32M-DECODE-INCOMPLETE-SEQUENCE`: Condition: every supplied line decodes validly with consistent `total_chunks` and `record_tag` and zero duplicate indices, and `observed_chunks < u16::from(total_chunks)`.
//!   Decision: detects missing chunk indices ahead of reassembly (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(OfflineKitRefusal::IncompleteBech32mSequence { expected_chunks: u16::from(total_chunks), observed_chunks })`.
//! - `BRANCH-BECH32M-DECODE-CAPACITY-EXCEEDED`: Condition: all `0..total_chunks` chunks are present with valid BIP-350 checksums, consistent `total_chunks` and `record_tag`, and zero duplicate indices, and `reassembled.len() > MAX_QR_V16_EC_M_BYTES` (`450`).
//!   Decision: refuses reassembled payloads exceeding the QR v16 EC M byte ceiling before returning reassembled bytes (`IW-05`, `XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(OfflineKitRefusal::QrCapacityExceeded { actual_bytes: reassembled.len(), max_bytes: MAX_QR_V16_EC_M_BYTES })`.
//! - `BRANCH-BECH32M-DECODE-REASSEMBLED`: Condition: all `0..total_chunks` chunks are present with valid BIP-350 checksums, consistent `total_chunks` and `record_tag`, reassembled length `<= MAX_QR_V16_EC_M_BYTES`, and verified full-record `record_tag`.
//!   Decision: concatenates chunk payloads in ascending `chunk_index` order (`0..total_chunks`) and verifies the full-record `record_tag`.
//!   Dependency: pure-Rust BIP-350 polymod verifier.
//!   Outcome: returns `Ok(Vec<u8>)`.
//!
//! Branches (`render_companion_sheet_with_fingerprint`):
//! - `BRANCH-COMPANION-PURE-PLAINTEXT-SECRET-REFUSED`: Condition: `params.forbidden_plaintext_secret.is_some()`.
//!   Decision: refuses any `SecretWrapper` passed into companion-sheet rendering without inspecting secret bytes (`IW-05`, `CR-07`).
//!   Dependency: `reject_plaintext_seed_export`.
//!   Outcome: returns `Err(OfflineKitRefusal::PlaintextHolderSeedForbidden)`.
//! - `BRANCH-COMPANION-PURE-LABEL-OR-SIZE-REFUSED`: Condition: `params.forbidden_plaintext_secret.is_none()`, and `params.storage_label` is `Some(label)` that is empty/whitespace-only, exceeds `MAX_COMPANION_SHEET_LABEL_BYTES` (`128`), or contains ASCII control characters (`b < 0x20 || b == 0x7F`), or rendered HTML/UTF-8 output exceeds `MAX_COMPANION_SHEET_HTML_BYTES` / `MAX_COMPANION_SHEET_TEXT_BYTES`.
//!   Decision: enforces bounded secret-free metadata rendering before returning companion-sheet documents (`IC-10`, `XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(OfflineKitRefusal::CompanionSheetRenderFailed)`.
//! - `BRANCH-COMPANION-PURE-RENDERED`: Condition: `params.forbidden_plaintext_secret.is_none()` and optional `storage_label` passes validation within output ceilings.
//!   Decision: renders HTML-escaped WCAG 2.2 AA semantic HTML5 (`lang="en"`, print stylesheet, landmarks, public commitment metadata, `128`-char lowercase hex fingerprint, storage checklist, `COMPANION_SHEET_ANTI_RESET_WARNING`, and empty `COMPANION_SHEET_BLANK_PASSPHRASE_BOX_MARKER` region) and identical field-for-field `NO_COLOR`-safe UTF-8 CLI text (`IW-05`, `IC-10`, `CR-07`).
//!   Dependency: `AdmittedRecoveryBundle::header` ([`crate::recovery_bundle`]).
//!   Outcome: returns `Ok(RenderedCompanionSheet)`.
//!
//! Branches (`render_companion_sheet` and `render_encrypted_paper_qr_kit`):
//! - `BRANCH-RENDER-KIT-PLAINTEXT-SECRET-REFUSED`: Condition: `params.forbidden_plaintext_secret.is_some()`.
//!   Decision: refuses plaintext secret input ahead of bundle parsing or `hashing-port` invocation (`IW-05`, `CR-07`).
//!   Dependency: `reject_plaintext_seed_export`.
//!   Outcome: returns `Err(IdentityLifecycleError::OfflineKit(OfflineKitRefusal::PlaintextHolderSeedForbidden))`.
//! - `BRANCH-RENDER-KIT-BUNDLE-PARSE-REFUSED`: Condition: `params.forbidden_plaintext_secret.is_none()` and `parse_and_admit_recovery_bundle_json(params.canonical_bundle_json)` returns `Err(bundle_refusal)`.
//!   Decision: refuses invalid `.ctrecovery.json` bytes ahead of `hashing-port` fingerprinting or rendering (`XA-01`).
//!   Dependency: `parse_and_admit_recovery_bundle_json` ([`crate::recovery_bundle`]).
//!   Outcome: returns `Err(IdentityLifecycleError::RecoveryBundle(bundle_refusal))`.
//! - `BRANCH-RENDER-KIT-HASHING-ERROR`: Condition: bundle parses validly and `call_hashing` ([`hashing_port::call`], `HashingIdentifier::CtMerkle`, `HashingOperationKind::DigestBytes64`, `HashingSecurityTier::PostQuantumCategory5`, `HashingDomainTag` `OFFLINE_KIT_BUNDLE_FINGERPRINT_DOMAIN`) returns `Err(hashing_err)`.
//!   Decision: confines `hashing_err` unchanged into `IdentityLifecycleError::Hashing` preserving opaque member sources (`IW-05`).
//!   Dependency: `call_hashing` ([`hashing_port::call`]), `HashingDomainTag::try_new` and `HashingByteInputProduct::try_new` ([`hashing_port::declaration`]), `HashingInvocationEnvelope::Fresh` ([`hashing_port::port`]).
//!   Outcome: returns `Err(IdentityLifecycleError::Hashing(Box::new(hashing_err)))`.
//! - `BRANCH-RENDER-COMPANION-SHEET-SUCCESS`: Condition: `render_companion_sheet` parses the bundle, computes the `64`-byte `bytes64` fingerprint via `call_hashing`, and `render_companion_sheet_with_fingerprint` succeeds.
//!   Decision: returns the zero-secret WCAG 2.2 AA HTML and UTF-8 CLI companion sheet (`IW-05`, `IC-10`, `CR-07`).
//!   Dependency: `call_hashing` ([`hashing_port::call`]) and `render_companion_sheet_with_fingerprint`.
//!   Outcome: returns `Ok(RenderedCompanionSheet)` (or `Err(IdentityLifecycleError::OfflineKit(refusal))` if `render_companion_sheet_with_fingerprint` refuses).
//! - `BRANCH-RENDER-ENCRYPTED-PAPER-QR-SUCCESS-OR-CAPACITY-REFUSED`: Condition: `render_encrypted_paper_qr_kit` builds the companion sheet, then invokes `encode_encrypted_paper_qr_record(&bundle, params.ec_level)` and `encode_chunked_bech32m_lines(qr_record.record_bytes())`.
//!   Decision: refuses over-capacity bundles with `IdentityLifecycleError::OfflineKit(OfflineKitRefusal::QrCapacityExceeded { .. })`; otherwise combines companion metadata, QR v12–16 binary payload, `<= 65`-char chunked BIP-350 Bech32m lines, WCAG 2.2 AA `1.1.1` monospace `<pre>` text alternative HTML, and identical UTF-8 CLI text (`IW-05`, `IC-10`, `CR-07`, `XA-01`).
//!   Dependency: `render_companion_sheet_with_fingerprint`, `encode_encrypted_paper_qr_record`, and `encode_chunked_bech32m_lines`.
//!   Outcome: returns `Ok(RenderedEncryptedPaperQrKit)` or `Err(IdentityLifecycleError::OfflineKit(refusal))`.

mod bech32m;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
mod qr_record;
mod render;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_bech32m_and_qr;
#[cfg(test)]
mod test_render_and_proptest;

pub use self::bech32m::{decode_chunked_bech32m_lines, encode_chunked_bech32m_lines};
pub use self::identifiers::{reject_plaintext_seed_export, select_qr_version};
pub use self::interface::{
    BECH32M_CHECKSUM_CHARS, BECH32M_CHUNK_DATA_BYTES, BECH32M_CHUNK_HEADER_BYTES, BECH32M_CONST,
    COMPANION_SHEET_ANTI_RESET_WARNING, COMPANION_SHEET_BLANK_PASSPHRASE_BOX_MARKER,
    CompanionSheetRenderParams, CompanionSheetWithFingerprintParams, EncodedEncryptedPaperQrRecord,
    EncryptedPaperQrKitRenderParams, MAX_BECH32M_CHUNKS, MAX_BECH32M_LINE_CHARS,
    MAX_COMPANION_SHEET_HTML_BYTES, MAX_COMPANION_SHEET_LABEL_BYTES,
    MAX_COMPANION_SHEET_TEXT_BYTES, MAX_QR_V16_EC_M_BYTES, MAX_QR_V16_EC_Q_BYTES,
    MIN_QR_RECORD_BYTES, OFFLINE_KIT_BECH32M_HRP, OFFLINE_KIT_BUNDLE_FINGERPRINT_DOMAIN,
    OFFLINE_KIT_FORBIDDEN_PLAINTEXT_TAG, OFFLINE_KIT_QR_RECORD_VERSION_V1,
    OfflineKitBech32mDecodeReturn, OfflineKitBech32mEncodeReturn,
    OfflineKitCompanionSheetPureReturn, OfflineKitCompanionSheetReturn,
    OfflineKitEncryptedPaperQrReturn, OfflineKitHashDeps, OfflineKitKind,
    OfflineKitPlaintextGuardReturn, OfflineKitQrRecordDecodeReturn, OfflineKitQrRecordEncodeReturn,
    OfflineKitQrVersionReturn, OfflineKitRenderFormat, QR_V12_EC_M_BYTES, QR_V12_EC_Q_BYTES,
    QR_V13_EC_M_BYTES, QR_V13_EC_Q_BYTES, QR_V14_EC_M_BYTES, QR_V14_EC_Q_BYTES, QR_V15_EC_M_BYTES,
    QR_V15_EC_Q_BYTES, QrErrorCorrectionLevel, QrSymbolVersion, RenderedCompanionSheet,
    RenderedEncryptedPaperQrKit,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    MalformedOfflineKitInputStrategy, OfflineKitMalformedInput, OfflineKitRegressionCase,
    OfflineKitValidSample, ValidOfflineKitBundleStrategy,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CompanionSheetRenderParamsOverrides, CompanionSheetWithFingerprintParamsOverrides,
    EncodedEncryptedPaperQrRecordOverrides, EncryptedPaperQrKitRenderParamsOverrides,
    OfflineKitRegressionCaseOverrides, build_companion_sheet_render_params,
    build_companion_sheet_with_fingerprint_params, build_encoded_encrypted_paper_qr_record,
    build_encrypted_paper_qr_kit_render_params, build_offline_kit_regression_case,
    persisted_offline_kit_regression_cases,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{arb_malformed_offline_kit_input, arb_valid_offline_kit_bundle};
pub use self::qr_record::{decode_encrypted_paper_qr_record, encode_encrypted_paper_qr_record};
pub use self::render::{
    render_companion_sheet, render_companion_sheet_with_fingerprint, render_encrypted_paper_qr_kit,
};
