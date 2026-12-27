//! Pure symmetric + PQ-native `.ctrecovery.json` `v1` (zero ECC/AEC) encoder and bounded `XA-01` intake parser (`<= 32_768` B, depth `<= 4`, strict duplicate-key and unknown-field refusal), canonical binary AAD (`b"CT-RECOVERY-BUNDLE-AAD-V1"`), RustCrypto `argon2` (`Argon2id` `v0x13` `64`/`19`/`256` MiB) and 256-bit `recovery_key_kmac256` KDFs, `KMAC256` `aead_key` + constant-time `CMT-4` `key_commitment`, single-use `AES-256-GCM`, optional pre-KDF `ML-DSA-87` provenance (`ctx = "chaintorrent.recovery-bundle.v1"`), EFF 6/8-word and NIST SP 800-63B-4 passphrase policy, and additive V2 seams `D-V2-{SLIP39-THRESHOLD-SHARES,HSM-WRAPPING-PKCS11-V32,SPLIT-SECRET-2SKD}`, paired with coverage-guided fuzz targets `fuzz_recovery_bundle_parse_and_admit` and `fuzz_recovery_bundle_decrypt_framing`.
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`], [`crate::error`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::compatibility_suite`]
//! - Process inner port: [`entropy_port::declaration`], [`entropy_port::error`], [`entropy_port::port`], [`entropy_port::acceptance`], [`entropy_port::call`]
//! - Cryptographic inner ports: [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`], [`kdf_port::declaration`], [`kdf_port::error`], [`kdf_port::port`], [`kdf_port::acceptance`], [`kdf_port::call`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::acceptance`], [`signature_port::call`]
//!
//! This in-process recovery-bundle folder sits above [`crate::settings`] and [`crate::error`] inside `concrete-identity-stage` with zero sibling-concrete, peer-stage, or OS-filesystem dependencies, measures and reports zero durations, and exposes zero third-party vendor types (keeping `serde_json`, `aes-gcm`, `fips204`, `tiny-keccak`, and workspace-pinned RustCrypto `argon2` `v0.6.0` `MIT OR Apache-2.0` `#![forbid(unsafe_code)]` `alloc`+`zeroize` `hash_password_into` strictly private per `NF-M13`).
//! Every `.ctrecovery.json` `v1` artifact is strictly local and private (excluded from `ST-04` settings exports and never published on `Base`, `Chain_PQ`, or public DHTs), carries zero ECC/AEC cryptographic primitives across KDF, AEAD, commitment, and provenance layers (`IW-05`, `X33`), confines all secret seeds, passphrases, and derived keys inside zeroize-on-drop `SecretWrapper` ([`boundary_wrappers::secret_wrapper`]) and move-only single-use `SingleUseWrapper` ([`boundary_wrappers::single_use_wrapper`]) custody (`CR-07`), and surfaces every intake, policy, framing, commitment, AEAD, provenance, and inner-port failure through secret-free `IdentityLifecycleError` and `RecoveryBundleRefusal` from [`crate::error`].
//! Inner port calls preserve full error fidelity without losing single-use recovery or opaque member sources: `EntropyError` ([`entropy_port::error`]) carries zero single-use wrappers and boxes directly into `IdentityLifecycleError::Entropy`; `HashingError` ([`hashing_port::error`]) and `KdfError` ([`kdf_port::error`]) expose `into_parts` / `into_unconsumed_single_use_inputs` / `into_unconsumed_inputs` and box unchanged into `IdentityLifecycleError::Hashing` and `IdentityLifecycleError::Kdf`; and `SignatureError` ([`signature_port::error`]) exposes in-place `take_unconsumed_signing_material` and consuming `into_unconsumed_signing_material` while boxing unchanged into `IdentityLifecycleError::Signature`.
//!
//! Requirements:
//! - `IW-05`
//! - `CR-07`
//! - `XA-01`
//! - `NF-M13`
//! - `X33`
//!
//! Architectural surface — intake ceilings, cryptographic widths, domain tags, and passphrase bounds:
//! - Bounded `XA-01` JSON intake ceilings (enforced ahead of full allocation or `Argon2id` execution):
//!   - `MAX_RECOVERY_BUNDLE_JSON_BYTES: usize = 32_768` (`32 KiB` pre-parse ceiling enclosing full `.ctrecovery.json` `v1` payloads plus optional `ML-DSA-87` `pq_provenance` `2_592` B public key and `4_627` B signature in hex/base64 while bounding untrusted memory intake).
//!   - `MAX_RECOVERY_BUNDLE_JSON_DEPTH: usize = 4` (container nesting ceiling enclosing the top-level bundle object and nested `kdf_params` and `pq_provenance` objects while blocking stack-exhausting nesting).
//!   - `MAX_RECOVERY_BUNDLE_JSON_KEY_COUNT: usize = 64` (total visited JSON object-key ceiling bounding flat and nested key counts across untrusted documents).
//!   - `MIN_CAIP2_CHAIN_ID_BYTES: usize = 3` and `MAX_CAIP2_CHAIN_ID_BYTES: usize = 128` (bounding `<namespace>:<reference>` CAIP-2 chain identifiers such as `eip155:8453` and `chainpq:<chain_id>`).
//! - Cryptographic widths, plaintext framing, and canonical binary AAD constants (`IW-05`, `CR-07`, `X33`):
//!   - `RECOVERY_BUNDLE_AAD_DOMAIN_TAG: &[u8] = b"CT-RECOVERY-BUNDLE-AAD-V1"` (`25` B canonical binary AAD prefix).
//!   - `RECOVERY_BUNDLE_PROVENANCE_CONTEXT: &str = "chaintorrent.recovery-bundle.v1"` (`31` B `FIPS 204` `ML-DSA-87` `ctx`, within `1..=255` B `SignatureContextPolicy::RequiredNonEmpty` bounds from [`signature_port::declaration`]).
//!   - `RECOVERY_BUNDLE_PROVENANCE_DIGEST_DOMAIN: &[u8] = b"CT-RECOVERY-BUNDLE-PROVENANCE-V1"` (non-empty `hashing-port` `DomainSeparated` tag isolating pre-KDF provenance transcript digests from `CT-KEY-COMMIT-V1` key commitments).
//!   - `RECOVERY_KEY_MASTER_KDF_LABEL: &str = "chaintorrent.recovery-bundle.master.v1"`, `RECOVERY_BUNDLE_AEAD_KEY_LABEL: &str = "chaintorrent.recovery-bundle.aead-key.v1"`, and `RECOVERY_BUNDLE_CMT4_LABEL: &str = "chaintorrent.recovery-bundle.cmt4-key-commitment.v1"` (valid printable-ASCII `CustomDomainLabel` strings avoiding the reserved `"ct."` prefix in [`kdf_port::declaration`] while strictly separating `master_ikm`, `aead_key`, and `CMT-4` `key_commitment` derivations under `KdfIdentifier::Kmac256`).
//!   - `RECOVERY_BUNDLE_SALT_BYTES: usize = 32` (matching `ARGON2ID_SALT_BYTE_LENGTH` from [`crate::settings`]), `RECOVERY_KEY_BYTES: usize = 32` (`256`-bit recovery key yielding `128`-bit PQ Grover margin), `RECOVERY_BUNDLE_MASTER_KEY_BYTES: usize = 32`, `RECOVERY_BUNDLE_AEAD_KEY_BYTES: usize = 32`, `RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES: usize = 32` (`CMT-4`), `RECOVERY_BUNDLE_NONCE_BYTES: usize = 12` (`SP 800-38D` `AES-256-GCM` IV), and `RECOVERY_BUNDLE_TAG_BYTES: usize = 16`.
//!   - `HOLDER_SEED_BYTES: usize = 32`, `PUBLISHER_DERIVATION_SEED_BYTES: usize = 32`, `RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1: u8 = 0x01_u8`, `RECOVERY_BUNDLE_PLAINTEXT_HOLDER_ONLY_BYTES: usize = 33` (`1 + 32`), `RECOVERY_BUNDLE_PLAINTEXT_WITH_PUBLISHER_BYTES: usize = 65` (`1 + 32 + 32`), `RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES: usize = 49` (`33 + 16`), and `RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES: usize = 81` (`65 + 16`).
//!   - Reuses `BYTES64_IDENTIFIER_BYTES` (`64`) and `EVM_PRINCIPAL_ID_BYTES` (`20`) from [`protocol_products::deployment_identity`], `KEY_COMMITMENT_DOMAIN_TAG` (`b"CT-KEY-COMMIT-V1"`), `ML_DSA_87_PUBLIC_KEY_BYTES` (`2_592`), and `ML_DSA_87_SIGNATURE_BYTES` (`4_627`) from [`protocol_products::key_commitment`], and `ARGON2ID_VERSION_TAG` (`0x13`) plus `Argon2idParameterSet` hard bounds from [`crate::settings`].
//! - Passphrase policy constants (`IW-05`, `CR-07`):
//!   - `EFF_LONG_WORDLIST_SIZE: usize = 7_776` (`6^5` five-dice wordlist entries; `log2(7_776) ~= 12.9248` bits/word).
//!   - `EFF_DEFAULT_WORD_COUNT: usize = 6` (`~77.5` bits) and `EFF_HIGH_ASSURANCE_WORD_COUNT: usize = 8` (`~103.4` bits).
//!   - `MIN_CUSTOM_PASSPHRASE_UNICODE_CHARS: usize = 15` (NIST SP 800-63B-4 minimum Unicode scalar count; zero forced composition rules; spaces and Unicode permitted), `MAX_PASSPHRASE_UTF8_BYTES: usize = 1_024` (hard UTF-8 byte cap with zero silent truncation), and `RECOMMENDED_MIN_OFFLINE_ENTROPY_BITS: u16 = 70` (threshold below which custom passphrases trigger a visible non-silent strength advisory).
//!
//! Architectural surface — closed identifiers, validated bundle records, KDF/AEAD/provenance operations, and V2 seams:
//! - Closed boundary-admitted identifier enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` and nonzero `u8` `wire_code` order (`0_u8` reserved and refused), total lowercase snake-case `const fn name(self) -> &'static str`, and fallible `try_from_name(name: &str) -> Result<Self, RecoveryBundleRefusal>` (delegated by `TryFrom<&str>`):
//!   - `RecoveryBundleVersion` (`V1`; `"v1"`, wire code `1_u8`; unknown spelling refuses with `RecoveryBundleRefusal::UnsupportedBundleVersion { version_text }`).
//!   - `RecoveryBundleKdfProfile` (`Argon2idV0x13`, `RecoveryKeyKmac256`; `"argon2id_v0x13"`, `"recovery_key_kmac256"`, wire codes `1_u8`, `2_u8`; unknown spelling refuses with `RecoveryBundleRefusal::UnsupportedKdfProfile { profile_text }`).
//!   - `RecoveryBundleCipherProfile` (`Aes256GcmKmac256Cmt4V1`; `"aes_256_gcm_kmac256_cmt4_v1"`, wire code `1_u8`; unknown spelling refuses with `RecoveryBundleRefusal::InvalidAadOrCiphertextFraming`).
//!   - `RecoveryBundleBindingStatus` (`UnboundAtExport`, `BoundAtExport`; `"unbound_at_export"`, `"bound_at_export"`, wire codes `1_u8`, `2_u8`).
//!   - `RecoveryBundleTopLevelField` (`BundleVersion`, `PrincipalIdForm`, `PrincipalId`, `SigningScheme`, `HandshakeCommitmentForm`, `HandshakeCommitment`, `PqAnchorCommitmentForm`, `PqAnchorCommitment`, `Caip2ChainId`, `BindingStatusAtBackup`, `HasPublisherDerivationSeed`, `KdfProfile`, `KdfParams`, `CipherProfile`, `Nonce`, `KeyCommitment`, `Ciphertext`, `CreatedAtUtcSecs`, `PqProvenance`; exact snake-case JSON key spellings, wire codes `1_u8..=19_u8`), `RecoveryBundleKdfParamsField` (`Version`, `MemoryKib`, `TimeCost`, `Lanes`, `Salt`, `OutputBytes`; wire codes `1_u8..=6_u8`), and `RecoveryBundleProvenanceField` (`Scheme`, `Context`, `PublicKey`, `Signature`; wire codes `1_u8..=4_u8`).
//!   - `RecoveryPassphraseGenerationKind` (`EffSixWord`, `EffEightWord`, `RecoveryKey256Bit`; `"eff_six_word"`, `"eff_eight_word"`, `"recovery_key_256_bit"`, wire codes `1_u8..=3_u8`).
//!   - `PassphraseStrengthAdvisory` (`MeetsRecommended70Bits`, `BelowRecommended70Bits`; `"meets_recommended_70_bits"`, `"below_recommended_70_bits"`, wire codes `1_u8`, `2_u8`).
//!   - `RecoveryBundleProvenanceStatus` (`Absent`, `VerifiedMlDsa87`; `"absent"`, `"verified_ml_dsa_87"`, wire codes `1_u8`, `2_u8`).
//!   - Additive V2 seam descriptor `RecoveryBundleV2SeamKind` (`Slip39ThresholdShares`, `HsmWrappingPkcs11V32`, `SplitSecret2Skd`; `"slip39_threshold_shares"`, `"hsm_wrapping_pkcs11_v32"`, `"split_secret_2skd"`, wire codes `1_u8..=3_u8`, documenting the reserved zero-ECC V2 extension seams `D-V2-SLIP39-THRESHOLD-SHARES`, `D-V2-HSM-WRAPPING-PKCS11-V32`, and `D-V2-SPLIT-SECRET-2SKD` while `v1` admits zero V2 payloads).
//! - Validated recovery-bundle data objects (zero production `Default`, zero vendor types, secret fields strictly inside `SecretWrapper` or `SingleUseWrapper`):
//!   - `RecoveryBundleKdfParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): closed enum `Argon2id { params: Argon2idParameterSet, salt: [u8; RECOVERY_BUNDLE_SALT_BYTES] }` (validated via [`crate::settings`]) or `RecoveryKeyKmac256 { salt: [u8; RECOVERY_BUNDLE_SALT_BYTES] }` (enforcing non-zero salt on both variants).
//!   - `RecoveryBundlePqProvenance` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`): private validated `mldsa87_public_key: Vec<u8>` (`ML_DSA_87_PUBLIC_KEY_BYTES` `2_592` B, non-zero) and `mldsa87_signature: Vec<u8>` (`ML_DSA_87_SIGNATURE_BYTES` `4_627` B, non-zero) bound to `SignatureSchemeId::MlDsa87` and `RECOVERY_BUNDLE_PROVENANCE_CONTEXT`.
//!   - `RecoveryBundleAadHeader` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`): validated public AAD metadata binding `bundle_version: RecoveryBundleVersion`, `principal_id_form: PrincipalIdFormDescriptor` ([`protocol_products::deployment_identity`]), `principal_id: Vec<u8>` (`20` B non-zero on `EvmBytes20`, `64` B non-zero on `ProtocolBytes64`, aligned with `SuiteChainFormsIdentifier` from [`protocol_products::compatibility_suite`]), `signing_scheme: SignatureSchemeId` (handshake-admitted scheme from [`protocol_products::key_commitment`]), `handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor`, and `handshake_commitment: [u8; BYTES64_IDENTIFIER_BYTES]` (non-zero).
//!     Also binds `pq_anchor_commitment_form: PqKeyCommitmentFormDescriptor`, `pq_anchor_commitment: [u8; BYTES64_IDENTIFIER_BYTES]` (non-zero), `caip2_chain_id: String` (`3..=128` B printable ASCII `<ns>:<ref>`), `binding_status_at_backup: RecoveryBundleBindingStatus`, `has_publisher_derivation_seed: bool`, `kdf_params: RecoveryBundleKdfParams`, `cipher_profile: RecoveryBundleCipherProfile`, `nonce: [u8; RECOVERY_BUNDLE_NONCE_BYTES]` (non-zero), and `created_at_utc_secs: u64` (`> 0`).
//!   - `AdmittedRecoveryBundle` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; private fields): validated `header: RecoveryBundleAadHeader`, `key_commitment: [u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES]` (non-zero), `ciphertext: Vec<u8>` (`49` B when `!has_publisher_derivation_seed`, `81` B when `has_publisher_derivation_seed`), and `pq_provenance: Option<RecoveryBundlePqProvenance>`, exposing read-only accessors, deterministic `encode_canonical_aad(&self) -> Result<Vec<u8>, RecoveryBundleRefusal>`, and deterministic UTF-8 JSON serializer `to_canonical_json_bytes(&self) -> Result<Vec<u8>, RecoveryBundleRefusal>` (guaranteed `<= MAX_RECOVERY_BUNDLE_JSON_BYTES`).
//!   - Secret-bearing input/output carriers (`!Copy`, form-descriptor-only `Debug` and `Display`, zero raw secret bytes in diagnostics):
//!     - `RecoveryBundleSecretMaterial` (holding `pub holder_seed: SecretWrapper` of `SecretFormDescriptor::HolderSeed { declared_byte_length: 32 }` and `pub publisher_derivation_seed: Option<SecretWrapper>` of `SecretFormDescriptor::PublisherDerivationSeed { declared_byte_length: 32 }`, both `SecretCustodyClass::CustodyProtected` from [`boundary_wrappers::secret_wrapper`]).
//!     - `RecoveryUnlockSecret` (closed enum `Passphrase(SecretWrapper)` or `RecoveryKey256(SecretWrapper)` under `SecretMaterialKind::DerivedKeyMaterial`, `SecretCustodyClass::MemoryOnly`, paired with `RecoveryPassphraseEvaluation { pub estimated_entropy_bits: u16, pub advisory: PassphraseStrengthAdvisory }`).
//!     - `RecoveryBundleSealDeps<'a>`, `RecoveryBundleUnsealDeps<'a>`, and `RecoveryBundleProvenanceDeps<'a>` holding only the narrow injected port call dependencies each function invokes (`&'a EntropyCallDeps`, `&'a HashingCallDeps`, `&'a KdfCallDeps`, `&'a SignatureCallDeps` from [`entropy_port::call`], [`hashing_port::call`], [`kdf_port::call`], and [`signature_port::call`], aligned with `SuiteKdfIdentifier::Kmac256`, `CredentialForm`, and `SidecarWrapSuiteIdentifier::Kmac256OptionH1` across [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`]).
//!     - Named direct two-arm return aliases (`Result<..., IdentityLifecycleError>` or `Result<..., RecoveryBundleRefusal>` with zero per-function wrapper structs) and sendable future aliases `RecoveryBundleSealFuture<'a>` / `RecoveryBundleVerifyProvenanceFuture<'a>` for functions awaiting `call_entropy` or `call_signature`:
//!       - `parse_and_admit_recovery_bundle_json(raw_json: &[u8]) -> Result<AdmittedRecoveryBundle, RecoveryBundleRefusal>`
//!       - `encode_canonical_bundle_aad(header: &RecoveryBundleAadHeader) -> Result<Vec<u8>, RecoveryBundleRefusal>`
//!       - `evaluate_custom_passphrase_policy(passphrase: &SecretWrapper) -> Result<RecoveryPassphraseEvaluation, RecoveryBundleRefusal>`
//!       - `generate_recovery_secret<'a>(deps: &'a EntropyCallDeps, params: GenerateRecoverySecretParams) -> GenerateRecoverySecretFuture<'a>` (`Result<RecoveryUnlockSecret, IdentityLifecycleError>`)
//!       - `verify_bundle_provenance_pre_kdf<'a>(deps: &RecoveryBundleProvenanceDeps<'a>, params: VerifyBundleProvenanceParams<'a>) -> RecoveryBundleVerifyProvenanceFuture<'a>` (`Result<RecoveryBundleProvenanceStatus, IdentityLifecycleError>`)
//!       - `seal_recovery_bundle<'a>(deps: &RecoveryBundleSealDeps<'a>, params: SealRecoveryBundleParams<'a>, secrets: RecoveryBundleSecretMaterial) -> RecoveryBundleSealFuture<'a>` (`Result<SealedRecoveryBundleOutput, IdentityLifecycleError>`)
//!       - `unseal_recovery_bundle(deps: &RecoveryBundleUnsealDeps<'_>, params: UnsealRecoveryBundleParams<'_>) -> Result<RecoveryBundleSecretMaterial, IdentityLifecycleError>`
//!       - `decrypt_recovery_bundle_framing(bundle: &AdmittedRecoveryBundle, aead_key: &SecretWrapper, expected_key_commitment: &[u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES]) -> Result<RecoveryBundleSecretMaterial, RecoveryBundleRefusal>` (pure framing + constant-time `CMT-4` + single-use `SingleUseWrapper`-guarded `AES-256-GCM` decryptor directly targeted by `fuzz_recovery_bundle_decrypt_framing`).
//!
//! Test-support, `proptest`, and dual coverage-guided fuzzing contract (`XA-01`):
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `RecoveryBundleAadHeader`, `AdmittedRecoveryBundle`, `RecoveryBundlePqProvenance`, `RecoveryBundleSecretMaterial`, `SealRecoveryBundleParams`, `UnsealRecoveryBundleParams`, `RecoveryBundleParseRegressionCase`, and `RecoveryBundleDecryptFramingRegressionCase`.
//!   - Multi-sample seeded `proptest` valid generator `arb_valid_recovery_bundle_json` covering both `Argon2idV0x13` (all three presets + exact boundary extremes across `m`, `t`, `p`, `m >= 8 * p`, `m * t`) and `RecoveryKeyKmac256`, both `EvmBytes20` and `ProtocolBytes64` principals, both `UnboundAtExport` and `BoundAtExport` statuses, with and without `publisher_derivation_seed`, and with and without `ML-DSA-87` `pq_provenance`.
//!   - Shrinking malformed-encoding `proptest` generators:
//!     - `arb_malformed_recovery_bundle_json`: oversized `> 32_768` B buffers, invalid UTF-8, nesting depth `> 4`, duplicate keys in top-level / `kdf_params` / `pq_provenance`, unknown fields, unsupported `bundle_version` and `kdf_profile`, out-of-bounds `Argon2id` parameters (`m < 8 * p`, `m * t > 1_048_576`, wrong `v != 0x13`), zero salts/nonces/commitments/principals, wrong ciphertext lengths, and malformed `ML-DSA-87` provenance lengths.
//!     - `arb_malformed_recovery_bundle_decrypt_framing`: mismatched `CMT-4` `key_commitment`, tampered AAD fields, bit-flipped ciphertext/GCM tags, truncated or overlong ciphertext frames, invalid plaintext version byte (`!= 0x01_u8`), plaintext length vs `has_publisher_derivation_seed` mismatches, and all-zero decrypted `holder_seed` or `publisher_derivation_seed`.
//!   - Persisted regression fixtures (`RecoveryBundleParseRegressionCase` and `RecoveryBundleDecryptFramingRegressionCase`) replayed deterministically by unit tests (`FileFailurePersistence::SourceParallel("proptest-regressions")`).
//! - Two coverage-guided fuzz targets in `packages/concrete-identity-stage/fuzz/Cargo.toml` (`XA-01`):
//!   1. Binary `fuzz_recovery_bundle_parse_and_admit` (`fuzz/fuzz_targets/fuzz_recovery_bundle_parse_and_admit.rs`): exercises `parse_and_admit_recovery_bundle_json`, `encode_canonical_bundle_aad`, `AdmittedRecoveryBundle::to_canonical_json_bytes`, `evaluate_custom_passphrase_policy`, and all closed identifier `try_from_name` admissions over arbitrary untrusted bytes, seeded from `arb_malformed_recovery_bundle_json`, configured with a `65_536`-byte maximum input length (strictly above `MAX_RECOVERY_BUNDLE_JSON_BYTES` `32_768` B so pre-parse truncation/refusal paths are fuzzed) and bounded run count/duration, persisting reduced failing inputs as `RecoveryBundleParseRegressionCase` fixtures replayed by unit tests.
//!   2. Binary `fuzz_recovery_bundle_decrypt_framing` (`fuzz/fuzz_targets/fuzz_recovery_bundle_decrypt_framing.rs`): exercises `encode_canonical_bundle_aad` and `decrypt_recovery_bundle_framing` (bypassing slow `Argon2id` hashing to sustain high fuzzing exec/s over `CMT-4` constant-time key-commitment verification, single-use `AES-256-GCM` authentication, plaintext version-byte/length framing, and all-zero seed refusal), seeded from `arb_malformed_recovery_bundle_decrypt_framing`, configured with a `65_536`-byte maximum input length and bounded run count/duration, persisting reduced failing inputs as `RecoveryBundleDecryptFramingRegressionCase` fixtures replayed by unit tests.
//!
//! Branches (canonical `Ord`, `ALL`, `name`, `wire_code`, and `try_from_name` across all closed recovery-bundle identifier enums):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `RecoveryBundleVersion`, `RecoveryBundleKdfProfile`, `RecoveryBundleCipherProfile`, `RecoveryBundleBindingStatus`, `RecoveryBundleTopLevelField`, `RecoveryBundleKdfParamsField`, `RecoveryBundleProvenanceField`, `RecoveryPassphraseGenerationKind`, `PassphraseStrengthAdvisory`, `RecoveryBundleProvenanceStatus`, and `RecoveryBundleV2SeamKind` is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every closed-set variant in strictly ascending `ALL` and nonzero `u8` `wire_code` order (`0_u8` reserved).
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//! - `BRANCH-BUNDLE-IDENTIFIER-SPELLING-AND-ADMIT`: Condition: any closed identifier variant is queried via `name(self)` / `wire_code(self)`, or boundary text `name` is admitted via `try_from_name(name)` / `TryFrom<&str>`.
//!   Decision: exhaustive `match` maps each variant to its canonical lowercase snake-case `&'static str` and nonzero `u8` code; known spellings return `Ok(variant)`; unknown spellings fail closed (`UnsupportedBundleVersion` on `RecoveryBundleVersion`, `UnsupportedKdfProfile` on `RecoveryBundleKdfProfile`, `UnknownJsonField` on field enums, `InvalidAadOrCiphertextFraming` on cipher/status enums).
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns canonical spelling/code, `Ok(variant)`, or the exact `RecoveryBundleRefusal` variant.
//!
//! Branches (`parse_and_admit_recovery_bundle_json`):
//! - `BRANCH-PARSE-BYTES-EXCEED-MAXIMUM`: Condition: `raw_json.len() > MAX_RECOVERY_BUNDLE_JSON_BYTES` (`32_768`).
//!   Decision: enforces pre-parse byte ceiling before UTF-8 decoding or `serde_json` allocation (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(RecoveryBundleRefusal::BytesExceedMaximum { actual_bytes: raw_json.len(), max_bytes: MAX_RECOVERY_BUNDLE_JSON_BYTES })`.
//! - `BRANCH-PARSE-INVALID-UTF8`: Condition: `raw_json.len() <= MAX_RECOVERY_BUNDLE_JSON_BYTES` and `std::str::from_utf8(raw_json)` fails.
//!   Decision: rejects non-UTF-8 bytes ahead of lexical scanning or JSON parsing.
//!   Dependency: `std::str::from_utf8`.
//!   Outcome: returns `Err(RecoveryBundleRefusal::InvalidUtf8)`.
//! - `BRANCH-PARSE-DEPTH-EXCEEDED`: Condition: bounded UTF-8 lexical pre-scanner observes container nesting depth `> MAX_RECOVERY_BUNDLE_JSON_DEPTH` (`4`).
//!   Decision: refuses deeply nested JSON ahead of `serde_json::from_slice` recursion (`XA-01`).
//!   Dependency: bounded JSON lexical pre-scanner.
//!   Outcome: returns `Err(RecoveryBundleRefusal::JsonDepthExceedsMaximum { max_depth: MAX_RECOVERY_BUNDLE_JSON_DEPTH })`.
//! - `BRANCH-PARSE-DUPLICATE-KEY`: Condition: bounded UTF-8 lexical pre-scanner observes two identical object keys within the same JSON object scope (top-level, `kdf_params`, or `pq_provenance`).
//!   Decision: refuses ambiguous duplicate JSON keys fail-closed instead of last-write-wins (`XA-01`).
//!   Dependency: bounded JSON lexical pre-scanner.
//!   Outcome: returns `Err(RecoveryBundleRefusal::DuplicateJsonKey { key })`.
//! - `BRANCH-PARSE-MALFORMED-SYNTAX-OR-SHAPE`: Condition: pre-scan passes and `serde_json::from_slice` fails, the JSON root is not an object, visited key count exceeds `MAX_RECOVERY_BUNDLE_JSON_KEY_COUNT` (`64`), or any required field is missing or has the wrong JSON type.
//!   Decision: maps syntax, key-count, missing-field, and type-mismatch failures to secret-free `MalformedSyntax` without echoing raw bytes.
//!   Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(RecoveryBundleRefusal::MalformedSyntax)`.
//! - `BRANCH-PARSE-UNKNOWN-FIELD`: Condition: top-level, `kdf_params`, or `pq_provenance` JSON object contains any key unrecognized by `RecoveryBundleTopLevelField`, `RecoveryBundleKdfParamsField`, or `RecoveryBundleProvenanceField` (or Argon2 fields under `recovery_key_kmac256`).
//!   Decision: refuses unknown JSON fields fail-closed (`XA-01`).
//!   Dependency: `RecoveryBundleTopLevelField::try_from_name`, `RecoveryBundleKdfParamsField::try_from_name`, `RecoveryBundleProvenanceField::try_from_name`.
//!   Outcome: returns `Err(RecoveryBundleRefusal::UnknownJsonField { field_name })`.
//! - `BRANCH-PARSE-UNSUPPORTED-VERSION-OR-KDF-PROFILE`: Condition: `"bundle_version"` fails `RecoveryBundleVersion::try_from_name` (`!= "v1"`) or `"kdf_profile"` fails `RecoveryBundleKdfProfile::try_from_name` (not `"argon2id_v0x13"` or `"recovery_key_kmac256"`).
//!   Decision: refuses unrecognized bundle schema versions and unsupported KDF profiles (including deferred V2 profiles) ahead of KDF bound or framing checks.
//!   Dependency: `RecoveryBundleVersion::try_from_name` and `RecoveryBundleKdfProfile::try_from_name`.
//!   Outcome: returns `Err(RecoveryBundleRefusal::UnsupportedBundleVersion { version_text })` or `Err(RecoveryBundleRefusal::UnsupportedKdfProfile { profile_text })`.
//! - `BRANCH-PARSE-ARGON2ID-BOUNDS-REFUSED`: Condition: `kdf_profile == Argon2idV0x13` and `kdf_params` carries `version != ARGON2ID_VERSION_TAG` (`0x13`), `output_bytes != RECOVERY_BUNDLE_MASTER_KEY_BYTES` (`32`), or `(memory_kib, time_cost, lanes)` fails `Argon2idParameterSet::try_new` (`lanes` outside `1..=8`, `m < 8 * p`, `m` outside `19_456..=262_144`, `t` outside `2..=16`, or `m * t` outside `38_912..=1_048_576`).
//!   Decision: delegates parameter admission directly to `Argon2idParameterSet::try_new` from [`crate::settings`] so bundle intake and settings admission enforce identical `XA-01` bounds (`NF-M13`).
//!   Dependency: `Argon2idParameterSet::try_new` from [`crate::settings`].
//!   Outcome: returns `Err(RecoveryBundleRefusal::Argon2idBoundsRefused)`.
//! - `BRANCH-PARSE-INVALID-AAD-OR-CIPHERTEXT-FRAMING`: Condition: version, KDF profile, and KDF bounds pass, and any AAD or ciphertext invariant fails: unrecognized `principal_id_form`, `signing_scheme`, `handshake_commitment_form`, `pq_anchor_commitment_form`, `binding_status_at_backup`, or `cipher_profile`; non-handshake-admitted `signing_scheme` or non-`MlDsa87` `pq_anchor_commitment` posture; invalid hex/base64 encoding or wrong byte length on `principal_id`, `salt`, `handshake_commitment`, `pq_anchor_commitment`, `nonce`, `key_commitment`, or `ciphertext` (`!= 49` B when `!has_publisher_derivation_seed` or `!= 81` B when `has_publisher_derivation_seed`).
//!   Also triggers on all-zero `principal_id`, `salt`, `nonce`, `handshake_commitment`, `pq_anchor_commitment`, or `key_commitment`, invalid `caip2_chain_id` syntax/length (`outside 3..=128` B or missing `':'`), `created_at_utc_secs == 0`, or malformed `pq_provenance` (wrong scheme, wrong context `!= RECOVERY_BUNDLE_PROVENANCE_CONTEXT`, wrong `ML-DSA-87` public key `!= 2_592` B or signature `!= 4_627` B, or all-zero key/signature).
//!   Decision: fails closed on every public AAD, ciphertext-framing, and provenance-framing defect before any KDF or AEAD work runs.
//!   Dependency: `PrincipalIdFormDescriptor::try_from_name` ([`protocol_products::deployment_identity`]), `SignatureSchemeId::try_from_name`, `HandshakeKeyCommitmentFormDescriptor::try_from_name`, and `PqKeyCommitmentFormDescriptor::try_from_name` ([`protocol_products::key_commitment`]).
//!   Outcome: returns `Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)`.
//! - `BRANCH-PARSE-ADMITTED`: Condition: all pre-parse ceilings, JSON structural rules, version/KDF bounds, and AAD/ciphertext/provenance invariants hold.
//!   Decision: seals the validated `RecoveryBundleAadHeader`, `key_commitment`, `ciphertext`, and optional `pq_provenance` into `AdmittedRecoveryBundle`.
//!   Dependency: none.
//!   Outcome: returns `Ok(AdmittedRecoveryBundle)`.
//!
//! Branches (`encode_canonical_bundle_aad` and `AdmittedRecoveryBundle::to_canonical_json_bytes`):
//! - `BRANCH-ENCODE-AAD-CANONICAL`: Condition: validated `RecoveryBundleAadHeader` is serialized into canonical binary AAD.
//!   Decision: sizes the buffer using `usize::checked_add` and `u32::try_from` (zero bare `+`, zero `as`) and writes `RECOVERY_BUNDLE_AAD_DOMAIN_TAG` (`b"CT-RECOVERY-BUNDLE-AAD-V1"`) followed by all `16` AAD-bound fields in fixed canonical order (`bundle_version`, `principal_id_form`, `principal_id`, `signing_scheme`, `handshake_commitment_form`, `handshake_commitment`, `pq_anchor_commitment_form`, `pq_anchor_commitment`, `caip2_chain_id`, `binding_status_at_backup`, `has_publisher_derivation_seed`, `kdf_profile`, `kdf_params`, `cipher_profile`, `nonce`, `created_at_utc_secs`).
//!   Dependency: `usize::checked_add`, `u32::try_from`, and closed identifier `wire_code()` methods.
//!   Outcome: returns `Ok(Vec<u8>)` (or `Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)` on checked length overflow).
//! - `BRANCH-SERIALIZE-BUNDLE-CANONICAL-JSON`: Condition: `AdmittedRecoveryBundle::to_canonical_json_bytes(&self)` serializes an admitted bundle to UTF-8 JSON.
//!   Decision: writes deterministic snake-case JSON keys with zero duplicate keys and verifies `encoded.len() <= MAX_RECOVERY_BUNDLE_JSON_BYTES` (`32_768`).
//!   Dependency: `serde_json::to_vec`.
//!   Outcome: returns `Ok(Vec<u8>)` passing `parse_and_admit_recovery_bundle_json` round-trip identically (or `Err(RecoveryBundleRefusal::BytesExceedMaximum { .. })` if the encoded length exceeds `MAX_RECOVERY_BUNDLE_JSON_BYTES`).
//!
//! Branches (`evaluate_custom_passphrase_policy`):
//! - `BRANCH-PASSPHRASE-EXCEEDS-MAX-UTF8-BYTES`: Condition: `passphrase.expose_secret_bytes().len() > MAX_PASSPHRASE_UTF8_BYTES` (`1_024`).
//!   Decision: refuses overlong passphrases without silent truncation (`IW-05`, `CR-07`).
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(RecoveryBundleRefusal::PassphrasePolicyRefused)`.
//! - `BRANCH-PASSPHRASE-INVALID-UTF8-OR-TOO-SHORT`: Condition: byte length `<= 1_024` and bytes are not valid UTF-8 or `text.chars().count() < MIN_CUSTOM_PASSPHRASE_UNICODE_CHARS` (`15`).
//!   Decision: enforces NIST SP 800-63B-4 `>= 15` Unicode character floor while permitting spaces and Unicode with zero forced composition rules.
//!   Dependency: `std::str::from_utf8` and `str::chars`.
//!   Outcome: returns `Err(RecoveryBundleRefusal::PassphrasePolicyRefused)`.
//! - `BRANCH-PASSPHRASE-BREACHED-BLOCKLIST`: Condition: valid UTF-8 passphrase with `>= 15` Unicode chars matches the bounded breached-password blocklist (normalized case-folded comparison without logging or echoing passphrase bytes).
//!   Decision: refuses known breached passphrases per NIST SP 800-63B-4 (`IW-05`).
//!   Dependency: bounded breached-passphrase blocklist matcher.
//!   Outcome: returns `Err(RecoveryBundleRefusal::PassphrasePolicyRefused)`.
//! - `BRANCH-PASSPHRASE-ADMITTED-WITH-ADVISORY`: Condition: valid UTF-8 passphrase with `>= 15` Unicode chars and `<= 1_024` B is absent from the breached blocklist.
//!   Decision: computes deterministic conservative offline-entropy estimate `estimated_entropy_bits: u16` and classifies `< RECOMMENDED_MIN_OFFLINE_ENTROPY_BITS` (`70`) as `PassphraseStrengthAdvisory::BelowRecommended70Bits` and `>= 70` as `PassphraseStrengthAdvisory::MeetsRecommended70Bits`.
//!   Dependency: deterministic entropy estimator.
//!   Outcome: returns `Ok(RecoveryPassphraseEvaluation { estimated_entropy_bits, advisory })`.
//!
//! Branches (`generate_recovery_secret`):
//! - `BRANCH-GENERATE-SECRET-ENTROPY-ERROR`: Condition: `call_entropy` ([`entropy_port::call`]) returns `Err(entropy_err)` while drawing OS CSPRNG bytes for `EffSixWord`, `EffEightWord`, or `RecoveryKey256Bit`.
//!   Decision: surfaces `entropy_err` unchanged inside `IdentityLifecycleError::Entropy` without fallback to a weak PRNG (`CR-07`).
//!   Dependency: `call_entropy` from [`entropy_port::call`], `EntropyRequestProduct::encode` from [`entropy_port::declaration`].
//!   Outcome: resolves to `Err(IdentityLifecycleError::Entropy(Box::new(entropy_err)))`.
//! - `BRANCH-GENERATE-SECRET-EFF-PASSPHRASE`: Condition: `params.kind` is `EffSixWord` (`6` words) or `EffEightWord` (`8` words) and `call_entropy` returns valid `EntropyDrawProduct` bytes.
//!   Decision: selects `6` or `8` words from the `7_776`-entry EFF Long Wordlist via unbiased rejection sampling (refusing modulo bias), joins words with single ASCII spaces into a zeroizing buffer, seals into `SecretWrapper` (`DerivedKeyMaterial`, `MemoryOnly`), and scrubs all intermediates.
//!   Dependency: `call_entropy` ([`entropy_port::call`]), `EntropyDrawProduct::decode_receipt` ([`entropy_port::declaration`]), and `SecretWrapper::try_new` ([`boundary_wrappers::secret_wrapper`]).
//!   Outcome: resolves to `Ok(RecoveryUnlockSecret::Passphrase(secret))`.
//! - `BRANCH-GENERATE-SECRET-RECOVERY-KEY-256`: Condition: `params.kind` is `RecoveryKey256Bit` and `call_entropy` returns `32` non-zero CSPRNG bytes.
//!   Decision: verifies non-zero bytes, wraps directly into `SecretWrapper` (`DerivedKeyMaterial`, `MemoryOnly`, `32` B), and scrubs intermediates (`IW-05`, `CR-07`).
//!   Dependency: `call_entropy` ([`entropy_port::call`]), `EntropyDrawProduct::decode_receipt` ([`entropy_port::declaration`]), and `SecretWrapper::try_new` ([`boundary_wrappers::secret_wrapper`]).
//!   Outcome: resolves to `Ok(RecoveryUnlockSecret::RecoveryKey256(secret))`.
//!
//! Branches (`verify_bundle_provenance_pre_kdf`):
//! - `BRANCH-PROVENANCE-ABSENT`: Condition: `params.bundle.pq_provenance()` is `None`.
//!   Decision: skips `ML-DSA-87` provenance verification cleanly because `pq_provenance` is additive and optional on `.ctrecovery.json` `v1`.
//!   Dependency: none.
//!   Outcome: resolves to `Ok(RecoveryBundleProvenanceStatus::Absent)`.
//! - `BRANCH-PROVENANCE-KEY-COMMITMENT-MISMATCH`: Condition: `params.bundle.pq_provenance()` is `Some(prov)` and `cSHAKE256-512` over `SignatureSchemeId::MlDsa87.frame_commitment_preimage(prov.mldsa87_public_key())` computed via `call_hashing` ([`hashing_port::call`]) does not constant-time equal `params.bundle.header().pq_anchor_commitment()`.
//!   Decision: rejects mismatched provenance public key ahead of signature verification or Argon2id KDF (`IW-05`, `X33`).
//!   Dependency: `SignatureSchemeId::frame_commitment_preimage` ([`protocol_products::key_commitment`]), `call_hashing` ([`hashing_port::call`]), and `subtle::ConstantTimeEq`.
//!   Outcome: resolves to `Err(IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::ProvenanceSignatureInvalid))` (or `Err(IdentityLifecycleError::Hashing(Box::new(err)))` if `call_hashing` fails).
//! - `BRANCH-PROVENANCE-SIGNATURE-REFUSED`: Condition: provenance key commitment matches `pq_anchor_commitment`, provenance transcript digest is computed via `call_hashing`, and `call_signature` ([`signature_port::call`], `SignatureIdentifier::MlDsa87`, `SignatureOperationKind::Verify`, `ctx = "chaintorrent.recovery-bundle.v1"`) returns `Err(sig_err)`.
//!   Decision: maps cryptographic verification `SignatureDisposition::ValueRefusal` to `IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::ProvenanceSignatureInvalid)` and propagates non-`ValueRefusal` `SignatureError` (such as `PreEffectFailure` wiring error) unchanged inside `IdentityLifecycleError::Signature`.
//!   Dependency: `encode_canonical_bundle_aad`, `call_hashing` ([`hashing_port::call`]), and `call_signature` ([`signature_port::call`]).
//!   Outcome: resolves to `Err(IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::ProvenanceSignatureInvalid))` or `Err(IdentityLifecycleError::Signature(Box::new(sig_err)))`.
//! - `BRANCH-PROVENANCE-VERIFIED`: Condition: `pq_provenance` key commitment matches `pq_anchor_commitment` and `call_signature` returns `Ok(SignatureCallOutput::VerificationReceipt(_))`.
//!   Decision: confirms pre-KDF `ML-DSA-87` authenticity over canonical AAD, `key_commitment`, and `ciphertext` without touching KDF memory (`IW-05`, `X33`).
//!   Dependency: `encode_canonical_bundle_aad`, `call_hashing` ([`hashing_port::call`]), and `call_signature` ([`signature_port::call`]).
//!   Outcome: resolves to `Ok(RecoveryBundleProvenanceStatus::VerifiedMlDsa87)`.
//!
//! Branches (`decrypt_recovery_bundle_framing`):
//! - `BRANCH-DECRYPT-FRAMING-INVALID-KEY-LENGTH`: Condition: `aead_key.expose_secret_bytes().len() != RECOVERY_BUNDLE_AEAD_KEY_BYTES` (`32`).
//!   Decision: refuses wrong-width AEAD key ahead of `CMT-4` commitment or cipher initialization.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)`.
//! - `BRANCH-DECRYPT-FRAMING-CMT4-MISMATCH`: Condition: `aead_key` is `32` B and constant-time comparison (`subtle::ConstantTimeEq`) of `expected_key_commitment` against `bundle.key_commitment()` fails.
//!   Decision: refuses wrong passphrase / wrong recovery key before invoking `AES-256-GCM` so wrong-passphrase failures stay strictly distinct from ciphertext tampering (`IW-05`, `CR-07`).
//!   Dependency: `subtle::ConstantTimeEq`.
//!   Outcome: returns `Err(RecoveryBundleRefusal::KeyCommitmentMismatch)`.
//! - `BRANCH-DECRYPT-FRAMING-AEAD-AUTH-FAILED`: Condition: `CMT-4` key commitment matches, canonical AAD is encoded via `encode_canonical_bundle_aad`, `aead_key` is bound into a move-only `SingleUseWrapper` ([`boundary_wrappers::single_use_wrapper`]) for single-use `AES-256-GCM` decryption, and GCM tag authentication fails.
//!   Decision: consumes/zeroizes the single-use AEAD key wrapper and refuses tampered ciphertext or AAD fail-closed (`IW-05`, `CR-07`).
//!   Dependency: `encode_canonical_bundle_aad`, `SingleUseWrapper` ([`boundary_wrappers::single_use_wrapper`]), and private `aes-gcm` `AES-256-GCM`.
//!   Outcome: returns `Err(RecoveryBundleRefusal::AeadAuthenticationFailed)`.
//! - `BRANCH-DECRYPT-FRAMING-INVALID-PLAINTEXT-OR-ZERO-SEED`: Condition: `AES-256-GCM` tag verifies, and the decrypted plaintext fails `[0x01_u8 || holder_seed_32b || optional_publisher_seed_32b]` framing (leading byte `!= RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1`, length `!= 33` when `!has_publisher_derivation_seed` or `!= 65` when `has_publisher_derivation_seed`, or all-zero `holder_seed` or `publisher_derivation_seed`).
//!   Decision: scrubs the decrypted plaintext buffer in place immediately and refuses malformed plaintext framing.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)`.
//! - `BRANCH-DECRYPT-FRAMING-SUCCESS`: Condition: `CMT-4` matches, `AES-256-GCM` tag verifies, plaintext starts with `0x01_u8`, length matches `has_publisher_derivation_seed`, and all seed slices are non-zero.
//!   Decision: moves `holder_seed` (`32` B, `SecretFormDescriptor::HolderSeed`) and optional `publisher_derivation_seed` (`32` B, `SecretFormDescriptor::PublisherDerivationSeed`) into `SecretWrapper` custody and scrubs the decrypted buffer immediately (`CR-07`).
//!   Dependency: `SecretWrapper::try_new` ([`boundary_wrappers::secret_wrapper`]) and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(RecoveryBundleSecretMaterial)`.
//!
//! Branches (`seal_recovery_bundle` and `unseal_recovery_bundle`):
//! - `BRANCH-SEAL-INVALID-SEEDS-OR-PASSPHRASE-POLICY`: Condition: `seal_recovery_bundle` receives wrong-descriptor/wrong-length/all-zero `holder_seed` or `publisher_derivation_seed`, a custom passphrase failing `evaluate_custom_passphrase_policy`, or a `RecoveryKey256` whose length `!= 32` or is all-zero.
//!   Decision: refuses invalid seed custody or passphrase policy before drawing entropy or running KDF (`IW-05`, `CR-07`).
//!   Dependency: `SecretWrapper::{form_descriptor, expose_secret_bytes}` and `evaluate_custom_passphrase_policy`.
//!   Outcome: resolves to `Err(IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming))` or `Err(IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::PassphrasePolicyRefused))`.
//! - `BRANCH-SEAL-OR-UNSEAL-KDF-FAILURE`: Condition: during `seal_recovery_bundle` or `unseal_recovery_bundle`, `Argon2id` `v0x13` derivation via private RustCrypto `argon2` (`hash_password_into`) fails, or `call_kdf` ([`kdf_port::call`], `KdfIdentifier::Kmac256`) returns `Err(kdf_err)` when deriving `master_ikm`, `aead_key`, or `CMT-4` `key_commitment`.
//!   Decision: scrubs all transient secret buffers in place and maps RustCrypto `argon2` errors to `IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::Argon2idDerivationFailed)` (`PreEffectFailure`) and `kdf-port` errors unchanged into `IdentityLifecycleError::Kdf(Box::new(kdf_err))`.
//!   Dependency: private RustCrypto `argon2` (`NF-M13`) and `call_kdf` ([`kdf_port::call`]).
//!   Outcome: returns `Err(IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::Argon2idDerivationFailed))` or `Err(IdentityLifecycleError::Kdf(Box::new(kdf_err)))`.
//! - `BRANCH-SEAL-SUCCESS-WITH-OPTIONAL-PROVENANCE`: Condition: seeds, unlock secret, `entropy-port` salt/nonce draws, KDF (`Argon2idV0x13` or `RecoveryKeyKmac256`), `KMAC256` `aead_key` + `CMT-4` `key_commitment`, single-use `AES-256-GCM` encryption over canonical binary AAD, and optional `ML-DSA-87` provenance signing via `call_hashing` + `call_signature` (`ctx = "chaintorrent.recovery-bundle.v1"`) all succeed.
//!   Decision: scrubs all intermediate plaintext, salt/nonce views, `master_ikm`, and `aead_key` buffers, validates canonical JSON serialization `<= MAX_RECOVERY_BUNDLE_JSON_BYTES`, and returns the sealed `AdmittedRecoveryBundle` plus canonical UTF-8 JSON bytes (`IW-05`, `CR-07`, `X33`).
//!   Dependency: `call_entropy` ([`entropy_port::call`]), `call_kdf` ([`kdf_port::call`]), `encode_canonical_bundle_aad`, `SingleUseWrapper` ([`boundary_wrappers::single_use_wrapper`]), private `aes-gcm`, `call_hashing` ([`hashing_port::call`]), `call_signature` ([`signature_port::call`]), and `AdmittedRecoveryBundle::to_canonical_json_bytes`.
//!   Outcome: resolves to `Ok(SealedRecoveryBundleOutput { bundle, canonical_json_bytes })`.
//! - `BRANCH-UNSEAL-DELEGATE-DECRYPT-FRAMING`: Condition: `unseal_recovery_bundle` completes KDF (`Argon2idV0x13` or `RecoveryKeyKmac256`) and derives `aead_key` + `CMT-4` `key_commitment` via `call_kdf` (`KdfIdentifier::Kmac256`), then delegates to `decrypt_recovery_bundle_framing`.
//!   Decision: scrubs `master_ikm` and `aead_key` immediately on return and surfaces either `Ok(RecoveryBundleSecretMaterial)` or the exact `RecoveryBundleRefusal` (`KeyCommitmentMismatch`, `AeadAuthenticationFailed`, or `InvalidAadOrCiphertextFraming`) wrapped in `IdentityLifecycleError::RecoveryBundle`.
//!   Dependency: `call_kdf` ([`kdf_port::call`]) and `decrypt_recovery_bundle_framing`.
//!   Outcome: returns `Ok(RecoveryBundleSecretMaterial)` or `Err(IdentityLifecycleError::RecoveryBundle(refusal))`.

mod crypto_ops;
mod decrypt_framing;
mod identifiers;
mod interface;
mod interface_ops;
mod json_intake;
mod kdf_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_regressions;
mod passphrase;
mod provenance;
mod records;
mod records_codec;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_crypto_and_provenance;
#[cfg(test)]
mod test_parse_and_aad;
#[cfg(test)]
mod test_passphrase_and_generate;
#[cfg(test)]
mod test_proptest_and_regressions;
#[cfg(test)]
mod test_provenance_and_refusals;

pub use self::crypto_ops::{seal_recovery_bundle, unseal_recovery_bundle};
pub use self::decrypt_framing::decrypt_recovery_bundle_framing;
pub use self::interface::{
    AdmittedRecoveryBundle, AdmittedRecoveryBundleConstructorParams, AdmittedRecoveryBundleReturn,
    EFF_DEFAULT_WORD_COUNT, EFF_HIGH_ASSURANCE_WORD_COUNT, EFF_LONG_WORDLIST_SIZE,
    GenerateRecoverySecretFuture, GenerateRecoverySecretParams, GenerateRecoverySecretReturn,
    HOLDER_SEED_BYTES, MAX_CAIP2_CHAIN_ID_BYTES, MAX_PASSPHRASE_UTF8_BYTES,
    MAX_RECOVERY_BUNDLE_JSON_BYTES, MAX_RECOVERY_BUNDLE_JSON_DEPTH,
    MAX_RECOVERY_BUNDLE_JSON_KEY_COUNT, MIN_CAIP2_CHAIN_ID_BYTES,
    MIN_CUSTOM_PASSPHRASE_UNICODE_CHARS, PUBLISHER_DERIVATION_SEED_BYTES,
    PassphraseStrengthAdvisory, RECOMMENDED_MIN_OFFLINE_ENTROPY_BITS,
    RECOVERY_BUNDLE_AAD_DOMAIN_TAG, RECOVERY_BUNDLE_AEAD_KEY_BYTES, RECOVERY_BUNDLE_AEAD_KEY_LABEL,
    RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES, RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES,
    RECOVERY_BUNDLE_CMT4_LABEL, RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES,
    RECOVERY_BUNDLE_MASTER_KEY_BYTES, RECOVERY_BUNDLE_NONCE_BYTES,
    RECOVERY_BUNDLE_PLAINTEXT_HOLDER_ONLY_BYTES, RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1,
    RECOVERY_BUNDLE_PLAINTEXT_WITH_PUBLISHER_BYTES, RECOVERY_BUNDLE_PROVENANCE_CONTEXT,
    RECOVERY_BUNDLE_PROVENANCE_DIGEST_DOMAIN, RECOVERY_BUNDLE_SALT_BYTES,
    RECOVERY_BUNDLE_TAG_BYTES, RECOVERY_KEY_BYTES, RECOVERY_KEY_MASTER_KDF_LABEL,
    RecoveryBundleAadHeader, RecoveryBundleAadHeaderConstructorParams, RecoveryBundleBindingStatus,
    RecoveryBundleBytesReturn, RecoveryBundleCipherProfile, RecoveryBundleDecryptFramingReturn,
    RecoveryBundleKdfParams, RecoveryBundleKdfParamsField, RecoveryBundleKdfProfile,
    RecoveryBundlePqProvenance, RecoveryBundlePqProvenanceConstructorParams,
    RecoveryBundleProvenanceDeps, RecoveryBundleProvenanceField, RecoveryBundleProvenanceStatus,
    RecoveryBundleSealDeps, RecoveryBundleSealFuture, RecoveryBundleSealKdfSelection,
    RecoveryBundleSealReturn, RecoveryBundleSecretMaterial, RecoveryBundleTopLevelField,
    RecoveryBundleUnsealDeps, RecoveryBundleUnsealReturn, RecoveryBundleV2SeamKind,
    RecoveryBundleVerifyProvenanceFuture, RecoveryBundleVerifyProvenanceReturn,
    RecoveryBundleVersion, RecoveryPassphraseEvaluation, RecoveryPassphraseEvaluationReturn,
    RecoveryPassphraseGenerationKind, RecoveryUnlockSecret, SealProvenanceSigningParams,
    SealRecoveryBundleParams, SealedRecoveryBundleOutput, UnsealRecoveryBundleParams,
    VerifyBundleProvenanceParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    MalformedRecoveryBundleDecryptFramingStrategy, MalformedRecoveryBundleJsonStrategy,
    RecoveryBundleDecryptFramingRegressionCase, RecoveryBundleParseRegressionCase,
    ValidRecoveryBundleJsonStrategy,
};
pub use self::json_intake::parse_and_admit_recovery_bundle_json;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmittedRecoveryBundleOverrides, RecoveryBundleAadHeaderOverrides,
    RecoveryBundleDecryptFramingRegressionCaseOverrides,
    RecoveryBundleParseRegressionCaseOverrides, RecoveryBundlePqProvenanceOverrides,
    RecoveryBundleSecretMaterialOverrides, SealRecoveryBundleParamsOverrides,
    UnsealRecoveryBundleParamsOverrides, build_admitted_recovery_bundle,
    build_publisher_derivation_seed_wrapper, build_recovery_bundle_aad_header,
    build_recovery_bundle_decrypt_framing_regression_case, build_recovery_bundle_execution_key,
    build_recovery_bundle_parse_regression_case, build_recovery_bundle_pq_provenance,
    build_recovery_bundle_secret_material, build_recovery_bundle_stage_key,
    build_seal_recovery_bundle_params, build_unseal_recovery_bundle_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_malformed_recovery_bundle_decrypt_framing, arb_malformed_recovery_bundle_json,
    arb_valid_recovery_bundle_json,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_regressions::{
    decrypt_recovery_bundle_framing_with_key_bytes_for_fuzz,
    evaluate_custom_passphrase_bytes_for_fuzz,
    persisted_recovery_bundle_decrypt_framing_regression_cases,
    persisted_recovery_bundle_parse_regression_cases,
};
pub use self::passphrase::{evaluate_custom_passphrase_policy, generate_recovery_secret};
pub use self::provenance::verify_bundle_provenance_pre_kdf;
pub use self::records_codec::encode_canonical_bundle_aad;
