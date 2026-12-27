//! Microsoft Authenticode trusted root and signer bounds, pre-parse artifact/bundle/countersignature ceilings, revocation posture, and call-deadline/retry settings admission over [`artifact_verifier_port::declaration`].
//!
//! This folder sits at the entry of `adapter-artifact-verifier-authenticode` with zero Win32 `WinVerifyTrust` handles, PKCS#7 vendor types, or runtime I/O dependencies and narrows untrusted JSON configuration documents (`&[u8]` or `&serde_json::Value`) into validated `AuthenticodeVerifierSettings` ahead of the pre-run DAG fold.
//! Every admitted settings instance binds strictly to `ArtifactVerifierIdentifier::Authenticode`, `ArtifactTargetOs::Windows`, `SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary`, and `ArtifactProvenanceFormDescriptor::TimestampedCounterSignature`, and enforces non-widening fail-closed Authenticode posture (mandatory RFC 3161 countersignature timestamping, unconditional refusal of revoked signers, and mandatory `id-kp-codeSigning` EKU) that configuration can never weaken.
//! Admission validates Windows target architectures, artifact roles, update channels, pre-parse ceilings, trusted root/signer bounds, certificate chain depth, countersignature clock-skew bounds, revocation mode, and call-deadline/retry bounds, surfacing failures exclusively through the distinct pre-fold configuration refusal type `AuthenticodeVerifierSettingsError` (separate from `ArtifactVerifierError` and runtime `ValueRefusal`).
//! Untrusted byte intake enforces a hard `16 KiB` pre-parse document ceiling ahead of JSON parsing and is exercised by the coverage-guided fuzz target defined by `fuzz/Cargo.toml` and `fuzz/fuzz_targets/settings.rs` seeded from this folder's shrinking malformed-settings generators with persisted unit-test regression replay.
//!
//! Requirements:
//! - `XA-01`
//! - `SI-04@v2`
//! - `IC-02`
//! - `XA-08@v2`
//! - `S30@v2`
//!
//! Architectural surface and owned types:
//! - Schema-version, pre-parse JSON ceiling, fixed Windows-only Authenticode posture, and operational bound/default constants:
//!   - `AUTHENTICODE_SETTINGS_SCHEMA_VERSION: &str = "v1"` — closed admitted configuration document schema version.
//!   - `AUTHENTICODE_VERIFIER_MEMBER_IDENTIFIER: ArtifactVerifierIdentifier = ArtifactVerifierIdentifier::Authenticode`, `AUTHENTICODE_VERIFIER_TARGET_OS: ArtifactTargetOs = ArtifactTargetOs::Windows`, `AUTHENTICODE_VERIFIER_BUNDLE_FORM: SignedArtifactBundleFormDescriptor = SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary`, and `AUTHENTICODE_VERIFIER_PROVENANCE_FORM: ArtifactProvenanceFormDescriptor = ArtifactProvenanceFormDescriptor::TimestampedCounterSignature` — fixed Windows-only Authenticode member, OS, bundle, and provenance bindings; keeping target OS fixed as a constant rather than a configurable field ensures no configuration document can misbind this Windows-only adapter to a non-Windows target (`IC-02`, `S30@v2`).
//!   - `AUTHENTICODE_REQUIRE_RFC3161_COUNTERSIGNATURE: bool = true`, `AUTHENTICODE_REJECT_REVOKED_SIGNERS: bool = true`, and `AUTHENTICODE_REQUIRE_CODE_SIGNING_EKU: bool = true` — non-widening fail-closed Authenticode verification invariants fixed as constants so no configuration document can disable timestamped countersignature verification for historical rotated keys, admit revoked signers, or accept non-code-signing certificates (`SI-04@v2`, `XA-08@v2`, `S30@v2`).
//!   - `MAX_AUTHENTICODE_SETTINGS_JSON_BYTES: usize = 16_384` (`16 KiB`) — pre-parse raw JSON document ceiling enforced strictly before `serde_json::from_slice` so untrusted configuration bytes cannot trigger unbounded parser allocation (`XA-01`).
//!   - Pre-parse payload ceiling defaults strictly inside [`artifact_verifier_port::declaration`] protocol bounds: `DEFAULT_MAX_ARTIFACT_BYTES: u64 = 134_217_728` (`128 MiB` inside `MIN_VERIFIED_ARTIFACT_BYTES..=MAX_VERIFIED_ARTIFACT_BYTES`, `1..=536_870_912`), `DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES: usize = 16_384` (`16 KiB` inside `MIN_SIGNATURE_BUNDLE_BYTES..=MAX_SIGNATURE_BUNDLE_BYTES`, `1..=16_384`), and `DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES: usize = 16_384` (`16 KiB` inside `MIN_PROVENANCE_PAYLOAD_BYTES..=MAX_PROVENANCE_PAYLOAD_BYTES`, `1..=16_384`, `XA-01`, `SI-04@v2`).
//!   - Trusted root, signer, certificate-chain, and countersignature clock-skew bounds (`XA-08@v2`, `S30@v2`):
//!     - `MIN_AUTHENTICODE_TRUSTED_SIGNER_KEYS: usize = 1` and `DEFAULT_MAX_TRUSTED_SIGNER_KEYS: usize = 16` (upper ceiling `MAX_TRUSTED_SIGNER_KEYS = 64` from [`artifact_verifier_port::declaration`]).
//!     - `MIN_AUTHENTICODE_TRUSTED_ROOT_CERTS: usize = 1`, `MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS: usize = 16`, and `DEFAULT_MAX_TRUSTED_ROOT_CERTS: usize = 4` — bounded count of pinned Authenticode trust-anchor root certificates preventing unbounded trust-store bloat.
//!     - `MIN_AUTHENTICODE_CERT_CHAIN_DEPTH: u8 = 2`, `MAX_AUTHENTICODE_CERT_CHAIN_DEPTH: u8 = 6`, and `DEFAULT_AUTHENTICODE_CERT_CHAIN_DEPTH: u8 = 4` — bounded X.509 certificate chain depth between leaf code-signing certificate and pinned root (`>= 2` prevents bare self-signed leaf bypass while `<= 6` bounds chain-walking work).
//!     - `MAX_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS: u64 = 300` (`5 min`) and `DEFAULT_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS: u64 = 60` (`60 s`, admitted range `0..=300`) — bounded RFC 3161 countersignature timestamp tolerance around key validity and retirement windows.
//!   - Process-boundary call-deadline and bounded retry defaults (`XA-01`, `S30@v2`):
//!     - `MIN_AUTHENTICODE_CALL_DEADLINE_MILLIS: u64 = 250`, `MAX_AUTHENTICODE_CALL_DEADLINE_MILLIS: u64 = 30_000` (`30 s`), and `DEFAULT_AUTHENTICODE_CALL_DEADLINE_MILLIS: u64 = 5_000` (`5 s`).
//!     - `MAX_AUTHENTICODE_RETRY_ATTEMPTS: u8 = 3` and `DEFAULT_AUTHENTICODE_RETRY_ATTEMPTS: u8 = 0` (fail-closed zero retries by default; admitted range `0..=3`).
//!     - `MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS: u64 = 50`, `MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS: u64 = 5_000`, `DEFAULT_AUTHENTICODE_RETRY_BASE_BACKOFF_MILLIS: u64 = 100`, and `DEFAULT_AUTHENTICODE_RETRY_MAX_BACKOFF_MILLIS: u64 = 1_000` (present iff `max_retry_attempts > 0`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending `Ord` order and total canonical lowercase snake-case `const fn name(self) -> &'static str`:
//!   - `AuthenticodeSettingsSchemaVersion` (`V1` `"v1"`, `ALL: [Self; 1]`) exposing `try_from_name(name: &str) -> AuthenticodeSettingsSchemaVersionAdmissionReturn` (delegated by `TryFrom<&str>`).
//!   - `AuthenticodeSettingsField` (`ALL: [Self; 16]`) exposing `try_from_name(name: &str) -> AuthenticodeSettingsFieldAdmissionReturn` (delegated by `TryFrom<&str>`):
//!     - Matrix and payload-ceiling keys: `SchemaVersion` (`"schema_version"`), `AllowedTargetArchitectures` (`"allowed_target_architectures"`), `AllowedArtifactRoles` (`"allowed_artifact_roles"`), `AllowedUpdateChannels` (`"allowed_update_channels"`), `MaxArtifactBytes` (`"max_artifact_bytes"`), `MaxSignatureBundleBytes` (`"max_signature_bundle_bytes"`), and `MaxProvenancePayloadBytes` (`"max_provenance_payload_bytes"`).
//!     - Trust, revocation, and deadline/retry keys: `MaxTrustedSignerKeys` (`"max_trusted_signer_keys"`), `MaxTrustedRootCerts` (`"max_trusted_root_certs"`), `MaxCertificateChainDepth` (`"max_certificate_chain_depth"`), `MaxCountersignatureClockSkewSeconds` (`"max_countersignature_clock_skew_seconds"`), `RevocationCheckMode` (`"revocation_check_mode"`), `CallDeadlineMillis` (`"call_deadline_millis"`), `MaxRetryAttempts` (`"max_retry_attempts"`), `RetryBaseBackoffMillis` (`"retry_base_backoff_millis"`), and `RetryMaxBackoffMillis` (`"retry_max_backoff_millis"`).
//!     - Closed-set field admission refuses unknown or extra keys fail-closed without echoing untrusted key text (`XA-01`).
//!   - `AuthenticodeSettingsValueKind` (`Object` `"object"`, `String` `"string"`, `UnsignedInteger` `"unsigned_integer"`, `StringArray` `"string_array"`, `ALL: [Self; 4]`) typing JSON field-type mismatch refusals without carrying free-form type descriptions.
//!   - `AuthenticodeRevocationCheckMode` (`OfflineCrlBundleOnly` `"offline_crl_bundle_only"`, `OnlineOcspOrCrlFailClosed` `"online_ocsp_or_crl_fail_closed"`, `ALL: [Self; 2]`) exposing `try_from_name(name: &str) -> AuthenticodeRevocationCheckModeAdmissionReturn` (delegated by `TryFrom<&str>`); defaults to `OfflineCrlBundleOnly` so verification never makes unconfigured network calls while both modes fail closed on missing, stale, or revoked status (`XA-08@v2`, `S30@v2`).
//! - Validated settings product and parameter/return types (zero `Default` impls, deterministic `BTreeSet` collections):
//!   - `AuthenticodeVerifierSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`, private validated fields): holds `schema_version: AuthenticodeSettingsSchemaVersion`, `allowed_target_architectures: BTreeSet<ArtifactTargetArchitecture>`, `allowed_artifact_roles: BTreeSet<NativeArtifactRole>`, `allowed_update_channels: BTreeSet<ArtifactUpdateChannel>`, `max_artifact_bytes: u64`, `max_signature_bundle_bytes: usize`, `max_provenance_payload_bytes: usize`, `max_trusted_signer_keys: usize`, `max_trusted_root_certs: usize`, `max_certificate_chain_depth: u8`, `max_countersignature_clock_skew_seconds: u64`, `revocation_check_mode: AuthenticodeRevocationCheckMode`, `call_deadline_millis: u64`, `max_retry_attempts: u8`, `retry_base_backoff_millis: Option<u64>`, and `retry_max_backoff_millis: Option<u64>`.
//!     Constructed exclusively via `AuthenticodeVerifierSettings::try_new`, `admit_authenticode_verifier_settings`, or `admit_authenticode_verifier_settings_bytes`, and exposing read-only accessors `member_id`, `target_os`, `bundle_form`, `provenance_form`, `require_rfc3161_countersignature`, `reject_revoked_signers`, `require_code_signing_eku`, `schema_version`, `allowed_target_architectures`, `allowed_artifact_roles`, `allowed_update_channels`, `max_artifact_bytes`, `max_signature_bundle_bytes`, `max_provenance_payload_bytes`, `max_trusted_signer_keys`, `max_trusted_root_certs`, `max_certificate_chain_depth`, `max_countersignature_clock_skew_seconds`, `revocation_check_mode`, `call_deadline_millis`, `max_retry_attempts`, `retry_base_backoff_millis`, and `retry_max_backoff_millis`.
//!   - `AuthenticodeVerifierSettingsConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, all fields `pub`): `schema_version`, `allowed_target_architectures`, `allowed_artifact_roles`, `allowed_update_channels`, `max_artifact_bytes`, `max_signature_bundle_bytes`, `max_provenance_payload_bytes`, `max_trusted_signer_keys`, `max_trusted_root_certs`, `max_certificate_chain_depth`, `max_countersignature_clock_skew_seconds`, `revocation_check_mode`, `call_deadline_millis`, `max_retry_attempts`, `retry_base_backoff_millis`, `retry_max_backoff_millis`.
//!   - Four-slot validating standalone admission signatures with fieldless `Deps` / `Params` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) and untrusted boundary `payload`:
//!     - `AdmitAuthenticodeVerifierSettingsDeps {}`, `AdmitAuthenticodeVerifierSettingsParams {}`, `AdmitAuthenticodeVerifierSettingsFn = fn(&AdmitAuthenticodeVerifierSettingsDeps, AdmitAuthenticodeVerifierSettingsParams, &serde_json::Value) -> AuthenticodeVerifierSettingsReturn`, and `admit_authenticode_verifier_settings(deps: &AdmitAuthenticodeVerifierSettingsDeps, params: AdmitAuthenticodeVerifierSettingsParams, payload: &serde_json::Value) -> AuthenticodeVerifierSettingsReturn`.
//!     - `AdmitAuthenticodeVerifierSettingsBytesDeps {}`, `AdmitAuthenticodeVerifierSettingsBytesParams {}`, `AdmitAuthenticodeVerifierSettingsBytesFn = fn(&AdmitAuthenticodeVerifierSettingsBytesDeps, AdmitAuthenticodeVerifierSettingsBytesParams, &[u8]) -> AuthenticodeVerifierSettingsReturn`, and `admit_authenticode_verifier_settings_bytes(deps: &AdmitAuthenticodeVerifierSettingsBytesDeps, params: AdmitAuthenticodeVerifierSettingsBytesParams, payload: &[u8]) -> AuthenticodeVerifierSettingsReturn`.
//!   - Explicit return aliases: `AuthenticodeVerifierSettingsReturn = Result<AuthenticodeVerifierSettings, AuthenticodeVerifierSettingsError>`, `AuthenticodeSettingsSchemaVersionAdmissionReturn = Result<AuthenticodeSettingsSchemaVersion, AuthenticodeVerifierSettingsError>`, `AuthenticodeSettingsFieldAdmissionReturn = Result<AuthenticodeSettingsField, AuthenticodeVerifierSettingsError>`, and `AuthenticodeRevocationCheckModeAdmissionReturn = Result<AuthenticodeRevocationCheckMode, AuthenticodeVerifierSettingsError>`.
//! - Distinct pre-fold configuration refusal error `AuthenticodeVerifierSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc`, zero raw untrusted input echoes, separate from `ArtifactVerifierError` and runtime value refusals):
//!   - Document intake and schema conformance: `EmptySettingsDocument`, `SettingsDocumentExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `MalformedJsonDocument`, `RootMustBeJsonObject`, `UnknownSettingsField`, `MissingRequiredField { field: AuthenticodeSettingsField }`, `UnsupportedSchemaVersion`, `UnsupportedRevocationCheckMode`, `InvalidFieldType { field: AuthenticodeSettingsField, expected: AuthenticodeSettingsValueKind }`, `IntegerOutOfTypeRange { field: AuthenticodeSettingsField }`, and `DuplicateListEntry { field: AuthenticodeSettingsField }`.
//!   - Adapter-owned matrix, ceiling, and trust-bound conformance: `EmptyAllowedSet { field: AuthenticodeSettingsField }`, `ArtifactByteCeilingOutOfRange { actual_bytes: u64, min_bytes: u64, max_bytes: u64 }`, `SignatureBundleByteCeilingOutOfRange { actual_bytes: usize, min_bytes: usize, max_bytes: usize }`, `ProvenancePayloadByteCeilingOutOfRange { actual_bytes: usize, min_bytes: usize, max_bytes: usize }`, `TrustedSignerKeyBoundOutOfRange { count: usize, min_count: usize, max_count: usize }`, `TrustedRootCertBoundOutOfRange { count: usize, min_count: usize, max_count: usize }`, `CertificateChainDepthOutOfRange { depth: u8, min_depth: u8, max_depth: u8 }`, and `CountersignatureClockSkewOutOfRange { seconds: u64, max_seconds: u64 }`.
//!   - Adapter-owned deadline and retry-backoff conformance: `CallDeadlineOutOfRange { millis: u64, min_millis: u64, max_millis: u64 }`, `RetryAttemptsOutOfRange { attempts: u8, max_attempts: u8 }`, `UnexpectedRetryBackoffWithoutRetries`, `MissingRetryBackoffForRetries { field: AuthenticodeSettingsField }`, `RetryBaseBackoffOutOfRange { millis: u64, min_millis: u64, max_millis: u64 }`, `RetryMaxBackoffOutOfRange { millis: u64, min_millis: u64, max_millis: u64 }`, `RetryMaxBackoffPrecedesBase { base_millis: u64, max_millis: u64 }`, and `RetryMaxBackoffExceedsDeadline { max_backoff_millis: u64, call_deadline_millis: u64 }`.
//!   - Upstream `artifact-verifier-port/declaration` error propagation (preserving upstream `ArtifactVerifierDeclarationError` unchanged via `std::error::Error::source`): `Declaration(ArtifactVerifierDeclarationError)`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders, shrinking `proptest` malformed-settings generators, persisted regression replay in `test.rs`, and coverage-guided `fuzz/Cargo.toml` + `fuzz/fuzz_targets/settings.rs`:
//!   - Owned-object builders with `Option`-override structs for `AuthenticodeVerifierSettingsConstructorParams` and `AuthenticodeVerifierSettings`, plus valid JSON settings document builders across both `AuthenticodeRevocationCheckMode` variants and both zero-retry and bounded-retry profiles (zero enum builders on closed sets, zero `Default` bounds).
//!   - Shrinking `proptest` malformed-settings generators emitting corrupt raw byte slices and `serde_json::Value` documents covering every document-intake, schema-version, unknown-field, type-mismatch, integer-range, unknown-identifier, duplicate-entry, empty-allowed-set, byte-ceiling, trust-bound, clock-skew, deadline, and retry-backoff refusal, with persisted minimal regression fixtures replayed ahead of seeded generation in `test.rs`.
//!   - Implementation files for this unit include `src/settings/interface.rs`, `src/settings/mock.rs`, `src/settings/test.rs`, `src/settings/mod.rs`, `fuzz/Cargo.toml`, and `fuzz/fuzz_targets/settings.rs`.
//!   - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` (`fuzz/Cargo.toml`, max input length `65_536` bytes exceeding `MAX_AUTHENTICODE_SETTINGS_JSON_BYTES` to exercise pre-parse size refusal, bounded run count/duration, scheduled cadence owned by `orchestrate`-dispatched `run-checks`) exercises `admit_authenticode_verifier_settings_bytes`, `admit_authenticode_verifier_settings`, `AuthenticodeSettingsSchemaVersion::try_from_name`, `AuthenticodeSettingsField::try_from_name`, and `AuthenticodeRevocationCheckMode::try_from_name`, asserting zero panics and bounded typed `Result` outcomes (`XA-01`).
//!
//! Branches (closed-set identifiers canonical `Ord`, `ALL`, `name`, and `try_from_name` / `TryFrom<&str>` across `AuthenticodeSettingsSchemaVersion`, `AuthenticodeSettingsField`, `AuthenticodeSettingsValueKind`, and `AuthenticodeRevocationCheckMode`):
//! - `BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME`: Condition: `ALL` and `name(self)` are inspected on `AuthenticodeSettingsSchemaVersion`, `AuthenticodeSettingsField`, `AuthenticodeSettingsValueKind`, and `AuthenticodeRevocationCheckMode`.
//!   Decision: derived `Ord` ranks every closed set in strictly ascending `ALL` order and exhaustive `match` maps every variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and `name` returns each variant's exact canonical spelling.
//! - `BRANCH-SCHEMA-VERSION-ADMIT-VALID`: Condition: `AuthenticodeSettingsSchemaVersion::try_from_name(text)` (or `TryFrom<&str>::try_from`) receives `"v1"`.
//!   Decision: compares `text` against `AUTHENTICODE_SETTINGS_SCHEMA_VERSION` and admits `AuthenticodeSettingsSchemaVersion::V1`.
//!   Dependency: none.
//!   Outcome: returns `Ok(AuthenticodeSettingsSchemaVersion::V1)`.
//! - `BRANCH-SCHEMA-VERSION-ADMIT-UNSUPPORTED`: Condition: `AuthenticodeSettingsSchemaVersion::try_from_name(text)` receives any string other than `"v1"` (empty, uppercase, whitespace-padded, or unknown version).
//!   Decision: refuses unrecognized schema versions fail-closed without echoing untrusted text (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(AuthenticodeVerifierSettingsError::UnsupportedSchemaVersion)`.
//! - `BRANCH-SETTINGS-FIELD-ADMIT-VALID`: Condition: `AuthenticodeSettingsField::try_from_name(text)` (or `TryFrom<&str>::try_from`) receives an exact canonical key name matching one of the `16` `AuthenticodeSettingsField::ALL` variants.
//!   Decision: maps the exact key name to its `AuthenticodeSettingsField` variant.
//!   Dependency: none.
//!   Outcome: returns `Ok(field)`.
//! - `BRANCH-SETTINGS-FIELD-ADMIT-UNKNOWN`: Condition: `AuthenticodeSettingsField::try_from_name(text)` receives any extra, mistyped, differently cased, or unrecognized key name.
//!   Decision: refuses extra or unrecognized JSON object keys fail-closed without echoing untrusted key text (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(AuthenticodeVerifierSettingsError::UnknownSettingsField)`.
//! - `BRANCH-REVOCATION-MODE-ADMIT-VALID`: Condition: `AuthenticodeRevocationCheckMode::try_from_name(text)` (or `TryFrom<&str>::try_from`) receives `"offline_crl_bundle_only"` or `"online_ocsp_or_crl_fail_closed"`.
//!   Decision: maps the exact revocation-mode spelling to its `AuthenticodeRevocationCheckMode` variant (`XA-08@v2`).
//!   Dependency: none.
//!   Outcome: returns `Ok(mode)`.
//! - `BRANCH-REVOCATION-MODE-ADMIT-UNSUPPORTED`: Condition: `AuthenticodeRevocationCheckMode::try_from_name(text)` receives any string outside `AuthenticodeRevocationCheckMode::ALL` (including attempts to disable revocation checking).
//!   Decision: refuses unrecognized revocation modes fail-closed without echoing untrusted text (`XA-08@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(AuthenticodeVerifierSettingsError::UnsupportedRevocationCheckMode)`.
//!
//! Branches (`AuthenticodeVerifierSettings::try_new` and read-only accessors):
//! - `BRANCH-TRY-NEW-EMPTY-ALLOWED-SET`: Condition: `params.allowed_target_architectures`, `params.allowed_artifact_roles`, or `params.allowed_update_channels` is empty.
//!   Decision: refuses empty compatibility-matrix sets fail-closed in deterministic field order (`AllowedTargetArchitectures`, `AllowedArtifactRoles`, `AllowedUpdateChannels`, `IC-02`, `SI-04@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(AuthenticodeVerifierSettingsError::EmptyAllowedSet { field })`.
//! - `BRANCH-TRY-NEW-BYTE-CEILING-OUT-OF-RANGE`: Condition: `params.max_artifact_bytes` is outside `MIN_VERIFIED_ARTIFACT_BYTES..=MAX_VERIFIED_ARTIFACT_BYTES` (`1..=536_870_912`), `params.max_signature_bundle_bytes` is outside `MIN_SIGNATURE_BUNDLE_BYTES..=MAX_SIGNATURE_BUNDLE_BYTES` (`1..=16_384`), or `params.max_provenance_payload_bytes` is outside `MIN_PROVENANCE_PAYLOAD_BYTES..=MAX_PROVENANCE_PAYLOAD_BYTES` (`1..=16_384`).
//!   Decision: enforces zero-byte refusal and protocol upper ceilings from [`artifact_verifier_port::declaration`] ahead of any verification call (`XA-01`, `SI-04@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(ArtifactByteCeilingOutOfRange { .. })`, `Err(SignatureBundleByteCeilingOutOfRange { .. })`, or `Err(ProvenancePayloadByteCeilingOutOfRange { .. })`.
//! - `BRANCH-TRY-NEW-TRUST-BOUND-OUT-OF-RANGE`: Condition: `params.max_trusted_signer_keys` is outside `MIN_AUTHENTICODE_TRUSTED_SIGNER_KEYS..=MAX_TRUSTED_SIGNER_KEYS` (`1..=64`), `params.max_trusted_root_certs` is outside `MIN_AUTHENTICODE_TRUSTED_ROOT_CERTS..=MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS` (`1..=16`), `params.max_certificate_chain_depth` is outside `MIN_AUTHENTICODE_CERT_CHAIN_DEPTH..=MAX_AUTHENTICODE_CERT_CHAIN_DEPTH` (`2..=6`), or `params.max_countersignature_clock_skew_seconds > MAX_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS` (`300`).
//!   Decision: enforces bounded trusted signer/root counts, non-trivial X.509 chain depth, and bounded RFC 3161 countersignature clock skew (`XA-08@v2`, `S30@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(TrustedSignerKeyBoundOutOfRange { .. })`, `Err(TrustedRootCertBoundOutOfRange { .. })`, `Err(CertificateChainDepthOutOfRange { .. })`, or `Err(CountersignatureClockSkewOutOfRange { .. })`.
//! - `BRANCH-TRY-NEW-DEADLINE-OR-RETRY-POLICY`: Condition: `params.call_deadline_millis` is outside `250..=30_000` (`CallDeadlineOutOfRange`), `params.max_retry_attempts > 3` (`RetryAttemptsOutOfRange`), `max_retry_attempts == 0` while either backoff field is `Some(_)` (`UnexpectedRetryBackoffWithoutRetries`), OR `max_retry_attempts > 0` while either backoff field is `None` (`MissingRetryBackoffForRetries`), outside `50..=5_000` (`RetryBaseBackoffOutOfRange` / `RetryMaxBackoffOutOfRange`), `max < base` (`RetryMaxBackoffPrecedesBase`), or `max > call_deadline_millis` (`RetryMaxBackoffExceedsDeadline`).
//!   Decision: enforces bounded process-boundary deadlines and coherent retry backoff bounds so retries never exceed the call deadline and zero-retry configs never carry dead backoff settings (`XA-01`, `S30@v2`).
//!   Dependency: none.
//!   Outcome: returns the exact `Err(AuthenticodeVerifierSettingsError)` variant.
//! - `BRANCH-TRY-NEW-VALID`: Condition: all allowed-set, byte-ceiling, trust-bound, clock-skew, deadline, and retry checks succeed.
//!   Decision: seals validated fields into private `AuthenticodeVerifierSettings` storage with read-only accessors returning exact admitted values alongside fixed `ArtifactVerifierIdentifier::Authenticode`, `ArtifactTargetOs::Windows`, `SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary`, `ArtifactProvenanceFormDescriptor::TimestampedCounterSignature`, `require_rfc3161_countersignature == true`, `reject_revoked_signers == true`, and `require_code_signing_eku == true`.
//!   Dependency: none.
//!   Outcome: returns `Ok(AuthenticodeVerifierSettings)`.
//!
//! Branches (`admit_authenticode_verifier_settings(deps: &AdmitAuthenticodeVerifierSettingsDeps, params: AdmitAuthenticodeVerifierSettingsParams, payload: &serde_json::Value) -> AuthenticodeVerifierSettingsReturn`):
//! - `BRANCH-ADMIT-NON-OBJECT-ROOT`: Condition: `payload` is not `serde_json::Value::Object`.
//!   Decision: refuses non-object JSON roots (null, bool, number, string, array) fail-closed before reading any field (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(AuthenticodeVerifierSettingsError::RootMustBeJsonObject)`.
//! - `BRANCH-ADMIT-UNKNOWN-FIELD`: Condition: `payload` root JSON object contains any key for which `AuthenticodeSettingsField::try_from_name(key)` returns `Err(UnknownSettingsField)`.
//!   Decision: iterates keys in deterministic order and refuses extra or unrecognized keys fail-closed before field decoding (`XA-01`).
//!   Dependency: `AuthenticodeSettingsField::try_from_name`.
//!   Outcome: returns `Err(AuthenticodeVerifierSettingsError::UnknownSettingsField)`.
//! - `BRANCH-ADMIT-SCHEMA-VERSION-MISSING-OR-INVALID`: Condition: `"schema_version"` in `payload` is absent (`MissingRequiredField { field: SchemaVersion }`), is not a JSON string (`InvalidFieldType { field: SchemaVersion, expected: String }`), or fails `AuthenticodeSettingsSchemaVersion::try_from_name` (`UnsupportedSchemaVersion`).
//!   Decision: requires an explicit admitted `"v1"` schema version ahead of every operational field (`XA-01`).
//!   Dependency: `AuthenticodeSettingsSchemaVersion::try_from_name`.
//!   Outcome: returns the exact `Err(AuthenticodeVerifierSettingsError)` variant.
//! - `BRANCH-ADMIT-FIELD-TYPE-OR-INTEGER-RANGE-REFUSAL`: Condition: any present field in `payload` carries the wrong JSON value kind (`InvalidFieldType`), a negative/fractional/overflow unsigned integer failing exact `u8`/`u64`/`usize` narrowing (`IntegerOutOfTypeRange`), or a non-string element inside `allowed_target_architectures`, `allowed_artifact_roles`, or `allowed_update_channels` (`InvalidFieldType { field, expected: StringArray }`).
//!   Decision: narrows every JSON scalar and string array without lossy casts (`try_from` alone) and refuses the first offending field fail-closed (`XA-01`).
//!   Dependency: `u8::try_from` and `usize::try_from`.
//!   Outcome: returns the exact `Err(AuthenticodeVerifierSettingsError)` variant.
//! - `BRANCH-ADMIT-CLOSED-IDENTIFIER-OR-DUPLICATE-LIST-ENTRY`: Condition: `revocation_check_mode` fails `AuthenticodeRevocationCheckMode::try_from_name` (`UnsupportedRevocationCheckMode`), any element of `allowed_target_architectures`, `allowed_artifact_roles`, or `allowed_update_channels` fails its [`artifact_verifier_port::declaration`] `try_from_name` admission (`Declaration(ArtifactVerifierDeclarationError::UnknownIdentifierName { .. })`), OR any of those three string arrays contains a duplicate canonical identifier (`DuplicateListEntry { field }`).
//!   Decision: admits closed-set spellings strictly through `AuthenticodeRevocationCheckMode::try_from_name` and [`artifact_verifier_port::declaration`] and checks `BTreeSet::insert` return value to reject duplicate entries fail-closed (`XA-01`, `IC-02`, `XA-08@v2`).
//!   Dependency: `AuthenticodeRevocationCheckMode::try_from_name`, `ArtifactTargetArchitecture::try_from_name`, `NativeArtifactRole::try_from_name`, and `ArtifactUpdateChannel::try_from_name`.
//!   Outcome: returns `Err(AuthenticodeVerifierSettingsError::UnsupportedRevocationCheckMode)`, `Err(AuthenticodeVerifierSettingsError::Declaration(err))`, or `Err(AuthenticodeVerifierSettingsError::DuplicateListEntry { field })`.
//! - `BRANCH-ADMIT-DEFAULTS-AND-DELEGATE`: Condition: all present keys in `payload` are recognized, typed, unique, and narrowed to exact Rust types.
//!   Decision: fills omitted matrix and payload-ceiling fields with exact fail-closed defaults (`allowed_target_architectures = ArtifactTargetArchitecture::ALL`, `allowed_artifact_roles = NativeArtifactRole::ALL`, `allowed_update_channels = {ArtifactUpdateChannel::Stable}`, `max_artifact_bytes = DEFAULT_MAX_ARTIFACT_BYTES`, `max_signature_bundle_bytes = DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES`, `max_provenance_payload_bytes = DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES`).
//!   Omitted trust, revocation, deadline, and retry fields default to `max_trusted_signer_keys = DEFAULT_MAX_TRUSTED_SIGNER_KEYS`, `max_trusted_root_certs = DEFAULT_MAX_TRUSTED_ROOT_CERTS`, `max_certificate_chain_depth = DEFAULT_AUTHENTICODE_CERT_CHAIN_DEPTH`, `max_countersignature_clock_skew_seconds = DEFAULT_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS`, `revocation_check_mode = AuthenticodeRevocationCheckMode::OfflineCrlBundleOnly`, `call_deadline_millis = DEFAULT_AUTHENTICODE_CALL_DEADLINE_MILLIS`, and `max_retry_attempts = DEFAULT_AUTHENTICODE_RETRY_ATTEMPTS`.
//!   When resolved `max_retry_attempts == 0`, omitted backoff fields remain `None`; when resolved `max_retry_attempts > 0`, omitted `retry_base_backoff_millis` defaults to `Some(DEFAULT_AUTHENTICODE_RETRY_BASE_BACKOFF_MILLIS)` and omitted `retry_max_backoff_millis` defaults to `Some(DEFAULT_AUTHENTICODE_RETRY_MAX_BACKOFF_MILLIS)`; constructs `AuthenticodeVerifierSettingsConstructorParams` and delegates complete cross-field validation to `AuthenticodeVerifierSettings::try_new`.
//!   Dependency: `AuthenticodeVerifierSettings::try_new`.
//!   Outcome: returns `Ok(AuthenticodeVerifierSettings)` or propagates `Err(AuthenticodeVerifierSettingsError)` from `try_new`.
//!
//! Branches (`admit_authenticode_verifier_settings_bytes(deps: &AdmitAuthenticodeVerifierSettingsBytesDeps, params: AdmitAuthenticodeVerifierSettingsBytesParams, payload: &[u8]) -> AuthenticodeVerifierSettingsReturn`):
//! - `BRANCH-ADMIT-BYTES-EMPTY`: Condition: `payload.is_empty()`.
//!   Decision: refuses empty raw byte buffers before JSON parsing (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(AuthenticodeVerifierSettingsError::EmptySettingsDocument)`.
//! - `BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM`: Condition: `payload.len() > MAX_AUTHENTICODE_SETTINGS_JSON_BYTES` (`16_384`).
//!   Decision: enforces the pre-parse byte ceiling strictly BEFORE calling `serde_json::from_slice` (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(AuthenticodeVerifierSettingsError::SettingsDocumentExceedsMaximum { actual_bytes: payload.len(), max_bytes: MAX_AUTHENTICODE_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-BYTES-MALFORMED-JSON`: Condition: `1 <= payload.len() <= 16_384` and `serde_json::from_slice::<serde_json::Value>(payload)` fails on invalid UTF-8 or malformed JSON syntax.
//!   Decision: confines `serde_json::Error` locally and refuses without echoing untrusted input bytes (`XA-01`).
//!   Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(AuthenticodeVerifierSettingsError::MalformedJsonDocument)`.
//! - `BRANCH-ADMIT-BYTES-DELEGATED`: Condition: `serde_json::from_slice::<serde_json::Value>(payload)` succeeds on a bounded byte slice.
//!   Decision: delegates semantic narrowing and validation to `admit_authenticode_verifier_settings(&AdmitAuthenticodeVerifierSettingsDeps {}, AdmitAuthenticodeVerifierSettingsParams {}, &value)`.
//!   Dependency: `serde_json::from_slice` and `admit_authenticode_verifier_settings`.
//!   Outcome: returns `Ok(AuthenticodeVerifierSettings)` or `Err(AuthenticodeVerifierSettingsError)`.
//!
//! Branches (`AuthenticodeVerifierSettingsError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE`: Condition: any closed `AuthenticodeVerifierSettingsError` variant is formatted through `std::fmt::Display` or inspected through `std::error::Error::source`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic summary carrying canonical field/kind/identifier names and numeric bounds alone (never untrusted JSON text or raw bytes), while `source` returns `Some(inner)` for `Declaration(inner)` and `None` for direct variants.
//!   Dependency: each closed-set identifier's `name` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free `Display` output or returns the underlying `Option<&(dyn std::error::Error + 'static)>`.

mod error_impl;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admission;
#[cfg(test)]
mod test_policy_and_error;
mod types_impl;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{
    ArtifactTargetArchitecture, ArtifactUpdateChannel, ArtifactVerifierDeclarationError,
    NativeArtifactRole,
};
use serde_json::{Map, Value};

/// Admits an untrusted `&serde_json::Value` configuration document into validated [`AuthenticodeVerifierSettings`] (`XA-01`, `SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-ADMIT-DEFAULTS-AND-DELEGATE, BRANCH-ADMIT-UNKNOWN-FIELD
/// // Contract: admit_authenticode_verifier_settings admits minimal {"schema_version":"v1"} with fail-closed defaults and refuses unknown fields.
/// // Arrange: minimal v1 object and an object with an unrecognized field.
/// // Act: call admit_authenticode_verifier_settings on both payloads.
/// // Assert: minimal object yields Windows-only OfflineCrlBundleOnly settings with 0 retries; unknown key yields UnknownSettingsField.
/// use adapter_artifact_verifier_authenticode::settings::{
///     AdmitAuthenticodeVerifierSettingsDeps, AdmitAuthenticodeVerifierSettingsParams,
///     AuthenticodeRevocationCheckMode, AuthenticodeVerifierSettingsError,
///     admit_authenticode_verifier_settings,
/// };
/// use serde_json::json;
///
/// // Arrange
/// let deps = AdmitAuthenticodeVerifierSettingsDeps {};
/// let params = AdmitAuthenticodeVerifierSettingsParams {};
/// let minimal = json!({ "schema_version": "v1" });
/// let unknown = json!({ "schema_version": "v1", "extra": true });
///
/// // Act
/// let ok = admit_authenticode_verifier_settings(&deps, params, &minimal)?;
/// let err = admit_authenticode_verifier_settings(&deps, params, &unknown);
///
/// // Assert
/// assert_eq!(
///     ok.revocation_check_mode(),
///     AuthenticodeRevocationCheckMode::OfflineCrlBundleOnly
/// );
/// assert_eq!(ok.max_retry_attempts(), 0);
/// assert_eq!(
///     err,
///     Err(AuthenticodeVerifierSettingsError::UnknownSettingsField)
/// );
/// # Ok::<(), AuthenticodeVerifierSettingsError>(())
/// ```
pub fn admit_authenticode_verifier_settings(
    _deps: &AdmitAuthenticodeVerifierSettingsDeps,
    _params: AdmitAuthenticodeVerifierSettingsParams,
    payload: &Value,
) -> AuthenticodeVerifierSettingsReturn {
    let Value::Object(map) = payload else {
        return Err(AuthenticodeVerifierSettingsError::RootMustBeJsonObject);
    };

    for key in map.keys() {
        let _ = AuthenticodeSettingsField::try_from_name(key)?;
    }

    let schema_version = decode_schema_version(map)?;
    let allowed_target_architectures = decode_optional_identifier_set(
        map,
        AuthenticodeSettingsField::AllowedTargetArchitectures,
        ArtifactTargetArchitecture::try_from_name,
        || ArtifactTargetArchitecture::ALL.into_iter().collect(),
    )?;
    let allowed_artifact_roles = decode_optional_identifier_set(
        map,
        AuthenticodeSettingsField::AllowedArtifactRoles,
        NativeArtifactRole::try_from_name,
        || NativeArtifactRole::ALL.into_iter().collect(),
    )?;
    let allowed_update_channels = decode_optional_identifier_set(
        map,
        AuthenticodeSettingsField::AllowedUpdateChannels,
        ArtifactUpdateChannel::try_from_name,
        || BTreeSet::from([ArtifactUpdateChannel::Stable]),
    )?;

    let max_artifact_bytes = decode_optional_u64(map, AuthenticodeSettingsField::MaxArtifactBytes)?
        .unwrap_or(DEFAULT_MAX_ARTIFACT_BYTES);
    let max_signature_bundle_bytes =
        decode_optional_usize(map, AuthenticodeSettingsField::MaxSignatureBundleBytes)?
            .unwrap_or(DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES);
    let max_provenance_payload_bytes =
        decode_optional_usize(map, AuthenticodeSettingsField::MaxProvenancePayloadBytes)?
            .unwrap_or(DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES);
    let max_trusted_signer_keys =
        decode_optional_usize(map, AuthenticodeSettingsField::MaxTrustedSignerKeys)?
            .unwrap_or(DEFAULT_MAX_TRUSTED_SIGNER_KEYS);
    let max_trusted_root_certs =
        decode_optional_usize(map, AuthenticodeSettingsField::MaxTrustedRootCerts)?
            .unwrap_or(DEFAULT_MAX_TRUSTED_ROOT_CERTS);
    let max_certificate_chain_depth =
        decode_optional_u8(map, AuthenticodeSettingsField::MaxCertificateChainDepth)?
            .unwrap_or(DEFAULT_AUTHENTICODE_CERT_CHAIN_DEPTH);
    let max_countersignature_clock_skew_seconds = decode_optional_u64(
        map,
        AuthenticodeSettingsField::MaxCountersignatureClockSkewSeconds,
    )?
    .unwrap_or(DEFAULT_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS);
    let revocation_check_mode = decode_optional_revocation_mode(map)?;
    let call_deadline_millis =
        decode_optional_u64(map, AuthenticodeSettingsField::CallDeadlineMillis)?
            .unwrap_or(DEFAULT_AUTHENTICODE_CALL_DEADLINE_MILLIS);
    let max_retry_attempts = decode_optional_u8(map, AuthenticodeSettingsField::MaxRetryAttempts)?
        .unwrap_or(DEFAULT_AUTHENTICODE_RETRY_ATTEMPTS);

    let explicit_base =
        decode_optional_u64(map, AuthenticodeSettingsField::RetryBaseBackoffMillis)?;
    let explicit_max = decode_optional_u64(map, AuthenticodeSettingsField::RetryMaxBackoffMillis)?;

    let (retry_base_backoff_millis, retry_max_backoff_millis) = if max_retry_attempts == 0 {
        (explicit_base, explicit_max)
    } else {
        (
            Some(explicit_base.unwrap_or(DEFAULT_AUTHENTICODE_RETRY_BASE_BACKOFF_MILLIS)),
            Some(explicit_max.unwrap_or(DEFAULT_AUTHENTICODE_RETRY_MAX_BACKOFF_MILLIS)),
        )
    };

    AuthenticodeVerifierSettings::try_new(AuthenticodeVerifierSettingsConstructorParams {
        schema_version,
        allowed_target_architectures,
        allowed_artifact_roles,
        allowed_update_channels,
        max_artifact_bytes,
        max_signature_bundle_bytes,
        max_provenance_payload_bytes,
        max_trusted_signer_keys,
        max_trusted_root_certs,
        max_certificate_chain_depth,
        max_countersignature_clock_skew_seconds,
        revocation_check_mode,
        call_deadline_millis,
        max_retry_attempts,
        retry_base_backoff_millis,
        retry_max_backoff_millis,
    })
}

/// Admits a bounded raw UTF-8 JSON byte slice into validated [`AuthenticodeVerifierSettings`], enforcing [`MAX_AUTHENTICODE_SETTINGS_JSON_BYTES`] strictly before JSON parsing (`XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-DELEGATED
/// // Contract: admit_authenticode_verifier_settings_bytes refuses empty buffers before parsing and delegates bounded valid JSON bytes.
/// // Arrange: empty byte slice and minimal {"schema_version":"v1"} byte slice.
/// // Act: invoke admit_authenticode_verifier_settings_bytes on both slices.
/// // Assert: empty slice yields EmptySettingsDocument and valid slice admits V1 settings.
/// use adapter_artifact_verifier_authenticode::settings::{
///     AdmitAuthenticodeVerifierSettingsBytesDeps, AdmitAuthenticodeVerifierSettingsBytesParams,
///     AuthenticodeSettingsSchemaVersion, AuthenticodeVerifierSettingsError,
///     admit_authenticode_verifier_settings_bytes,
/// };
///
/// // Arrange
/// let deps = AdmitAuthenticodeVerifierSettingsBytesDeps {};
/// let params = AdmitAuthenticodeVerifierSettingsBytesParams {};
///
/// // Act
/// let empty = admit_authenticode_verifier_settings_bytes(&deps, params, b"");
/// let ok = admit_authenticode_verifier_settings_bytes(&deps, params, br#"{"schema_version":"v1"}"#)?;
///
/// // Assert
/// assert_eq!(
///     empty,
///     Err(AuthenticodeVerifierSettingsError::EmptySettingsDocument)
/// );
/// assert_eq!(ok.schema_version(), AuthenticodeSettingsSchemaVersion::V1);
/// # Ok::<(), AuthenticodeVerifierSettingsError>(())
/// ```
pub fn admit_authenticode_verifier_settings_bytes(
    _deps: &AdmitAuthenticodeVerifierSettingsBytesDeps,
    _params: AdmitAuthenticodeVerifierSettingsBytesParams,
    payload: &[u8],
) -> AuthenticodeVerifierSettingsReturn {
    if payload.is_empty() {
        return Err(AuthenticodeVerifierSettingsError::EmptySettingsDocument);
    }
    if payload.len() > MAX_AUTHENTICODE_SETTINGS_JSON_BYTES {
        return Err(
            AuthenticodeVerifierSettingsError::SettingsDocumentExceedsMaximum {
                actual_bytes: payload.len(),
                max_bytes: MAX_AUTHENTICODE_SETTINGS_JSON_BYTES,
            },
        );
    }
    let Ok(value) = serde_json::from_slice::<Value>(payload) else {
        return Err(AuthenticodeVerifierSettingsError::MalformedJsonDocument);
    };
    admit_authenticode_verifier_settings(
        &AdmitAuthenticodeVerifierSettingsDeps {},
        AdmitAuthenticodeVerifierSettingsParams {},
        &value,
    )
}

fn decode_schema_version(
    map: &Map<String, Value>,
) -> AuthenticodeSettingsSchemaVersionAdmissionReturn {
    let Some(raw) = map.get(AuthenticodeSettingsField::SchemaVersion.name()) else {
        return Err(AuthenticodeVerifierSettingsError::MissingRequiredField {
            field: AuthenticodeSettingsField::SchemaVersion,
        });
    };
    let Some(text) = raw.as_str() else {
        return Err(AuthenticodeVerifierSettingsError::InvalidFieldType {
            field: AuthenticodeSettingsField::SchemaVersion,
            expected: AuthenticodeSettingsValueKind::String,
        });
    };
    AuthenticodeSettingsSchemaVersion::try_from_name(text)
}

fn decode_optional_revocation_mode(
    map: &Map<String, Value>,
) -> AuthenticodeRevocationCheckModeAdmissionReturn {
    let Some(raw) = map.get(AuthenticodeSettingsField::RevocationCheckMode.name()) else {
        return Ok(AuthenticodeRevocationCheckMode::OfflineCrlBundleOnly);
    };
    let Some(text) = raw.as_str() else {
        return Err(AuthenticodeVerifierSettingsError::InvalidFieldType {
            field: AuthenticodeSettingsField::RevocationCheckMode,
            expected: AuthenticodeSettingsValueKind::String,
        });
    };
    AuthenticodeRevocationCheckMode::try_from_name(text)
}

fn decode_optional_u64(
    map: &Map<String, Value>,
    field: AuthenticodeSettingsField,
) -> Result<Option<u64>, AuthenticodeVerifierSettingsError> {
    let Some(raw) = map.get(field.name()) else {
        return Ok(None);
    };
    let Value::Number(num) = raw else {
        return Err(AuthenticodeVerifierSettingsError::InvalidFieldType {
            field,
            expected: AuthenticodeSettingsValueKind::UnsignedInteger,
        });
    };
    let Some(parsed) = num.as_u64() else {
        return Err(AuthenticodeVerifierSettingsError::IntegerOutOfTypeRange { field });
    };
    Ok(Some(parsed))
}

fn decode_optional_u8(
    map: &Map<String, Value>,
    field: AuthenticodeSettingsField,
) -> Result<Option<u8>, AuthenticodeVerifierSettingsError> {
    let Some(raw) = decode_optional_u64(map, field)? else {
        return Ok(None);
    };
    u8::try_from(raw)
        .map(Some)
        .map_err(|_| AuthenticodeVerifierSettingsError::IntegerOutOfTypeRange { field })
}

fn decode_optional_usize(
    map: &Map<String, Value>,
    field: AuthenticodeSettingsField,
) -> Result<Option<usize>, AuthenticodeVerifierSettingsError> {
    let Some(raw) = decode_optional_u64(map, field)? else {
        return Ok(None);
    };
    usize::try_from(raw)
        .map(Some)
        .map_err(|_| AuthenticodeVerifierSettingsError::IntegerOutOfTypeRange { field })
}

fn decode_optional_identifier_set<T, F, D>(
    map: &Map<String, Value>,
    field: AuthenticodeSettingsField,
    admit: F,
    default_set: D,
) -> Result<BTreeSet<T>, AuthenticodeVerifierSettingsError>
where
    T: Ord,
    F: Fn(&str) -> Result<T, ArtifactVerifierDeclarationError>,
    D: FnOnce() -> BTreeSet<T>,
{
    let Some(raw) = map.get(field.name()) else {
        return Ok(default_set());
    };
    let Value::Array(items) = raw else {
        return Err(AuthenticodeVerifierSettingsError::InvalidFieldType {
            field,
            expected: AuthenticodeSettingsValueKind::StringArray,
        });
    };
    let mut set = BTreeSet::new();
    for item in items {
        let Some(text) = item.as_str() else {
            return Err(AuthenticodeVerifierSettingsError::InvalidFieldType {
                field,
                expected: AuthenticodeSettingsValueKind::StringArray,
            });
        };
        let admitted = admit(text).map_err(AuthenticodeVerifierSettingsError::Declaration)?;
        if !set.insert(admitted) {
            return Err(AuthenticodeVerifierSettingsError::DuplicateListEntry { field });
        }
    }
    Ok(set)
}
