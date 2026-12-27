//! Sigstore trusted root and signer bounds, pre-parse bundle and provenance byte ceilings, host target-OS matrix subset, and bounded call-deadline and retry settings admission over [`artifact_verifier_port::declaration`].
//!
//! This leaf folder of `adapter-artifact-verifier-sigstore` owns pre-fold configuration admission for `ArtifactVerifierIdentifier::Sigstore`, narrowing untrusted raw JSON byte slices and `serde_json::Value` configuration documents into a validated `SigstoreVerifierSettings` value or returning a distinct pre-fold configuration refusal (`SigstoreVerifierSettingsError`, separate from `ArtifactVerifierError` and runtime value refusals).
//! Every operational ceiling, trust-anchor bound, retry backoff parameter, and process-boundary call deadline carries an explicit numeric or closed-set domain and a shipped default, keeping `serde_json` parse errors private and keeping `SigningKeyLifecycleState::Revoked` unconditionally refused regardless of operator settings (`XA-01`, `SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!
//! Requirements:
//! - `XA-01`
//! - `SI-04@v2`
//! - `IC-02`
//! - `XA-08@v2`
//! - `S30@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants):
//! - Pre-parse document bounds, trusted-root bounds, protocol-aligned byte ceilings, and process-boundary call-deadline and retry constants (with shipped defaults):
//!   - Untrusted settings-document intake bounds (`XA-01`): `MIN_SETTINGS_DOCUMENT_BYTES` (`2_usize`, smallest JSON object `"{}"`), `MAX_SETTINGS_DOCUMENT_BYTES` (`16_384_usize`, `16 KiB` pre-parse byte ceiling enforced before JSON parsing), `MAX_SETTINGS_JSON_DEPTH` (`4_usize`, bounding JSON nesting depth against stack exhaustion), and `MAX_SETTINGS_TOP_LEVEL_KEYS` (`17_usize`, matching `SigstoreSettingsField::ALL.len()`).
//!   - Trusted Sigstore root and signer bounds (`XA-08@v2`, `S30@v2`): `MIN_TRUSTED_ROOT_ID_BYTES` (`1_usize`), `MAX_TRUSTED_ROOT_ID_BYTES` (`128_usize`), `DEFAULT_TRUSTED_ROOT_ID` (`"sigstore-public-good-v1"`, printable ASCII `[a-z0-9._-]`), `MIN_REKOR_CHECKPOINT_QUORUM` (`1_u8`), `MAX_REKOR_CHECKPOINT_QUORUM` (`8_u8`), `DEFAULT_REKOR_CHECKPOINT_QUORUM` (`1_u8`), `MIN_TRUSTED_SIGNER_KEYS` (`1_usize`), `MAX_TRUSTED_SIGNER_KEYS_LIMIT` (`64_usize`, bound by `MAX_TRUSTED_SIGNER_KEYS` from [`artifact_verifier_port::declaration`]), `DEFAULT_MAX_TRUSTED_SIGNER_KEYS` (`64_usize`), `MIN_CERTIFICATE_CHAIN_DEPTH` (`1_u8`), `MAX_CERTIFICATE_CHAIN_DEPTH` (`8_u8`), and `DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH` (`4_u8`).
//!   - Pre-parse artifact, signature-bundle, provenance, and clock-skew bounds (`SI-04@v2`, `XA-08@v2`, `S30@v2`): `DEFAULT_MAX_ARTIFACT_BYTES` (`536_870_912_u64`, `512 MiB`, bounded within `MIN_VERIFIED_ARTIFACT_BYTES..=MAX_VERIFIED_ARTIFACT_BYTES` from [`artifact_verifier_port::declaration`]), `DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES` (`16_384_usize`, `16 KiB`, bounded within `MIN_SIGNATURE_BUNDLE_BYTES..=MAX_SIGNATURE_BUNDLE_BYTES`), `DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES` (`16_384_usize`, `16 KiB`, bounded within `MIN_PROVENANCE_PAYLOAD_BYTES..=MAX_PROVENANCE_PAYLOAD_BYTES`), `MIN_CLOCK_SKEW_MILLIS` (`0_u64`), `MAX_CLOCK_SKEW_MILLIS` (`300_000_u64`, `5 min`), and `DEFAULT_CLOCK_SKEW_MILLIS` (`60_000_u64`, `60 s`).
//!   - Bounded process-boundary call-deadline and retry constants (`S30@v2`): `MIN_CALL_DEADLINE_MILLIS` (`100_u64`), `MAX_CALL_DEADLINE_MILLIS` (`60_000_u64`, `60 s`), `DEFAULT_CALL_DEADLINE_MILLIS` (`10_000_u64`, `10 s`), `MIN_RETRY_ATTEMPTS` (`0_u8`), `MAX_RETRY_ATTEMPTS` (`5_u8`), `DEFAULT_RETRY_ATTEMPTS` (`2_u8`), `MIN_RETRY_INITIAL_BACKOFF_MILLIS` (`50_u64`), `MAX_RETRY_INITIAL_BACKOFF_MILLIS` (`5_000_u64`), `DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS` (`250_u64`), `MIN_RETRY_MAX_BACKOFF_MILLIS` (`50_u64`), `MAX_RETRY_MAX_BACKOFF_MILLIS` (`30_000_u64`), `DEFAULT_RETRY_MAX_BACKOFF_MILLIS` (`4_000_u64`), `MIN_RETRY_JITTER_RATIO_BPS` (`0_u16`), `MAX_RETRY_JITTER_RATIO_BPS` (`5_000_u16`, `50%`), and `DEFAULT_RETRY_JITTER_RATIO_BPS` (`2_000_u16`, `20%`).
//!   - Rationale: constraining byte ceilings to never exceed the upstream protocol maxima of [`artifact_verifier_port::declaration`] prevents settings from weakening wire-format limits, while requiring `retry_initial_backoff_millis <= retry_max_backoff_millis <= call_deadline_millis` prevents unreachable retry schedules.
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `SigstoreSettingsDomain` (`SigstoreSettingsDomainAdmissionReturn`; `Domain`, `SchemaVersion`, `RekorPolicy`, `SignerLifecycle`, `SettingField`, spellings `"domain"`, `"schema_version"`, `"rekor_policy"`, `"signer_lifecycle"`, `"setting_field"`, wire codes `1_u8..=5_u8`) typing unknown-name and unknown-wire-code refusals without holding closed-set names as text.
//!   - `SigstoreSettingsSchemaVersion` (`SigstoreSettingsSchemaVersionAdmissionReturn`; `V1`, spelling `"v1"`, wire code `1_u8`) identifying the additive settings document schema version (`XA-01`).
//!   - `RekorInclusionPolicy` (`RekorInclusionPolicyAdmissionReturn`; `VerifiedProof`, `CheckpointQuorum`, spellings `"verified_proof"`, `"checkpoint_quorum"`, wire codes `1_u8`, `2_u8`, shipped default `CheckpointQuorum`) ensuring transparency-log inclusion verification is never disabled (`S30@v2`, `XA-08@v2`).
//!   - `HistoricalSignerPolicy` (`HistoricalSignerPolicyAdmissionReturn`; `ValidityWindow`, `ActiveOnly`, spellings `"validity_window"`, `"active_only"`, wire codes `1_u8`, `2_u8`, shipped default `ValidityWindow`) selecting whether `SigningKeyLifecycleState::RetiredHistorical` keys within their validity window are admitted alongside `Active` keys while `Revoked` remains unconditionally refused (`XA-08@v2`).
//!   - `SigstoreSettingsField` (`SigstoreSettingsFieldAdmissionReturn`, wire codes `1_u8..=17_u8`) typing field-level type and range refusals without holding closed-set names as text:
//!     - Trust and root variants: `SchemaVersion` (`"schema_version"`, `1_u8`), `TrustedRootId` (`"trusted_root_id"`, `2_u8`), `RekorPolicy` (`"rekor_inclusion_policy"`, `3_u8`), `CheckpointQuorum` (`"min_rekor_checkpoint_quorum"`, `4_u8`), `SignerLifecycle` (`"historical_signer_policy"`, `5_u8`), `TrustedKeyLimit` (`"max_trusted_signer_keys"`, `6_u8`), and `CertChainDepth` (`"max_certificate_chain_depth"`, `7_u8`).
//!     - Ceiling and target-OS variants: `ArtifactByteCeiling` (`"max_artifact_bytes"`, `8_u8`), `BundleByteCeiling` (`"max_signature_bundle_bytes"`, `9_u8`), `ProvenanceByteCeiling` (`"max_provenance_payload_bytes"`, `10_u8`), `ClockSkewMillis` (`"max_clock_skew_millis"`, `11_u8`), and `AllowedTargetOses` (`"allowed_target_oses"`, `12_u8`).
//!     - Deadline and retry variants: `CallDeadlineMillis` (`"call_deadline_millis"`, `13_u8`), `RetryAttempts` (`"max_retry_attempts"`, `14_u8`), `InitialBackoffMillis` (`"retry_initial_backoff_millis"`, `15_u8`), `MaxBackoffMillis` (`"retry_max_backoff_millis"`, `16_u8`), and `JitterRatioBps` (`"retry_jitter_ratio_bps"`, `17_u8`).
//! - Validated owned settings object and constructor surface:
//!   - `SigstoreVerifierSettingsConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`), carrying typed fields for all seventeen settings:
//!     - Trust and root fields: `schema_version: SigstoreSettingsSchemaVersion`, `trusted_root_id: String`, `rekor_inclusion_policy: RekorInclusionPolicy`, `min_rekor_checkpoint_quorum: u8`, `historical_signer_policy: HistoricalSignerPolicy`, `max_trusted_signer_keys: usize`, and `max_certificate_chain_depth: u8`.
//!     - Ceiling, target-OS, and call-budget fields: `max_artifact_bytes: u64`, `max_signature_bundle_bytes: usize`, `max_provenance_payload_bytes: usize`, `max_clock_skew_millis: u64`, `allowed_target_oses: BTreeSet<ArtifactTargetOs>`, `call_deadline_millis: u64`, `max_retry_attempts: u8`, `retry_initial_backoff_millis: u64`, `retry_max_backoff_millis: u64`, and `retry_jitter_ratio_bps: u16`.
//!   - `SigstoreVerifierSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`), keeping all seventeen validated fields private, constructed via `SigstoreVerifierSettings::try_new(params: SigstoreVerifierSettingsConstructorParams) -> SigstoreVerifierSettingsAdmissionReturn` or infallibly via `SigstoreVerifierSettings::shipped_defaults() -> Self` (defaulting `allowed_target_oses` to `{Linux, Macos, Windows}` from [`artifact_verifier_port::declaration`] and every numeric and policy setting to its declared `DEFAULT_*` constant), and exposing read-only getters for every field.
//! - Strict four-slot validating standalone admission functions (`deps`, fieldless `params`, untrusted `payload`, returning `SigstoreVerifierSettingsAdmissionReturn`):
//!   - `SigstoreVerifierSettingsAdmissionDeps` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, fieldless — settings admission performs zero process-boundary or inner-family calls).
//!   - `SigstoreVerifierSettingsAdmissionParams` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, fieldless — all untrusted document fields enter exclusively through `payload`, never blobbable into `params`).
//!   - `SigstoreVerifierSettingsAdmissionReturn` (`Result<SigstoreVerifierSettings, SigstoreVerifierSettingsError>`).
//!   - `SigstoreVerifierSettingsAdmissionFn` (`fn(&SigstoreVerifierSettingsAdmissionDeps, SigstoreVerifierSettingsAdmissionParams, &serde_json::Value) -> SigstoreVerifierSettingsAdmissionReturn`) and `pub fn admit_sigstore_verifier_settings(deps: &SigstoreVerifierSettingsAdmissionDeps, params: SigstoreVerifierSettingsAdmissionParams, payload: &serde_json::Value) -> SigstoreVerifierSettingsAdmissionReturn`:
//!     - Narrows untrusted `&serde_json::Value` configuration documents on entry, enforcing `MAX_SETTINGS_JSON_DEPTH`, root-object shape, `MAX_SETTINGS_TOP_LEVEL_KEYS`, strict unknown-key refusal, typed field narrowing, default substitution for omitted optional fields (defaulting omitted `schema_version` to `SigstoreSettingsSchemaVersion::V1`), duplicate `allowed_target_oses` refusal, and delegation to `SigstoreVerifierSettings::try_new`.
//!   - `SigstoreVerifierSettingsBytesAdmissionFn` (`fn(&SigstoreVerifierSettingsAdmissionDeps, SigstoreVerifierSettingsAdmissionParams, &[u8]) -> SigstoreVerifierSettingsAdmissionReturn`) and `pub fn admit_sigstore_verifier_settings_bytes(deps: &SigstoreVerifierSettingsAdmissionDeps, params: SigstoreVerifierSettingsAdmissionParams, payload: &[u8]) -> SigstoreVerifierSettingsAdmissionReturn`:
//!     - Enforces `MIN_SETTINGS_DOCUMENT_BYTES..=MAX_SETTINGS_DOCUMENT_BYTES` ahead of UTF-8 and JSON parsing, refuses duplicate JSON keys at any object level before building `serde_json::Value`, and delegates to `admit_sigstore_verifier_settings`.
//! - Uniquely owned thread-safe configuration refusal error `SigstoreVerifierSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero vendor `serde_json::Error` values, delegating `std::error::Error::source` exclusively on `ArtifactVerifierDeclaration(ArtifactVerifierDeclarationError)`):
//!   - Document-intake and schema variants: `DocumentTooSmall { min_bytes: usize, actual_bytes: usize }`, `DocumentExceedsMaximumBytes { max_bytes: usize, actual_bytes: usize }`, `InvalidUtf8Document`, `MalformedJsonDocument`, `JsonDepthExceedsMaximum { max_depth: usize, actual_depth: usize }`, `DuplicateJsonKey { key: String }`, `RootNotJsonObject`, `TopLevelKeyCountExceedsMaximum { max_keys: usize, actual_keys: usize }`, `UnknownSettingKey { key: String }`, `InvalidFieldType { field: SigstoreSettingsField }`, `UnknownIdentifierName { domain: SigstoreSettingsDomain, unrecognized_name: String }`, and `UnknownWireCode { domain: SigstoreSettingsDomain, wire_code: u8 }`.
//!   - Bound, target-OS, cross-field, and upstream-error variants: `InvalidTrustedRootIdLength { min_bytes: usize, max_bytes: usize, actual_bytes: usize }`, `InvalidTrustedRootIdCharacter { byte_index: usize }`, `IntegerSettingOutOfBounds { field: SigstoreSettingsField, min_value: u64, max_value: u64, actual_value: u64 }`, `EmptyAllowedTargetOsSet`, `DuplicateAllowedTargetOs { target_os: ArtifactTargetOs }`, `InitialBackoffExceedsMaxBackoff { initial_backoff_millis: u64, max_backoff_millis: u64 }`, `MaxBackoffExceedsCallDeadline { max_backoff_millis: u64, call_deadline_millis: u64 }`, and `ArtifactVerifierDeclaration(ArtifactVerifierDeclarationError)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders: `SigstoreVerifierSettingsConstructorParamsOverrides`, `build_sigstore_verifier_settings_constructor_params`, `build_sigstore_verifier_settings`, `build_sigstore_verifier_settings_json`, and `build_sigstore_verifier_settings_bytes`.
//!   - Named `proptest` strategy return aliases (`BoxedStrategy<serde_json::Value>`, `BoxedStrategy<Vec<u8>>`): `SigstoreSettingsJsonStrategy` and `SigstoreSettingsBytesStrategy`, returned by multi-sample seeded valid builders (`arb_sigstore_verifier_settings_json`, `arb_sigstore_verifier_settings_bytes`) and shrinking malformed-settings generators (`arb_malformed_sigstore_verifier_settings_json`, `arb_malformed_sigstore_verifier_settings_bytes`).
//!   - Malformed-settings coverage spans empty and oversized byte buffers, invalid UTF-8, malformed JSON, nesting depth `> MAX_SETTINGS_JSON_DEPTH`, duplicate keys, non-object roots, unknown keys, mismatched value types, unknown schema-version/policy/OS spellings, invalid `trusted_root_id` lengths and characters, out-of-bounds integers on every numeric setting, empty and duplicate `allowed_target_oses` arrays, and inverted backoff/deadline relations.
//!   - Persisted regression replay fixtures (`SigstoreVerifierSettingsRegressionCase` carrying closed-set `SigstoreSettingsRegressionKind` with `ALL` and `name`) and standalone function mocks `mock_admit_sigstore_verifier_settings` and `mock_admit_sigstore_verifier_settings_bytes`.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/adapter-artifact-verifier-sigstore/fuzz` (`fuzz/Cargo.toml`, max input length `65_536` bytes exceeding `MAX_SETTINGS_DOCUMENT_BYTES` to exercise pre-parse size refusal, scheduled cadence owned by `orchestrate`-dispatched `run-checks`), exercising both `admit_sigstore_verifier_settings_bytes` over untrusted `&[u8]` slices and `admit_sigstore_verifier_settings` over parsed `serde_json::Value` documents strictly through the public and `test-support` surface, seeded from `arb_malformed_sigstore_verifier_settings_bytes` and `arb_malformed_sigstore_verifier_settings_json`, with every failing input reduced and persisted as a `SigstoreVerifierSettingsRegressionCase` fixture replayed by the folder's unit tests (`XA-01`).
//!
//! Branches (canonical `Ord`, `ALL`, and `BTreeSet` ordering across `SigstoreSettingsDomain`, `SigstoreSettingsSchemaVersion`, `RekorInclusionPolicy`, `HistoricalSignerPolicy`, `SigstoreSettingsField`, and `#[cfg(any(test, feature = "test-support"))]` `SigstoreSettingsRegressionKind`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: every closed-set `ALL` array is inspected across adjacent pairs and `BTreeSet` insertion. Decision: derived `Ord` ranks every unit variant in strictly ascending `ALL` order, matching `wire_code` `1_u8..=N_u8` on wire-coded closed sets. Dependency: `Ord::cmp` and `<ClosedSet>::wire_code`. Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending `Ord` and `wire_code` order.
//!
//! Branches (`name` across `SigstoreSettingsDomain`, `SigstoreSettingsSchemaVersion`, `RekorInclusionPolicy`, `HistoricalSignerPolicy`, and `SigstoreSettingsField`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed identifier variant is queried via `name(self)`. Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling. Dependency: none. Outcome: returns the variant's distinct `&'static str` spelling.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` across all closed identifiers):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target closed set's `ALL` slice. Decision: total spelling comparison across `ALL` locates the unique variant owning `name`. Dependency: `<ClosedSet>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target closed set's `ALL` slice. Decision: spelling scan exhausts `ALL` without a match and fails closed. Dependency: `<ClosedSet>::name`. Outcome: returns `Err(SigstoreVerifierSettingsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code` across all closed identifiers):
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed identifier variant is queried via `wire_code(self)`. Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved and refused). Dependency: none. Outcome: returns the variant's nonzero `u8` wire code.
//!
//! Branches (`try_from_wire_code` and `TryFrom<u8>` across all closed identifiers):
//! - `BRANCH-WIRE-CODE-ADMIT-KNOWN`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target closed set's `ALL` slice. Decision: exhaustive `match` maps `wire_code` to its owning variant. Dependency: `<ClosedSet>::wire_code`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-WIRE-CODE-REFUSE-UNKNOWN`: Condition: boundary `wire_code` matches no variant in the target closed set's `ALL` slice (including `0_u8` and out-of-range codes). Decision: boundary check fails closed on unrecognized `u8` wire code. Dependency: `<ClosedSet>::wire_code`. Outcome: returns `Err(SigstoreVerifierSettingsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`SigstoreVerifierSettings::shipped_defaults`):
//! - `BRANCH-SHIPPED-DEFAULTS`: Condition: caller requests the shipped Sigstore verifier settings profile. Decision: constructs `SigstoreVerifierSettings` with `SigstoreSettingsSchemaVersion::V1`, `DEFAULT_TRUSTED_ROOT_ID`, `RekorInclusionPolicy::CheckpointQuorum`, `DEFAULT_REKOR_CHECKPOINT_QUORUM`, `HistoricalSignerPolicy::ValidityWindow`, `DEFAULT_MAX_TRUSTED_SIGNER_KEYS`, `DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH`, `DEFAULT_MAX_ARTIFACT_BYTES`, `DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES`, `DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES`, `DEFAULT_CLOCK_SKEW_MILLIS`, `ArtifactTargetOs::ALL`, `DEFAULT_CALL_DEADLINE_MILLIS`, `DEFAULT_RETRY_ATTEMPTS`, `DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS`, `DEFAULT_RETRY_MAX_BACKOFF_MILLIS`, and `DEFAULT_RETRY_JITTER_RATIO_BPS`. Dependency: `ArtifactTargetOs::ALL` from [`artifact_verifier_port::declaration`]. Outcome: returns validated `SigstoreVerifierSettings` infallibly.
//!
//! Branches (`SigstoreVerifierSettings::try_new`):
//! - `BRANCH-TRY-NEW-REFUSE-TRUSTED-ROOT-ID-LENGTH`: Condition: `params.trusted_root_id.len()` is outside `MIN_TRUSTED_ROOT_ID_BYTES..=MAX_TRUSTED_ROOT_ID_BYTES`. Decision: length guard refuses empty or overlong trusted-root identifiers. Dependency: none. Outcome: returns `Err(SigstoreVerifierSettingsError::InvalidTrustedRootIdLength { min_bytes, max_bytes, actual_bytes })`.
//! - `BRANCH-TRY-NEW-REFUSE-TRUSTED-ROOT-ID-CHAR`: Condition: `params.trusted_root_id` length is in range, and some byte falls outside lowercase ASCII `[a-z0-9._-]`. Decision: byte-by-byte character scan locates the first disallowed byte and fails closed (`XA-01`). Dependency: none. Outcome: returns `Err(SigstoreVerifierSettingsError::InvalidTrustedRootIdCharacter { byte_index })`.
//! - `BRANCH-TRY-NEW-REFUSE-TRUST-OR-CEILING-BOUNDS`: Condition: `min_rekor_checkpoint_quorum`, `max_trusted_signer_keys`, `max_certificate_chain_depth`, `max_artifact_bytes`, `max_signature_bundle_bytes`, `max_provenance_payload_bytes`, or `max_clock_skew_millis` lies outside its declared `MIN_*..=MAX_*` interval (with artifact, bundle, provenance, and signer-key ceilings bounded against [`artifact_verifier_port::declaration`] constants). Decision: range guard identifies the owning `SigstoreSettingsField` and fails closed (`SI-04@v2`, `XA-08@v2`, `S30@v2`). Dependency: ceiling constants from [`artifact_verifier_port::declaration`]. Outcome: returns `Err(SigstoreVerifierSettingsError::IntegerSettingOutOfBounds { field, min_value, max_value, actual_value })`.
//! - `BRANCH-TRY-NEW-REFUSE-EMPTY-TARGET-OS-SET`: Condition: `params.allowed_target_oses` is empty. Decision: non-empty set guard refuses an empty host OS matrix (`IC-02`). Dependency: none. Outcome: returns `Err(SigstoreVerifierSettingsError::EmptyAllowedTargetOsSet)`.
//! - `BRANCH-TRY-NEW-REFUSE-DEADLINE-OR-RETRY-BOUNDS`: Condition: `call_deadline_millis`, `max_retry_attempts`, `retry_initial_backoff_millis`, `retry_max_backoff_millis`, or `retry_jitter_ratio_bps` lies outside its declared `MIN_*..=MAX_*` interval. Decision: range guard identifies the owning `SigstoreSettingsField` and fails closed (`S30@v2`). Dependency: none. Outcome: returns `Err(SigstoreVerifierSettingsError::IntegerSettingOutOfBounds { field, min_value, max_value, actual_value })`.
//! - `BRANCH-TRY-NEW-REFUSE-INVERTED-BACKOFF`: Condition: all individual numeric bounds pass, and `params.retry_initial_backoff_millis > params.retry_max_backoff_millis`. Decision: cross-field ordering check refuses inverted backoff intervals. Dependency: none. Outcome: returns `Err(SigstoreVerifierSettingsError::InitialBackoffExceedsMaxBackoff { initial_backoff_millis, max_backoff_millis })`.
//! - `BRANCH-TRY-NEW-REFUSE-BACKOFF-EXCEEDS-DEADLINE`: Condition: individual numeric bounds and backoff ordering pass, and `params.retry_max_backoff_millis > params.call_deadline_millis`. Decision: cross-field deadline check refuses backoff ceilings exceeding the per-call deadline. Dependency: none. Outcome: returns `Err(SigstoreVerifierSettingsError::MaxBackoffExceedsCallDeadline { max_backoff_millis, call_deadline_millis })`.
//! - `BRANCH-TRY-NEW-ADMIT-SETTINGS`: Condition: every trusted-root, signer-bound, byte-ceiling, target-OS, call-deadline, retry, and cross-field invariant holds. Decision: seals all validated fields inside private-field `SigstoreVerifierSettings`. Dependency: none. Outcome: returns `Ok(SigstoreVerifierSettings)`.
//!
//! Branches (`admit_sigstore_verifier_settings`):
//! - `BRANCH-ADMIT-VALUE-REFUSE-JSON-DEPTH`: Condition: untrusted `payload` exceeds `MAX_SETTINGS_JSON_DEPTH` (`4`) nesting levels. Decision: pre-extraction depth walk fails closed before reading keys (`XA-01`). Dependency: none. Outcome: returns `Err(SigstoreVerifierSettingsError::JsonDepthExceedsMaximum { max_depth, actual_depth })`.
//! - `BRANCH-ADMIT-VALUE-REFUSE-NON-OBJECT-ROOT`: Condition: untrusted `payload` is within depth bounds and is not a `serde_json::Value::Object`. Decision: root-shape guard refuses non-object JSON roots (`XA-01`). Dependency: none. Outcome: returns `Err(SigstoreVerifierSettingsError::RootNotJsonObject)`.
//! - `BRANCH-ADMIT-VALUE-REFUSE-EXCESS-KEYS`: Condition: root JSON object holds more than `MAX_SETTINGS_TOP_LEVEL_KEYS` (`17`) keys. Decision: key-count guard refuses oversized objects ahead of field admission (`XA-01`). Dependency: none. Outcome: returns `Err(SigstoreVerifierSettingsError::TopLevelKeyCountExceedsMaximum { max_keys, actual_keys })`.
//! - `BRANCH-ADMIT-VALUE-REFUSE-UNKNOWN-KEY`: Condition: root JSON object contains a key matching no spelling in `SigstoreSettingsField::ALL`. Decision: strict unknown-key check fails closed (`XA-01`). Dependency: `SigstoreSettingsField::try_from_name`. Outcome: returns `Err(SigstoreVerifierSettingsError::UnknownSettingKey { key })`.
//! - `BRANCH-ADMIT-VALUE-REFUSE-INVALID-FIELD-TYPE`: Condition: a recognized setting key carries a JSON value of the wrong type (for example, float, negative integer, string for integer field, non-string for identifier/root field, or non-array/non-string-element for `allowed_target_oses`). Decision: per-field type guard refuses untrusted type mismatches without lossy casts (`XA-01`). Dependency: none. Outcome: returns `Err(SigstoreVerifierSettingsError::InvalidFieldType { field })`.
//! - `BRANCH-ADMIT-VALUE-REFUSE-UNKNOWN-CLOSED-IDENTIFIER`: Condition: `schema_version`, `rekor_inclusion_policy`, `historical_signer_policy`, or an element of `allowed_target_oses` carries an unrecognized string spelling. Decision: boundary identifier admission fails closed on unknown names (`XA-01`, `IC-02`, `XA-08@v2`, `S30@v2`). Dependency: `SigstoreSettingsSchemaVersion::try_from_name`, `RekorInclusionPolicy::try_from_name`, `HistoricalSignerPolicy::try_from_name`, and `ArtifactTargetOs::try_from_name` from [`artifact_verifier_port::declaration`]. Outcome: returns `Err(SigstoreVerifierSettingsError::UnknownIdentifierName { .. })` or `Err(SigstoreVerifierSettingsError::ArtifactVerifierDeclaration(..))`.
//! - `BRANCH-ADMIT-VALUE-REFUSE-DUPLICATE-TARGET-OS`: Condition: `allowed_target_oses` JSON array repeats an admitted `ArtifactTargetOs` value. Decision: `BTreeSet::insert` detects duplicate entries and fails closed (`IC-02`, `XA-01`). Dependency: `ArtifactTargetOs::try_from_name` from [`artifact_verifier_port::declaration`]. Outcome: returns `Err(SigstoreVerifierSettingsError::DuplicateAllowedTargetOs { target_os })`.
//! - `BRANCH-ADMIT-VALUE-PROPAGATE-CONSTRUCTOR-REFUSAL`: Condition: all JSON keys, types, and closed identifiers narrow cleanly, and `SigstoreVerifierSettings::try_new` refuses a value bound or cross-field invariant. Decision: delegates narrowed `SigstoreVerifierSettingsConstructorParams` (with omitted optional keys filled from shipped defaults) to `SigstoreVerifierSettings::try_new` and propagates its configuration refusal unchanged. Dependency: `SigstoreVerifierSettings::try_new`. Outcome: returns the `Err(SigstoreVerifierSettingsError)` produced by `SigstoreVerifierSettings::try_new`.
//! - `BRANCH-ADMIT-VALUE-SUCCESS`: Condition: untrusted `payload` passes depth, root-object, key-count, unknown-key, type, identifier, duplicate-OS, and `SigstoreVerifierSettings::try_new` checks (including `{}` admitting complete shipped defaults). Decision: constructs and returns the validated `SigstoreVerifierSettings`. Dependency: `SigstoreVerifierSettings::try_new`. Outcome: returns `Ok(SigstoreVerifierSettings)`.
//!
//! Branches (`admit_sigstore_verifier_settings_bytes`):
//! - `BRANCH-ADMIT-BYTES-REFUSE-TOO-SMALL`: Condition: `payload.len() < MIN_SETTINGS_DOCUMENT_BYTES` (`2`). Decision: pre-parse size gate refuses empty or 1-byte buffers before UTF-8 or JSON decoding (`XA-01`). Dependency: none. Outcome: returns `Err(SigstoreVerifierSettingsError::DocumentTooSmall { min_bytes, actual_bytes })`.
//! - `BRANCH-ADMIT-BYTES-REFUSE-EXCEEDS-MAX`: Condition: `payload.len() > MAX_SETTINGS_DOCUMENT_BYTES` (`16_384`). Decision: pre-parse size gate refuses oversized configuration documents before UTF-8 or JSON decoding (`XA-01`). Dependency: none. Outcome: returns `Err(SigstoreVerifierSettingsError::DocumentExceedsMaximumBytes { max_bytes, actual_bytes })`.
//! - `BRANCH-ADMIT-BYTES-REFUSE-INVALID-UTF8`: Condition: `payload.len()` is within bounds and `payload` is not valid UTF-8. Decision: UTF-8 boundary check fails closed before JSON parsing (`XA-01`). Dependency: none. Outcome: returns `Err(SigstoreVerifierSettingsError::InvalidUtf8Document)`.
//! - `BRANCH-ADMIT-BYTES-REFUSE-MALFORMED-JSON`: Condition: `payload` is valid UTF-8 within size bounds and fails strict JSON syntax parsing. Decision: confines `serde_json` parse error locally without leaking vendor error types (`XA-01`). Dependency: none. Outcome: returns `Err(SigstoreVerifierSettingsError::MalformedJsonDocument)`.
//! - `BRANCH-ADMIT-BYTES-REFUSE-DUPLICATE-KEY`: Condition: `payload` parses syntactically as JSON and repeats any object key within the same JSON object. Decision: duplicate-key scanner refuses ambiguous configuration documents before value admission (`XA-01`). Dependency: none. Outcome: returns `Err(SigstoreVerifierSettingsError::DuplicateJsonKey { key })`.
//! - `BRANCH-ADMIT-BYTES-DELEGATE-VALUE-ADMISSION`: Condition: `payload` passes pre-parse size bounds, UTF-8 decoding, strict JSON parsing, and duplicate-key rejection. Decision: delegates the parsed `serde_json::Value` to `admit_sigstore_verifier_settings` with `deps` and `params`. Dependency: `admit_sigstore_verifier_settings`. Outcome: returns `SigstoreVerifierSettingsAdmissionReturn` from `admit_sigstore_verifier_settings`.

mod admission;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
mod settings_impl;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admission;
#[cfg(test)]
mod test_try_new;
mod types_impl;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock_proptest::*;

use artifact_verifier_port::declaration::ArtifactTargetOs;
use serde_json::Value;

use admission::{apply_setting_field, max_json_depth, reject_duplicate_json_keys};

/// Narrows an untrusted `serde_json::Value` configuration document into validated [`SigstoreVerifierSettings`] (`XA-01`, `SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-ADMIT-VALUE-SUCCESS, BRANCH-ADMIT-VALUE-REFUSE-UNKNOWN-KEY
/// // Contract: admit_sigstore_verifier_settings admits {} as shipped_defaults and refuses unknown keys fail-closed.
/// // Arrange: default deps/params, empty JSON object {}, and JSON object carrying an unrecognized key.
/// // Act: call admit_sigstore_verifier_settings on both payloads.
/// // Assert: {} yields shipped_defaults and unknown key returns UnknownSettingKey.
/// use adapter_artifact_verifier_sigstore::settings::{
///     SigstoreVerifierSettings, SigstoreVerifierSettingsAdmissionDeps,
///     SigstoreVerifierSettingsAdmissionParams, SigstoreVerifierSettingsError,
///     admit_sigstore_verifier_settings,
/// };
/// use serde_json::json;
///
/// // Arrange
/// let deps = SigstoreVerifierSettingsAdmissionDeps::default();
/// let params = SigstoreVerifierSettingsAdmissionParams::default();
///
/// // Act
/// let ok = admit_sigstore_verifier_settings(&deps, params, &json!({}));
/// let err = admit_sigstore_verifier_settings(&deps, params, &json!({ "unknown_key": true }));
///
/// // Assert
/// assert_eq!(ok, Ok(SigstoreVerifierSettings::shipped_defaults()));
/// assert_eq!(
///     err,
///     Err(SigstoreVerifierSettingsError::UnknownSettingKey {
///         key: "unknown_key".to_owned(),
///     })
/// );
/// ```
pub fn admit_sigstore_verifier_settings(
    _deps: &SigstoreVerifierSettingsAdmissionDeps,
    _params: SigstoreVerifierSettingsAdmissionParams,
    payload: &Value,
) -> SigstoreVerifierSettingsAdmissionReturn {
    let actual_depth = max_json_depth(payload);
    if actual_depth > MAX_SETTINGS_JSON_DEPTH {
        return Err(SigstoreVerifierSettingsError::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
            actual_depth,
        });
    }

    let Value::Object(map) = payload else {
        return Err(SigstoreVerifierSettingsError::RootNotJsonObject);
    };

    if map.len() > MAX_SETTINGS_TOP_LEVEL_KEYS {
        return Err(
            SigstoreVerifierSettingsError::TopLevelKeyCountExceedsMaximum {
                max_keys: MAX_SETTINGS_TOP_LEVEL_KEYS,
                actual_keys: map.len(),
            },
        );
    }

    let mut recognized_entries = Vec::with_capacity(map.len());
    for (key, value) in map {
        let Ok(field) = SigstoreSettingsField::try_from_name(key) else {
            return Err(SigstoreVerifierSettingsError::UnknownSettingKey { key: key.clone() });
        };
        recognized_entries.push((field, value));
    }

    let mut constructor_params = SigstoreVerifierSettingsConstructorParams {
        schema_version: SigstoreSettingsSchemaVersion::V1,
        trusted_root_id: DEFAULT_TRUSTED_ROOT_ID.to_owned(),
        rekor_inclusion_policy: RekorInclusionPolicy::CheckpointQuorum,
        min_rekor_checkpoint_quorum: DEFAULT_REKOR_CHECKPOINT_QUORUM,
        historical_signer_policy: HistoricalSignerPolicy::ValidityWindow,
        max_trusted_signer_keys: DEFAULT_MAX_TRUSTED_SIGNER_KEYS,
        max_certificate_chain_depth: DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH,
        max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
        max_signature_bundle_bytes: DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES,
        max_provenance_payload_bytes: DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES,
        max_clock_skew_millis: DEFAULT_CLOCK_SKEW_MILLIS,
        allowed_target_oses: ArtifactTargetOs::ALL.into_iter().collect(),
        call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
        max_retry_attempts: DEFAULT_RETRY_ATTEMPTS,
        retry_initial_backoff_millis: DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
        retry_max_backoff_millis: DEFAULT_RETRY_MAX_BACKOFF_MILLIS,
        retry_jitter_ratio_bps: DEFAULT_RETRY_JITTER_RATIO_BPS,
    };

    for (field, value) in recognized_entries {
        apply_setting_field(&mut constructor_params, field, value)?;
    }

    SigstoreVerifierSettings::try_new(constructor_params)
}

/// Enforces pre-parse byte bounds, UTF-8 validity, strict JSON syntax, and duplicate-key rejection before delegating to [`admit_sigstore_verifier_settings`] (`XA-01`, `SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-ADMIT-BYTES-REFUSE-TOO-SMALL, BRANCH-ADMIT-BYTES-DELEGATE-VALUE-ADMISSION
/// // Contract: admit_sigstore_verifier_settings_bytes refuses undersized buffers ahead of parsing and admits "{}" as shipped_defaults.
/// // Arrange: default deps/params, empty byte slice, and b"{}".
/// // Act: invoke admit_sigstore_verifier_settings_bytes on both byte slices.
/// // Assert: empty slice yields DocumentTooSmall and b"{}" yields shipped_defaults.
/// use adapter_artifact_verifier_sigstore::settings::{
///     MIN_SETTINGS_DOCUMENT_BYTES, SigstoreVerifierSettings,
///     SigstoreVerifierSettingsAdmissionDeps, SigstoreVerifierSettingsAdmissionParams,
///     SigstoreVerifierSettingsError, admit_sigstore_verifier_settings_bytes,
/// };
///
/// // Arrange
/// let deps = SigstoreVerifierSettingsAdmissionDeps::default();
/// let params = SigstoreVerifierSettingsAdmissionParams::default();
///
/// // Act
/// let too_small = admit_sigstore_verifier_settings_bytes(&deps, params, b"");
/// let admitted = admit_sigstore_verifier_settings_bytes(&deps, params, b"{}");
///
/// // Assert
/// assert_eq!(
///     too_small,
///     Err(SigstoreVerifierSettingsError::DocumentTooSmall {
///         min_bytes: MIN_SETTINGS_DOCUMENT_BYTES,
///         actual_bytes: 0,
///     })
/// );
/// assert_eq!(admitted, Ok(SigstoreVerifierSettings::shipped_defaults()));
/// ```
pub fn admit_sigstore_verifier_settings_bytes(
    deps: &SigstoreVerifierSettingsAdmissionDeps,
    params: SigstoreVerifierSettingsAdmissionParams,
    payload: &[u8],
) -> SigstoreVerifierSettingsAdmissionReturn {
    if payload.len() < MIN_SETTINGS_DOCUMENT_BYTES {
        return Err(SigstoreVerifierSettingsError::DocumentTooSmall {
            min_bytes: MIN_SETTINGS_DOCUMENT_BYTES,
            actual_bytes: payload.len(),
        });
    }
    if payload.len() > MAX_SETTINGS_DOCUMENT_BYTES {
        return Err(SigstoreVerifierSettingsError::DocumentExceedsMaximumBytes {
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
            actual_bytes: payload.len(),
        });
    }

    let Ok(text) = std::str::from_utf8(payload) else {
        return Err(SigstoreVerifierSettingsError::InvalidUtf8Document);
    };

    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Err(SigstoreVerifierSettingsError::MalformedJsonDocument);
    };

    reject_duplicate_json_keys(text)?;

    admit_sigstore_verifier_settings(deps, params, &value)
}
