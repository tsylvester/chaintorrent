//! Apple Developer ID trusted root and signer bounds, stapled notarization ticket and receipt byte ceilings, and bounded call-deadline and retry settings admission over [`artifact_verifier_port::declaration`].
//!
//! This leaf folder of `adapter-artifact-verifier-apple-notarization` owns pre-fold configuration admission for `ArtifactVerifierIdentifier::AppleNotarization`, narrowing untrusted raw JSON byte slices and `serde_json::Value` configuration documents into a validated `AppleNotarizationVerifierSettings` value or returning a distinct pre-fold configuration refusal (`AppleNotarizationVerifierSettingsError`, separate from `ArtifactVerifierError` and runtime value refusals).
//! Platform binding to `ArtifactVerifierIdentifier::AppleNotarization`, `ArtifactTargetOs::Macos`, `SignedArtifactBundleFormDescriptor::AppleNotarizedTicket`, and `ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt` is fixed as non-configurable constants so macOS-only platform compatibility (`IC-02`) cannot be misconfigured or weakened at runtime.
//! Every operational ceiling, trust-anchor bound, notarization policy, retry backoff parameter, and process-boundary call deadline carries an explicit numeric or closed-set domain and a fail-closed shipped default, keeping `serde_json` parse errors private and keeping `SigningKeyLifecycleState::Revoked` unconditionally refused regardless of operator settings (`XA-01`, `SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
//!
//! Requirements:
//! - `XA-01`
//! - `SI-04@v2`
//! - `IC-02`
//! - `XA-08@v2`
//! - `S30@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants):
//! - Non-configurable macOS Apple Notarization platform and form binding constants (`IC-02`, `S30@v2`):
//!   - `BOUND_VERIFIER_IDENTIFIER` (`ArtifactVerifierIdentifier::AppleNotarization`), `BOUND_TARGET_OS` (`ArtifactTargetOs::Macos`), `BOUND_SIGNED_BUNDLE_FORM` (`SignedArtifactBundleFormDescriptor::AppleNotarizedTicket`), and `BOUND_PROVENANCE_FORM` (`ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt`) from [`artifact_verifier_port::declaration`].
//!   - Rationale: Apple Developer ID notarization applies exclusively to macOS native artifacts; fixing verifier, target OS, bundle form, and provenance form as constants eliminates unreachable cross-OS configuration refusal paths while keeping `IC-02` platform binding static.
//! - Pre-parse document bounds, trusted-root bounds, protocol-aligned byte ceilings, and process-boundary call-deadline and retry constants (with fail-closed shipped defaults):
//!   - Untrusted settings-document intake bounds (`XA-01`): `MIN_SETTINGS_DOCUMENT_BYTES` (`2_usize`, smallest JSON object `"{}"`), `MAX_SETTINGS_DOCUMENT_BYTES` (`16_384_usize`, `16 KiB` pre-parse byte ceiling enforced before JSON parsing), `MAX_SETTINGS_JSON_DEPTH` (`4_usize`, bounding JSON nesting depth against stack exhaustion), and `MAX_SETTINGS_TOP_LEVEL_KEYS` (`16_usize`, matching `AppleNotarizationSettingsField::ALL.len()`).
//!   - Trusted Apple Developer ID root, ticket-version, and signer bounds (`XA-08@v2`, `S30@v2`): `MIN_TRUSTED_ROOT_ID_BYTES` (`1_usize`), `MAX_TRUSTED_ROOT_ID_BYTES` (`128_usize`), `DEFAULT_TRUSTED_ROOT_ID` (`"apple-developer-id-g2-root-v1"`, lowercase ASCII `[a-z0-9._-]`), `MIN_NOTARIZATION_TICKET_VERSION` (`1_u8`), `MAX_NOTARIZATION_TICKET_VERSION` (`4_u8`), `DEFAULT_MIN_NOTARIZATION_TICKET_VERSION` (`1_u8`), `MIN_TRUSTED_SIGNER_KEYS` (`1_usize`), `MAX_TRUSTED_SIGNER_KEYS_LIMIT` (`64_usize`, bound by `MAX_TRUSTED_SIGNER_KEYS` from [`artifact_verifier_port::declaration`]), `DEFAULT_MAX_TRUSTED_SIGNER_KEYS` (`64_usize`), `MIN_CERTIFICATE_CHAIN_DEPTH` (`1_u8`), `MAX_CERTIFICATE_CHAIN_DEPTH` (`8_u8`), and `DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH` (`4_u8`).
//!   - Pre-parse artifact, signature-bundle, stapled-receipt, and clock-skew bounds (`SI-04@v2`, `XA-08@v2`, `S30@v2`): `DEFAULT_MAX_ARTIFACT_BYTES` (`536_870_912_u64`, `512 MiB`, bounded within `MIN_VERIFIED_ARTIFACT_BYTES..=MAX_VERIFIED_ARTIFACT_BYTES` from [`artifact_verifier_port::declaration`]), `DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES` (`16_384_usize`, `16 KiB`, bounded within `MIN_SIGNATURE_BUNDLE_BYTES..=MAX_SIGNATURE_BUNDLE_BYTES`), `DEFAULT_MAX_NOTARIZATION_RECEIPT_BYTES` (`16_384_usize`, `16 KiB`, bounded within `MIN_PROVENANCE_PAYLOAD_BYTES..=MAX_PROVENANCE_PAYLOAD_BYTES`), `MIN_CLOCK_SKEW_MILLIS` (`0_u64`), `MAX_CLOCK_SKEW_MILLIS` (`300_000_u64`, `5 min`), and `DEFAULT_CLOCK_SKEW_MILLIS` (`60_000_u64`, `60 s`).
//!   - Bounded process-boundary call-deadline and retry constants (`S30@v2`): `MIN_CALL_DEADLINE_MILLIS` (`100_u64`), `MAX_CALL_DEADLINE_MILLIS` (`60_000_u64`, `60 s`), `DEFAULT_CALL_DEADLINE_MILLIS` (`10_000_u64`, `10 s`), `MIN_RETRY_ATTEMPTS` (`0_u8`), `MAX_RETRY_ATTEMPTS` (`5_u8`), `DEFAULT_RETRY_ATTEMPTS` (`2_u8`), `MIN_RETRY_INITIAL_BACKOFF_MILLIS` (`50_u64`), `MAX_RETRY_INITIAL_BACKOFF_MILLIS` (`5_000_u64`), `DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS` (`250_u64`), `MIN_RETRY_MAX_BACKOFF_MILLIS` (`50_u64`), `MAX_RETRY_MAX_BACKOFF_MILLIS` (`30_000_u64`), `DEFAULT_RETRY_MAX_BACKOFF_MILLIS` (`4_000_u64`), `MIN_RETRY_JITTER_RATIO_BPS` (`0_u16`), `MAX_RETRY_JITTER_RATIO_BPS` (`5_000_u16`, `50%`), and `DEFAULT_RETRY_JITTER_RATIO_BPS` (`2_000_u16`, `20%`).
//!   - Rationale: constraining byte ceilings to never exceed the upstream protocol maxima of [`artifact_verifier_port::declaration`] prevents settings from weakening wire-format limits, while requiring `retry_initial_backoff_millis <= retry_max_backoff_millis <= call_deadline_millis` prevents unreachable retry schedules.
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `AppleNotarizationSettingsDomain` (`AppleNotarizationSettingsDomainAdmissionReturn`; `Domain`, `SchemaVersion`, `TicketPolicy`, `SignerLifecycle`, `SettingField`, spellings `"domain"`, `"schema_version"`, `"ticket_policy"`, `"signer_lifecycle"`, `"setting_field"`, wire codes `1_u8..=5_u8`) typing unknown-name and unknown-wire-code refusals without holding closed-set names as text.
//!   - `AppleNotarizationSettingsSchemaVersion` (`AppleNotarizationSettingsSchemaVersionAdmissionReturn`; `V1`, spelling `"v1"`, wire code `1_u8`) identifying the additive settings document schema version (`XA-01`).
//!   - `StapledTicketPolicy` (`StapledTicketPolicyAdmissionReturn`; `StapledOnly`, `HardenedRuntime`, spellings `"stapled_only"`, `"hardened_runtime"`, wire codes `1_u8`, `2_u8`, fail-closed shipped default `HardenedRuntime`) ensuring stapled notarization ticket verification is never disabled and requiring macOS Hardened Runtime enforcement by default (`S30@v2`, `XA-08@v2`).
//!   - `HistoricalSignerPolicy` (`HistoricalSignerPolicyAdmissionReturn`; `ValidityWindow`, `ActiveOnly`, spellings `"validity_window"`, `"active_only"`, wire codes `1_u8`, `2_u8`, shipped default `ValidityWindow`) selecting whether `SigningKeyLifecycleState::RetiredHistorical` Developer ID keys within their validity window are admitted alongside `Active` keys while `Revoked` remains unconditionally refused (`XA-08@v2`).
//!   - `AppleNotarizationSettingsField` (`AppleNotarizationSettingsFieldAdmissionReturn`, wire codes `1_u8..=16_u8`) typing field-level type and range refusals without holding closed-set names as text:
//!     - Trust and root variants: `SchemaVersion` (`"schema_version"`, `1_u8`), `TrustedRootId` (`"trusted_root_id"`, `2_u8`), `TicketPolicy` (`"stapled_ticket_policy"`, `3_u8`), `MinTicketVersion` (`"min_notarization_ticket_version"`, `4_u8`), `SignerLifecycle` (`"historical_signer_policy"`, `5_u8`), `TrustedKeyLimit` (`"max_trusted_signer_keys"`, `6_u8`), and `CertChainDepth` (`"max_certificate_chain_depth"`, `7_u8`).
//!     - Ceiling and clock-skew variants: `ArtifactByteCeiling` (`"max_artifact_bytes"`, `8_u8`), `BundleByteCeiling` (`"max_signature_bundle_bytes"`, `9_u8`), `ReceiptByteCeiling` (`"max_notarization_receipt_bytes"`, `10_u8`), and `ClockSkewMillis` (`"max_clock_skew_millis"`, `11_u8`).
//!     - Deadline and retry variants: `CallDeadlineMillis` (`"call_deadline_millis"`, `12_u8`), `RetryAttempts` (`"max_retry_attempts"`, `13_u8`), `InitialBackoffMillis` (`"retry_initial_backoff_millis"`, `14_u8`), `MaxBackoffMillis` (`"retry_max_backoff_millis"`, `15_u8`), and `JitterRatioBps` (`"retry_jitter_ratio_bps"`, `16_u8`).
//! - Validated owned settings object and constructor surface:
//!   - `AppleNotarizationVerifierSettingsConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`), carrying typed fields for all sixteen configurable settings:
//!     - Trust and root fields: `schema_version: AppleNotarizationSettingsSchemaVersion`, `trusted_root_id: String`, `stapled_ticket_policy: StapledTicketPolicy`, `min_notarization_ticket_version: u8`, `historical_signer_policy: HistoricalSignerPolicy`, `max_trusted_signer_keys: usize`, and `max_certificate_chain_depth: u8`.
//!     - Ceiling and call-budget fields: `max_artifact_bytes: u64`, `max_signature_bundle_bytes: usize`, `max_notarization_receipt_bytes: usize`, `max_clock_skew_millis: u64`, `call_deadline_millis: u64`, `max_retry_attempts: u8`, `retry_initial_backoff_millis: u64`, `retry_max_backoff_millis: u64`, and `retry_jitter_ratio_bps: u16`.
//!   - `AppleNotarizationVerifierSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`), keeping all sixteen validated fields private, constructed via `AppleNotarizationVerifierSettings::try_new(params: AppleNotarizationVerifierSettingsConstructorParams) -> AppleNotarizationVerifierSettingsAdmissionReturn` or infallibly via `AppleNotarizationVerifierSettings::shipped_defaults() -> Self` (populating every numeric and policy setting from its declared fail-closed `DEFAULT_*` / policy constant), exposing read-only getters for every configurable field plus constant-returning `const fn` accessors for `BOUND_VERIFIER_IDENTIFIER`, `BOUND_TARGET_OS`, `BOUND_SIGNED_BUNDLE_FORM`, and `BOUND_PROVENANCE_FORM`.
//! - Strict four-slot validating standalone admission functions (`deps`, fieldless `params`, untrusted `payload`, returning `AppleNotarizationVerifierSettingsAdmissionReturn`):
//!   - `AppleNotarizationVerifierSettingsAdmissionDeps` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, fieldless — settings admission performs zero process-boundary or inner-family calls).
//!   - `AppleNotarizationVerifierSettingsAdmissionParams` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, fieldless — all untrusted document fields enter exclusively through `payload`, never blobbable into `params`).
//!   - `AppleNotarizationVerifierSettingsAdmissionReturn` (`Result<AppleNotarizationVerifierSettings, AppleNotarizationVerifierSettingsError>`).
//!   - `AppleNotarizationVerifierSettingsAdmissionFn` (`fn(&AppleNotarizationVerifierSettingsAdmissionDeps, AppleNotarizationVerifierSettingsAdmissionParams, &serde_json::Value) -> AppleNotarizationVerifierSettingsAdmissionReturn`) and `pub fn admit_apple_notarization_verifier_settings(deps: &AppleNotarizationVerifierSettingsAdmissionDeps, params: AppleNotarizationVerifierSettingsAdmissionParams, payload: &serde_json::Value) -> AppleNotarizationVerifierSettingsAdmissionReturn`:
//!     - Narrows untrusted `&serde_json::Value` configuration documents on entry, enforcing `MAX_SETTINGS_JSON_DEPTH`, root-object shape, `MAX_SETTINGS_TOP_LEVEL_KEYS`, strict unknown-key refusal, typed field narrowing, fail-closed default substitution for omitted optional fields (defaulting omitted `schema_version` to `AppleNotarizationSettingsSchemaVersion::V1`), and delegation to `AppleNotarizationVerifierSettings::try_new`.
//!   - `AppleNotarizationVerifierSettingsBytesAdmissionFn` (`fn(&AppleNotarizationVerifierSettingsAdmissionDeps, AppleNotarizationVerifierSettingsAdmissionParams, &[u8]) -> AppleNotarizationVerifierSettingsAdmissionReturn`) and `pub fn admit_apple_notarization_verifier_settings_bytes(deps: &AppleNotarizationVerifierSettingsAdmissionDeps, params: AppleNotarizationVerifierSettingsAdmissionParams, payload: &[u8]) -> AppleNotarizationVerifierSettingsAdmissionReturn`:
//!     - Enforces `MIN_SETTINGS_DOCUMENT_BYTES..=MAX_SETTINGS_DOCUMENT_BYTES` ahead of UTF-8 and JSON parsing, refuses duplicate JSON keys at any object level before building `serde_json::Value`, and delegates to `admit_apple_notarization_verifier_settings`.
//! - Uniquely owned thread-safe configuration refusal error `AppleNotarizationVerifierSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero vendor `serde_json::Error` values, with `std::error::Error::source` returning `None` on every variant):
//!   - Document-intake and schema variants: `DocumentTooSmall { min_bytes: usize, actual_bytes: usize }`, `DocumentExceedsMaximumBytes { max_bytes: usize, actual_bytes: usize }`, `InvalidUtf8Document`, `MalformedJsonDocument`, `DuplicateJsonKey { key: String }`, `JsonDepthExceedsMaximum { max_depth: usize, actual_depth: usize }`, `RootNotJsonObject`, `TopLevelKeyCountExceedsMaximum { max_keys: usize, actual_keys: usize }`, `UnknownSettingKey { key: String }`, `InvalidFieldType { field: AppleNotarizationSettingsField }`, `UnknownIdentifierName { domain: AppleNotarizationSettingsDomain, unrecognized_name: String }`, and `UnknownWireCode { domain: AppleNotarizationSettingsDomain, wire_code: u8 }`.
//!   - Bound and cross-field variants: `InvalidTrustedRootIdLength { min_bytes: usize, max_bytes: usize, actual_bytes: usize }`, `InvalidTrustedRootIdCharacter { byte_index: usize }`, `IntegerSettingOutOfBounds { field: AppleNotarizationSettingsField, min_value: u64, max_value: u64, actual_value: u64 }`, `InitialBackoffExceedsMaxBackoff { initial_backoff_millis: u64, max_backoff_millis: u64 }`, and `MaxBackoffExceedsCallDeadline { max_backoff_millis: u64, call_deadline_millis: u64 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders: `AppleNotarizationVerifierSettingsConstructorParamsOverrides`, `build_apple_notarization_verifier_settings_constructor_params`, `build_apple_notarization_verifier_settings`, `build_apple_notarization_verifier_settings_json`, and `build_apple_notarization_verifier_settings_bytes`.
//!   - Named `proptest` strategy return aliases (`BoxedStrategy<serde_json::Value>`, `BoxedStrategy<Vec<u8>>`): `AppleNotarizationSettingsJsonStrategy` and `AppleNotarizationSettingsBytesStrategy`, returned by multi-sample seeded valid builders (`arb_apple_notarization_verifier_settings_json`, `arb_apple_notarization_verifier_settings_bytes`) and shrinking malformed-settings generators (`arb_malformed_apple_notarization_verifier_settings_json`, `arb_malformed_apple_notarization_verifier_settings_bytes`).
//!   - Malformed-settings coverage spans empty and oversized byte buffers, invalid UTF-8, malformed JSON, nesting depth `> MAX_SETTINGS_JSON_DEPTH`, duplicate keys, non-object roots, excess keys, unknown keys, mismatched value types, unknown schema-version and policy spellings, invalid `trusted_root_id` lengths and characters, out-of-bounds integers on every numeric setting, and inverted backoff/deadline relations.
//!   - Persisted regression replay fixtures (`AppleNotarizationVerifierSettingsRegressionCase` carrying closed-set `AppleNotarizationSettingsRegressionKind` with `ALL` and `name`) and standalone function mocks `mock_admit_apple_notarization_verifier_settings` and `mock_admit_apple_notarization_verifier_settings_bytes`.
//! - Implementation files include the coverage-guided fuzz manifest `fuzz/Cargo.toml` and fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/adapter-artifact-verifier-apple-notarization/fuzz` (`XA-01`):
//!   - Configures max input length `65_536` bytes (exceeding `MAX_SETTINGS_DOCUMENT_BYTES` to exercise pre-parse size refusal) and bounded run count/duration, with scheduled cadence owned by `orchestrate`-dispatched `run-checks`.
//!   - Exercises `admit_apple_notarization_verifier_settings_bytes` over untrusted `&[u8]` slices, `admit_apple_notarization_verifier_settings` over parsed `serde_json::Value` documents, and `try_from_name` and `try_from_wire_code` across `AppleNotarizationSettingsDomain`, `AppleNotarizationSettingsSchemaVersion`, `StapledTicketPolicy`, `HistoricalSignerPolicy`, and `AppleNotarizationSettingsField` strictly through the public and `test-support` surface, seeded from `arb_malformed_apple_notarization_verifier_settings_bytes` and `arb_malformed_apple_notarization_verifier_settings_json`, with every failing input reduced and persisted as an `AppleNotarizationVerifierSettingsRegressionCase` fixture replayed by the folder's unit tests.
//!
//! Branches (canonical `Ord`, `ALL`, and `BTreeSet` ordering across `AppleNotarizationSettingsDomain`, `AppleNotarizationSettingsSchemaVersion`, `StapledTicketPolicy`, `HistoricalSignerPolicy`, `AppleNotarizationSettingsField`, and `#[cfg(any(test, feature = "test-support"))]` `AppleNotarizationSettingsRegressionKind`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: every closed-set `ALL` array is inspected across adjacent pairs and `BTreeSet` insertion. Decision: derived `Ord` ranks every unit variant in strictly ascending `ALL` order, matching `wire_code` `1_u8..=N_u8` on wire-coded closed sets. Dependency: `Ord::cmp` and `<ClosedSet>::wire_code`. Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending `Ord` and `wire_code` order.
//!
//! Branches (`name` across `AppleNotarizationSettingsDomain`, `AppleNotarizationSettingsSchemaVersion`, `StapledTicketPolicy`, `HistoricalSignerPolicy`, and `AppleNotarizationSettingsField`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed identifier variant is queried via `name(self)`. Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling. Dependency: none. Outcome: returns the variant's distinct `&'static str` spelling.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` across all closed identifiers):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target closed set's `ALL` slice. Decision: total spelling comparison across `ALL` locates the unique variant owning `name`. Dependency: `<ClosedSet>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target closed set's `ALL` slice. Decision: spelling scan exhausts `ALL` without a match and fails closed. Dependency: `<ClosedSet>::name`. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code` across all closed identifiers):
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed identifier variant is queried via `wire_code(self)`. Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved and refused). Dependency: none. Outcome: returns the variant's nonzero `u8` wire code.
//!
//! Branches (`try_from_wire_code` and `TryFrom<u8>` across all closed identifiers):
//! - `BRANCH-WIRE-CODE-ADMIT-KNOWN`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target closed set's `ALL` slice. Decision: exhaustive `match` maps `wire_code` to its owning variant. Dependency: `<ClosedSet>::wire_code`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-WIRE-CODE-REFUSE-UNKNOWN`: Condition: boundary `wire_code` matches no variant in the target closed set's `ALL` slice (including `0_u8` and out-of-range codes). Decision: boundary check fails closed on unrecognized `u8` wire code. Dependency: `<ClosedSet>::wire_code`. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`AppleNotarizationVerifierSettings::shipped_defaults`):
//! - `BRANCH-SHIPPED-DEFAULTS`: Condition: caller requests the shipped fail-closed Apple Notarization verifier settings profile.
//!   Decision: constructs `AppleNotarizationVerifierSettings` with `AppleNotarizationSettingsSchemaVersion::V1`, `DEFAULT_TRUSTED_ROOT_ID`, `StapledTicketPolicy::HardenedRuntime`, `DEFAULT_MIN_NOTARIZATION_TICKET_VERSION`, `HistoricalSignerPolicy::ValidityWindow`, `DEFAULT_MAX_TRUSTED_SIGNER_KEYS`, `DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH`, `DEFAULT_MAX_ARTIFACT_BYTES`, `DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES`, `DEFAULT_MAX_NOTARIZATION_RECEIPT_BYTES`, `DEFAULT_CLOCK_SKEW_MILLIS`, `DEFAULT_CALL_DEADLINE_MILLIS`, `DEFAULT_RETRY_ATTEMPTS`, `DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS`, `DEFAULT_RETRY_MAX_BACKOFF_MILLIS`, and `DEFAULT_RETRY_JITTER_RATIO_BPS`.
//!   Dependency: none. Outcome: returns validated `AppleNotarizationVerifierSettings` infallibly, bound to `BOUND_VERIFIER_IDENTIFIER`, `BOUND_TARGET_OS`, `BOUND_SIGNED_BUNDLE_FORM`, and `BOUND_PROVENANCE_FORM`.
//!
//! Branches (`AppleNotarizationVerifierSettings::try_new`):
//! - `BRANCH-TRY-NEW-REFUSE-TRUSTED-ROOT-ID-LENGTH`: Condition: `params.trusted_root_id.len()` is outside `MIN_TRUSTED_ROOT_ID_BYTES..=MAX_TRUSTED_ROOT_ID_BYTES`. Decision: length guard refuses empty or overlong trusted-root identifiers. Dependency: none. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::InvalidTrustedRootIdLength { min_bytes, max_bytes, actual_bytes })`.
//! - `BRANCH-TRY-NEW-REFUSE-TRUSTED-ROOT-ID-CHAR`: Condition: `params.trusted_root_id` length is in range, and some byte falls outside lowercase ASCII `[a-z0-9._-]`. Decision: byte-by-byte character scan locates the first disallowed byte and fails closed (`XA-01`). Dependency: none. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::InvalidTrustedRootIdCharacter { byte_index })`.
//! - `BRANCH-TRY-NEW-REFUSE-TRUST-OR-CEILING-BOUNDS`: Condition: `min_notarization_ticket_version`, `max_trusted_signer_keys`, `max_certificate_chain_depth`, `max_artifact_bytes`, `max_signature_bundle_bytes`, `max_notarization_receipt_bytes`, or `max_clock_skew_millis` lies outside its declared `MIN_*..=MAX_*` interval (with artifact, signature-bundle, receipt, and signer-key ceilings bounded against [`artifact_verifier_port::declaration`] constants). Decision: range guard identifies the owning `AppleNotarizationSettingsField` and fails closed (`SI-04@v2`, `XA-08@v2`, `S30@v2`). Dependency: ceiling constants from [`artifact_verifier_port::declaration`]. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds { field, min_value, max_value, actual_value })`.
//! - `BRANCH-TRY-NEW-REFUSE-DEADLINE-OR-RETRY-BOUNDS`: Condition: `call_deadline_millis`, `max_retry_attempts`, `retry_initial_backoff_millis`, `retry_max_backoff_millis`, or `retry_jitter_ratio_bps` lies outside its declared `MIN_*..=MAX_*` interval. Decision: range guard identifies the owning `AppleNotarizationSettingsField` and fails closed (`S30@v2`). Dependency: none. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds { field, min_value, max_value, actual_value })`.
//! - `BRANCH-TRY-NEW-REFUSE-INVERTED-BACKOFF`: Condition: all individual numeric bounds pass, and `params.retry_initial_backoff_millis > params.retry_max_backoff_millis`. Decision: cross-field ordering check refuses inverted backoff intervals. Dependency: none. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::InitialBackoffExceedsMaxBackoff { initial_backoff_millis, max_backoff_millis })`.
//! - `BRANCH-TRY-NEW-REFUSE-BACKOFF-EXCEEDS-DEADLINE`: Condition: individual numeric bounds and backoff ordering pass, and `params.retry_max_backoff_millis > params.call_deadline_millis`. Decision: cross-field deadline check refuses backoff ceilings exceeding the per-call deadline. Dependency: none. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::MaxBackoffExceedsCallDeadline { max_backoff_millis, call_deadline_millis })`.
//! - `BRANCH-TRY-NEW-ADMIT-SETTINGS`: Condition: every trusted-root, ticket-version, signer-bound, byte-ceiling, call-deadline, retry, and cross-field invariant holds. Decision: seals all sixteen validated fields inside private-field `AppleNotarizationVerifierSettings`. Dependency: none. Outcome: returns `Ok(AppleNotarizationVerifierSettings)`.
//!
//! Branches (`admit_apple_notarization_verifier_settings`):
//! - `BRANCH-ADMIT-VALUE-REFUSE-JSON-DEPTH`: Condition: untrusted `payload` exceeds `MAX_SETTINGS_JSON_DEPTH` (`4`) nesting levels. Decision: pre-extraction depth walk fails closed before reading keys (`XA-01`). Dependency: none. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::JsonDepthExceedsMaximum { max_depth, actual_depth })`.
//! - `BRANCH-ADMIT-VALUE-REFUSE-NON-OBJECT-ROOT`: Condition: untrusted `payload` is within depth bounds and is not a `serde_json::Value::Object`. Decision: root-shape guard refuses non-object JSON roots (`XA-01`). Dependency: none. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::RootNotJsonObject)`.
//! - `BRANCH-ADMIT-VALUE-REFUSE-EXCESS-KEYS`: Condition: root JSON object holds more than `MAX_SETTINGS_TOP_LEVEL_KEYS` (`16`) keys. Decision: key-count guard refuses oversized objects ahead of field admission (`XA-01`). Dependency: none. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::TopLevelKeyCountExceedsMaximum { max_keys, actual_keys })`.
//! - `BRANCH-ADMIT-VALUE-REFUSE-UNKNOWN-KEY`: Condition: root JSON object contains a key matching no spelling in `AppleNotarizationSettingsField::ALL`. Decision: strict unknown-key check fails closed (`XA-01`). Dependency: `AppleNotarizationSettingsField::try_from_name`. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::UnknownSettingKey { key })`.
//! - `BRANCH-ADMIT-VALUE-REFUSE-INVALID-FIELD-TYPE`: Condition: a recognized setting key carries a JSON value of the wrong type (for example, float, negative integer, string for integer field, or non-string for identifier/root field). Decision: per-field type guard refuses untrusted type mismatches without lossy casts (`XA-01`). Dependency: none. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::InvalidFieldType { field })`.
//! - `BRANCH-ADMIT-VALUE-REFUSE-UNKNOWN-CLOSED-IDENTIFIER`: Condition: `schema_version`, `stapled_ticket_policy`, or `historical_signer_policy` carries an unrecognized string spelling. Decision: boundary identifier admission fails closed on unknown names (`XA-01`, `XA-08@v2`, `S30@v2`). Dependency: `AppleNotarizationSettingsSchemaVersion::try_from_name`, `StapledTicketPolicy::try_from_name`, and `HistoricalSignerPolicy::try_from_name`. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::UnknownIdentifierName { domain, unrecognized_name })`.
//! - `BRANCH-ADMIT-VALUE-PROPAGATE-CONSTRUCTOR-REFUSAL`: Condition: all JSON keys, types, and closed identifiers narrow cleanly, and `AppleNotarizationVerifierSettings::try_new` refuses a value bound or cross-field invariant. Decision: delegates narrowed `AppleNotarizationVerifierSettingsConstructorParams` (with omitted optional keys filled from fail-closed shipped defaults) to `AppleNotarizationVerifierSettings::try_new` and propagates its configuration refusal unchanged. Dependency: `AppleNotarizationVerifierSettings::try_new`. Outcome: returns the `Err(AppleNotarizationVerifierSettingsError)` produced by `AppleNotarizationVerifierSettings::try_new`.
//! - `BRANCH-ADMIT-VALUE-SUCCESS`: Condition: untrusted `payload` passes depth, root-object, key-count, unknown-key, type, identifier, and `AppleNotarizationVerifierSettings::try_new` checks (including `{}` admitting complete fail-closed shipped defaults). Decision: constructs and returns the validated `AppleNotarizationVerifierSettings`. Dependency: `AppleNotarizationVerifierSettings::try_new`. Outcome: returns `Ok(AppleNotarizationVerifierSettings)`.
//!
//! Branches (`admit_apple_notarization_verifier_settings_bytes`):
//! - `BRANCH-ADMIT-BYTES-REFUSE-TOO-SMALL`: Condition: `payload.len() < MIN_SETTINGS_DOCUMENT_BYTES` (`2`). Decision: pre-parse size gate refuses empty or 1-byte buffers before UTF-8 or JSON decoding (`XA-01`). Dependency: none. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::DocumentTooSmall { min_bytes, actual_bytes })`.
//! - `BRANCH-ADMIT-BYTES-REFUSE-EXCEEDS-MAX`: Condition: `payload.len() > MAX_SETTINGS_DOCUMENT_BYTES` (`16_384`). Decision: pre-parse size gate refuses oversized configuration documents before UTF-8 or JSON decoding (`XA-01`). Dependency: none. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::DocumentExceedsMaximumBytes { max_bytes, actual_bytes })`.
//! - `BRANCH-ADMIT-BYTES-REFUSE-INVALID-UTF8`: Condition: `payload.len()` is within bounds and `payload` is not valid UTF-8. Decision: UTF-8 boundary check fails closed before JSON parsing (`XA-01`). Dependency: none. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::InvalidUtf8Document)`.
//! - `BRANCH-ADMIT-BYTES-REFUSE-MALFORMED-JSON`: Condition: `payload` is valid UTF-8 within size bounds and fails strict JSON syntax parsing. Decision: confines `serde_json` parse error locally without leaking vendor error types (`XA-01`). Dependency: none. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::MalformedJsonDocument)`.
//! - `BRANCH-ADMIT-BYTES-REFUSE-DUPLICATE-KEY`: Condition: `payload` parses syntactically as JSON and repeats any object key within the same JSON object. Decision: duplicate-key scanner refuses ambiguous configuration documents before value admission (`XA-01`). Dependency: none. Outcome: returns `Err(AppleNotarizationVerifierSettingsError::DuplicateJsonKey { key })`.
//! - `BRANCH-ADMIT-BYTES-DELEGATE-VALUE-ADMISSION`: Condition: `payload` passes pre-parse size bounds, UTF-8 decoding, strict JSON parsing, and duplicate-key rejection. Decision: delegates the parsed `serde_json::Value` to `admit_apple_notarization_verifier_settings` with `deps` and `params`. Dependency: `admit_apple_notarization_verifier_settings`. Outcome: returns `AppleNotarizationVerifierSettingsAdmissionReturn` from `admit_apple_notarization_verifier_settings`.

mod closed_sets;
mod interface;
mod json_intake;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admission;
#[cfg(test)]
mod test_validated;
mod validated;

use artifact_verifier_port::declaration::{
    MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES, MIN_PROVENANCE_PAYLOAD_BYTES,
    MIN_SIGNATURE_BUNDLE_BYTES,
};
use serde_json::{Map, Value};

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use json_intake::{check_json_depth, reject_duplicate_json_keys};
use validated::check_u64_range;

fn optional_str(
    map: &Map<String, Value>,
    field: AppleNotarizationSettingsField,
) -> Result<Option<&str>, AppleNotarizationVerifierSettingsError> {
    match map.get(field.name()) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.as_str())),
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_),
        ) => Err(AppleNotarizationVerifierSettingsError::InvalidFieldType { field }),
    }
}

fn optional_u64(
    map: &Map<String, Value>,
    field: AppleNotarizationSettingsField,
    default_value: u64,
) -> Result<u64, AppleNotarizationVerifierSettingsError> {
    match map.get(field.name()) {
        None => Ok(default_value),
        Some(Value::Number(num)) => match num.as_u64() {
            Some(parsed) => Ok(parsed),
            None => Err(AppleNotarizationVerifierSettingsError::InvalidFieldType { field }),
        },
        Some(
            Value::Null | Value::Bool(_) | Value::String(_) | Value::Array(_) | Value::Object(_),
        ) => Err(AppleNotarizationVerifierSettingsError::InvalidFieldType { field }),
    }
}

fn optional_u8_bounded(
    map: &Map<String, Value>,
    field: AppleNotarizationSettingsField,
    default_value: u8,
    min_value: u8,
    max_value: u8,
) -> Result<u8, AppleNotarizationVerifierSettingsError> {
    let raw = optional_u64(map, field, u64::from(default_value))?;
    let bounded = check_u64_range(field, raw, u64::from(min_value), u64::from(max_value))?;
    u8::try_from(bounded).map_err(|_| {
        AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds {
            field,
            min_value: u64::from(min_value),
            max_value: u64::from(max_value),
            actual_value: raw,
        }
    })
}

fn optional_u16_bounded(
    map: &Map<String, Value>,
    field: AppleNotarizationSettingsField,
    default_value: u16,
    min_value: u16,
    max_value: u16,
) -> Result<u16, AppleNotarizationVerifierSettingsError> {
    let raw = optional_u64(map, field, u64::from(default_value))?;
    let bounded = check_u64_range(field, raw, u64::from(min_value), u64::from(max_value))?;
    u16::try_from(bounded).map_err(|_| {
        AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds {
            field,
            min_value: u64::from(min_value),
            max_value: u64::from(max_value),
            actual_value: raw,
        }
    })
}

fn optional_usize_bounded(
    map: &Map<String, Value>,
    field: AppleNotarizationSettingsField,
    default_value: usize,
    min_value: usize,
    max_value: usize,
) -> Result<usize, AppleNotarizationVerifierSettingsError> {
    let default_u64 = u64::try_from(default_value).unwrap_or(u64::MAX);
    let min_u64 = u64::try_from(min_value).unwrap_or(u64::MAX);
    let max_u64 = u64::try_from(max_value).unwrap_or(u64::MAX);
    let raw = optional_u64(map, field, default_u64)?;
    let bounded = check_u64_range(field, raw, min_u64, max_u64)?;
    usize::try_from(bounded).map_err(|_| {
        AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds {
            field,
            min_value: min_u64,
            max_value: max_u64,
            actual_value: raw,
        }
    })
}

/// Narrows an untrusted `&serde_json::Value` configuration document into a validated [`AppleNotarizationVerifierSettings`] (`XA-01`, `SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-ADMIT-VALUE-SUCCESS
/// // Contract: admitting an empty JSON object applies fail-closed shipped defaults.
/// // Arrange: fieldless deps/params and an empty JSON object payload.
/// // Act: call admit_apple_notarization_verifier_settings.
/// // Assert: returns Ok equal to AppleNotarizationVerifierSettings::shipped_defaults().
/// use adapter_artifact_verifier_apple_notarization::settings::{
///     AppleNotarizationVerifierSettings, AppleNotarizationVerifierSettingsAdmissionDeps,
///     AppleNotarizationVerifierSettingsAdmissionParams, AppleNotarizationVerifierSettingsError,
///     admit_apple_notarization_verifier_settings,
/// };
///
/// // Arrange
/// let deps = AppleNotarizationVerifierSettingsAdmissionDeps::default();
/// let params = AppleNotarizationVerifierSettingsAdmissionParams::default();
/// let payload = serde_json::json!({});
///
/// // Act
/// let admitted = admit_apple_notarization_verifier_settings(&deps, params, &payload)?;
///
/// // Assert
/// assert_eq!(admitted, AppleNotarizationVerifierSettings::shipped_defaults());
/// # Ok::<(), AppleNotarizationVerifierSettingsError>(())
/// ```
pub fn admit_apple_notarization_verifier_settings(
    _deps: &AppleNotarizationVerifierSettingsAdmissionDeps,
    _params: AppleNotarizationVerifierSettingsAdmissionParams,
    payload: &Value,
) -> AppleNotarizationVerifierSettingsAdmissionReturn {
    check_json_depth(payload)?;
    let Value::Object(map) = payload else {
        return Err(AppleNotarizationVerifierSettingsError::RootNotJsonObject);
    };
    if map.len() > MAX_SETTINGS_TOP_LEVEL_KEYS {
        return Err(
            AppleNotarizationVerifierSettingsError::TopLevelKeyCountExceedsMaximum {
                max_keys: MAX_SETTINGS_TOP_LEVEL_KEYS,
                actual_keys: map.len(),
            },
        );
    }
    for key in map.keys() {
        if AppleNotarizationSettingsField::try_from_name(key).is_err() {
            return Err(AppleNotarizationVerifierSettingsError::UnknownSettingKey {
                key: key.clone(),
            });
        }
    }

    let schema_version = match optional_str(map, AppleNotarizationSettingsField::SchemaVersion)? {
        Some(text) => AppleNotarizationSettingsSchemaVersion::try_from_name(text)?,
        None => AppleNotarizationSettingsSchemaVersion::V1,
    };
    let trusted_root_id = match optional_str(map, AppleNotarizationSettingsField::TrustedRootId)? {
        Some(text) => text.to_owned(),
        None => DEFAULT_TRUSTED_ROOT_ID.to_owned(),
    };
    let stapled_ticket_policy =
        match optional_str(map, AppleNotarizationSettingsField::TicketPolicy)? {
            Some(text) => StapledTicketPolicy::try_from_name(text)?,
            None => StapledTicketPolicy::HardenedRuntime,
        };
    let min_notarization_ticket_version = optional_u8_bounded(
        map,
        AppleNotarizationSettingsField::MinTicketVersion,
        DEFAULT_MIN_NOTARIZATION_TICKET_VERSION,
        MIN_NOTARIZATION_TICKET_VERSION,
        MAX_NOTARIZATION_TICKET_VERSION,
    )?;
    let historical_signer_policy =
        match optional_str(map, AppleNotarizationSettingsField::SignerLifecycle)? {
            Some(text) => HistoricalSignerPolicy::try_from_name(text)?,
            None => HistoricalSignerPolicy::ValidityWindow,
        };
    let max_trusted_signer_keys = optional_usize_bounded(
        map,
        AppleNotarizationSettingsField::TrustedKeyLimit,
        DEFAULT_MAX_TRUSTED_SIGNER_KEYS,
        MIN_TRUSTED_SIGNER_KEYS,
        MAX_TRUSTED_SIGNER_KEYS_LIMIT,
    )?;
    let max_certificate_chain_depth = optional_u8_bounded(
        map,
        AppleNotarizationSettingsField::CertChainDepth,
        DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH,
        MIN_CERTIFICATE_CHAIN_DEPTH,
        MAX_CERTIFICATE_CHAIN_DEPTH,
    )?;
    let max_artifact_bytes = optional_u64(
        map,
        AppleNotarizationSettingsField::ArtifactByteCeiling,
        DEFAULT_MAX_ARTIFACT_BYTES,
    )?;
    let max_signature_bundle_bytes = optional_usize_bounded(
        map,
        AppleNotarizationSettingsField::BundleByteCeiling,
        DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES,
        MIN_SIGNATURE_BUNDLE_BYTES,
        MAX_SIGNATURE_BUNDLE_BYTES,
    )?;
    let max_notarization_receipt_bytes = optional_usize_bounded(
        map,
        AppleNotarizationSettingsField::ReceiptByteCeiling,
        DEFAULT_MAX_NOTARIZATION_RECEIPT_BYTES,
        MIN_PROVENANCE_PAYLOAD_BYTES,
        MAX_PROVENANCE_PAYLOAD_BYTES,
    )?;
    let max_clock_skew_millis = optional_u64(
        map,
        AppleNotarizationSettingsField::ClockSkewMillis,
        DEFAULT_CLOCK_SKEW_MILLIS,
    )?;
    let call_deadline_millis = optional_u64(
        map,
        AppleNotarizationSettingsField::CallDeadlineMillis,
        DEFAULT_CALL_DEADLINE_MILLIS,
    )?;
    let max_retry_attempts = optional_u8_bounded(
        map,
        AppleNotarizationSettingsField::RetryAttempts,
        DEFAULT_RETRY_ATTEMPTS,
        MIN_RETRY_ATTEMPTS,
        MAX_RETRY_ATTEMPTS,
    )?;
    let retry_initial_backoff_millis = optional_u64(
        map,
        AppleNotarizationSettingsField::InitialBackoffMillis,
        DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    )?;
    let retry_max_backoff_millis = optional_u64(
        map,
        AppleNotarizationSettingsField::MaxBackoffMillis,
        DEFAULT_RETRY_MAX_BACKOFF_MILLIS,
    )?;
    let retry_jitter_ratio_bps = optional_u16_bounded(
        map,
        AppleNotarizationSettingsField::JitterRatioBps,
        DEFAULT_RETRY_JITTER_RATIO_BPS,
        MIN_RETRY_JITTER_RATIO_BPS,
        MAX_RETRY_JITTER_RATIO_BPS,
    )?;

    AppleNotarizationVerifierSettings::try_new(AppleNotarizationVerifierSettingsConstructorParams {
        schema_version,
        trusted_root_id,
        stapled_ticket_policy,
        min_notarization_ticket_version,
        historical_signer_policy,
        max_trusted_signer_keys,
        max_certificate_chain_depth,
        max_artifact_bytes,
        max_signature_bundle_bytes,
        max_notarization_receipt_bytes,
        max_clock_skew_millis,
        call_deadline_millis,
        max_retry_attempts,
        retry_initial_backoff_millis,
        retry_max_backoff_millis,
        retry_jitter_ratio_bps,
    })
}

/// Enforces pre-parse byte bounds, UTF-8 validity, strict JSON syntax, and duplicate-key rejection before delegating to [`admit_apple_notarization_verifier_settings`] (`XA-01`, `SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-ADMIT-BYTES-DELEGATE-VALUE-ADMISSION, BRANCH-ADMIT-BYTES-REFUSE-DUPLICATE-KEY
/// // Contract: admit_apple_notarization_verifier_settings_bytes admits valid JSON bytes and refuses duplicate object keys.
/// // Arrange: fieldless deps/params, valid "{}" bytes, and duplicate-key JSON bytes.
/// // Act: invoke admit_apple_notarization_verifier_settings_bytes on both inputs.
/// // Assert: "{}" admits shipped defaults and duplicate keys return DuplicateJsonKey.
/// use adapter_artifact_verifier_apple_notarization::settings::{
///     AppleNotarizationVerifierSettings, AppleNotarizationVerifierSettingsAdmissionDeps,
///     AppleNotarizationVerifierSettingsAdmissionParams, AppleNotarizationVerifierSettingsError,
///     admit_apple_notarization_verifier_settings_bytes,
/// };
///
/// // Arrange
/// let deps = AppleNotarizationVerifierSettingsAdmissionDeps::default();
/// let params = AppleNotarizationVerifierSettingsAdmissionParams::default();
/// let dup = br#"{"max_retry_attempts":1,"max_retry_attempts":2}"#;
///
/// // Act
/// let ok_res = admit_apple_notarization_verifier_settings_bytes(&deps, params, b"{}");
/// let dup_res = admit_apple_notarization_verifier_settings_bytes(&deps, params, dup);
///
/// // Assert
/// assert_eq!(ok_res, Ok(AppleNotarizationVerifierSettings::shipped_defaults()));
/// assert_eq!(
///     dup_res,
///     Err(AppleNotarizationVerifierSettingsError::DuplicateJsonKey {
///         key: "max_retry_attempts".to_owned(),
///     })
/// );
/// ```
pub fn admit_apple_notarization_verifier_settings_bytes(
    deps: &AppleNotarizationVerifierSettingsAdmissionDeps,
    params: AppleNotarizationVerifierSettingsAdmissionParams,
    payload: &[u8],
) -> AppleNotarizationVerifierSettingsAdmissionReturn {
    if payload.len() < MIN_SETTINGS_DOCUMENT_BYTES {
        return Err(AppleNotarizationVerifierSettingsError::DocumentTooSmall {
            min_bytes: MIN_SETTINGS_DOCUMENT_BYTES,
            actual_bytes: payload.len(),
        });
    }
    if payload.len() > MAX_SETTINGS_DOCUMENT_BYTES {
        return Err(
            AppleNotarizationVerifierSettingsError::DocumentExceedsMaximumBytes {
                max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
                actual_bytes: payload.len(),
            },
        );
    }
    let Ok(text) = std::str::from_utf8(payload) else {
        return Err(AppleNotarizationVerifierSettingsError::InvalidUtf8Document);
    };
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Err(AppleNotarizationVerifierSettingsError::MalformedJsonDocument);
    };
    reject_duplicate_json_keys(text)?;
    admit_apple_notarization_verifier_settings(deps, params, &value)
}
