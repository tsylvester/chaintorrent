//! Untrusted JSON configuration admission, bounded `Argon2id` preset and parameter validation, `XA-06` `τ_soft` quorum-freshness and threshold policy, `> 256` `PersistEntitlementEnvelope` overflow chunking, `EC-04` revocation-view age ceiling, `XA-03` checkpoint lease TTL, and `IW-02` custody-upgrade version policy for `concrete-identity-stage` (`IdentityStageIdentifier::AccountLifecycle`, paired with `fuzz/fuzz_targets/settings.rs`).
//!
//! Cross-references:
//! - Shared products: [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`identity_stage_port::declaration`], [`identity_stage_port::port`]
//!
//! This pre-fold configuration-admission folder sits at the root of the in-process `concrete-identity-stage` package with zero sibling-concrete, peer-stage, OS/outside-service, `tracing`, or `telemetry-capture` dependencies, measures and reports zero durations, and exposes zero third-party vendor types (neither `serde_json::Value` nor `argon2::Params` crosses out of validated `IdentityStageSettings` accessors).
//! All configuration refusals surface through the folder's own secret-free, uniquely owned `IdentityStageSettingsError` — distinct from `IdentityStageError`, composition refusals, and runtime value refusals — so composition roots validate and reject malformed or out-of-bounds member settings before the DAG fold executes.
//! `Argon2id` hard admission bounds align directly with the workspace-pinned RustCrypto crate `argon2 = { version = "0.6.0", default-features = false, features = ["alloc", "zeroize"] }` (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`, `hash_password_into`, verified via `cargo audit` and `cargo deny` per `NF-M13`) while keeping `argon2` types private to `concrete-identity-stage`.
//!
//! Requirements:
//! - `XA-01`
//! - `IW-01`
//! - `IW-02`
//! - `IW-03`
//! - `IW-04`
//! - `IW-05`
//! - `IW-06`
//! - `IW-07`
//! - `EC-04`
//! - `LC-13`
//! - `XA-06`
//! - `NF-M13`
//! - `X33`
//!
//! Architectural surface — pre-parse ceilings, cryptographic bounds, and operational defaults:
//! - Pre-parse and structural JSON intake ceilings (`XA-01`):
//!   - `MAX_SETTINGS_JSON_BYTES: usize = 16_384` (`16 KiB` pre-parse ceiling on raw JSON bytes enforced ahead of `serde_json` allocation so untrusted configuration input cannot exhaust memory).
//!   - `MAX_SETTINGS_JSON_DEPTH: usize = 4` (nesting-depth ceiling enclosing the flat top-level settings object and its single nested `argon2id_override` object with headroom while blocking stack-exhausting nesting).
//!   - `MAX_SETTINGS_JSON_KEY_COUNT: usize = 32` (total visited JSON object-key ceiling enclosing all `15` top-level keys plus `3` nested `argon2id_override` keys).
//! - `Argon2id` `v0x13` presets and hard admission bounds (`IW-05`, `XA-01`, `NF-M13`):
//!   - `ARGON2ID_VERSION_TAG: u32 = 0x13`, `ARGON2ID_SALT_BYTE_LENGTH: usize = 32`, `ARGON2ID_OUTPUT_BYTE_LENGTH: usize = 32`.
//!   - Hard bounds mitigating resource-exhaustion and `RUSTSEC-2026-0613`/`RUSTSEC-2026-0618` (`CVE-2026-115837`) parameter abuse: `MIN_ARGON2ID_MEMORY_KIB: u32 = 19_456` (`19 MiB`), `MAX_ARGON2ID_MEMORY_KIB: u32 = 262_144` (`256 MiB`), `MIN_ARGON2ID_TIME_COST: u32 = 2`, `MAX_ARGON2ID_TIME_COST: u32 = 16`, `MIN_ARGON2ID_LANES: u32 = 1`, `MAX_ARGON2ID_LANES: u32 = 8`, `ARGON2ID_MIN_MEMORY_PER_LANE_KIB: u32 = 8` (`m >= 8 * p` checked via `u32::checked_mul`), `MIN_ARGON2ID_MEMORY_TIME_PRODUCT_KIB: u64 = 38_912`, and `MAX_ARGON2ID_MEMORY_TIME_PRODUCT_KIB: u64 = 1_048_576` (`38_912 <= m * t <= 1_048_576` checked via `u64::checked_mul`).
//!   - Named preset triples (each satisfying every hard bound): `STANDARD_64MIB_MEMORY_KIB = 65_536`, `STANDARD_64MIB_TIME_COST = 3`, `STANDARD_64MIB_LANES = 4` (`m * t = 196_608`); `LOW_RAM_19MIB_MEMORY_KIB = 19_456`, `LOW_RAM_19MIB_TIME_COST = 4`, `LOW_RAM_19MIB_LANES = 1` (`m * t = 77_824`); and `HIGH_ASSURANCE_256MIB_MEMORY_KIB = 262_144`, `HIGH_ASSURANCE_256MIB_TIME_COST = 3`, `HIGH_ASSURANCE_256MIB_LANES = 4` (`m * t = 786_432`).
//! - Quorum freshness (`XA-06`) and `EC-04` revocation-view bounds and defaults:
//!   - `MIN_TAU_SOFT_FRESHNESS_SECONDS: u32 = 1`, `MAX_TAU_SOFT_FRESHNESS_SECONDS: u32 = MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS` (`86_400` from [`protocol_products::compatibility_suite`]), and `DEFAULT_TAU_SOFT_FRESHNESS_SECONDS: u32 = 300` (five-minute default freshness window for `clock-port` `chain-port/quorum_view` pre-flight).
//!   - `MIN_QUORUM_ENDPOINT_COUNT: u16 = 3`, `MAX_QUORUM_ENDPOINT_COUNT: u16 = 15`, `DEFAULT_QUORUM_ENDPOINT_COUNT: u16 = 3`, `MIN_QUORUM_AGREEMENT_THRESHOLD: u16 = 2`, and `DEFAULT_QUORUM_AGREEMENT_THRESHOLD: u16 = 2` (enforcing `>= 3` configured endpoints, `threshold >= 2`, `threshold <= endpoint_count`, and strict majority `threshold * 2 > endpoint_count` via `u16::checked_mul`).
//!   - `MIN_REVOCATION_VIEW_AGE_SECONDS: u32 = 1` and `DEFAULT_MAX_REVOCATION_VIEW_AGE_SECONDS: u32 = 300` (upper ceiling reuses `MAX_REVOCATION_VIEW_AGE_SECONDS` = `86_400` from [`identity_stage_port::declaration`]; default minimum tier is `SettlementTierIdentifier::Soft` from [`protocol_products::deployment_identity`]).
//! - Overflow envelope chunking (`IW-05`), `IW-02` custody-upgrade version bounds, and `XA-03` lease TTL bounds:
//!   - `RECOVER_ROOT_INLINE_ENVELOPE_CAP: u16 = 256` (matching committed `ICustodyPort::invoke(RecoverRootFromHolderSeed)` inline capacity so `> 256` envelopes backfill via checkpointed `PersistEntitlementEnvelope` `4_u8` chunks without port churn).
//!   - `MIN_OVERFLOW_ENVELOPE_CHUNK_SIZE: u16 = 1`, `MAX_OVERFLOW_ENVELOPE_CHUNK_SIZE: u16 = 256`, `DEFAULT_OVERFLOW_ENVELOPE_CHUNK_SIZE: u16 = 64`, `MIN_OVERFLOW_ENVELOPE_CHUNKS: u16 = 1`, `MAX_OVERFLOW_ENVELOPE_CHUNKS: u16 = 64`, and `DEFAULT_MAX_OVERFLOW_ENVELOPE_CHUNKS: u16 = 16`.
//!   - `MAX_CUSTODY_ADAPTER_VERSION: u32 = 1_024`, `DEFAULT_MIN_CUSTODY_ADAPTER_VERSION: u32 = MIN_CUSTODY_ADAPTER_VERSION` (`1` from [`identity_stage_port::declaration`]), and `DEFAULT_MAX_TARGET_CUSTODY_ADAPTER_VERSION: u32 = 16` (bounding `IW-02`/`IW-04` `Compensable` `UpgradeCustodyInPlace` version windows while refusing zero versions).
//!   - `MIN_CHECKPOINT_LEASE_TTL_SECONDS: u32 = 5`, `MAX_CHECKPOINT_LEASE_TTL_SECONDS: u32 = 3_600`, and `DEFAULT_CHECKPOINT_LEASE_TTL_SECONDS: u32 = 60` (bounding lease-fenced `idempotency-store-port` execution TTLs for `ExecutionStageIdempotencyKey` and `FencingToken` from [`boundary_wrappers::idempotency_primitives`] across `IW-01`–`IW-07`, `LC-13`, and `X33`; default submission mode is `IdentitySubmissionMode::PaymasterSponsored` from [`identity_stage_port::declaration`]).
//!
//! Architectural surface — closed identifiers, validated settings objects, and configuration-refusal error:
//! - Closed boundary-admitted identifier enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str`, and boundary text admission `try_from_name(name: &str) -> Result<Self, IdentityStageSettingsError>` (delegated by `TryFrom<&str>`):
//!   - `IdentityStageSettingsDomain` (`Domain`, `SchemaVersion`, `Argon2idPreset`, `CustodyUpgradePolicy`, `SettingsField`, `Argon2idField`; spellings `"domain"`, `"schema_version"`, `"argon2id_preset"`, `"custody_upgrade_policy"`, `"settings_field"`, `"argon2id_field"`) typing unknown-spelling refusals without carrying closed-set names as text.
//!   - `IdentityStageSettingsSchemaVersion` (`V1`, spelling `"v1"`, `ALL = [Self::V1]`) admitting every declared additive configuration document schema version and refusing unrecognized versions fail-closed.
//!   - `Argon2idPresetIdentifier` (`Standard64MiB`, `LowRam19MiB`, `HighAssurance256MiB`; spellings `"standard_64mib"`, `"low_ram_19mib"`, `"high_assurance_256mib"`), exposing `const fn parameter_set(self) -> Argon2idParameterSet`.
//!   - `CustodyUpgradeVersionPolicy` (`StrictNextVersion`, `AnyStrictlyAdvancing`; spellings `"strict_next_version"`, `"any_strictly_advancing"`) governing whether `UpgradeCustodyInPlace` requires `target_version == previous_version + 1` or admits any strictly advancing target within `[min_custody_adapter_version, max_target_custody_adapter_version]`.
//!   - `IdentityStageSettingsField` (`SchemaVersion`, `Argon2idPreset`, `Argon2idOverride`, `TauSoftFreshnessSeconds`, `QuorumEndpointCount`, `QuorumAgreementThreshold`, `OverflowEnvelopeChunkSize`, `MaxOverflowEnvelopeChunks`, `MaxRevocationViewAgeSeconds`, `MinimumRevocationTier`, `CustodyUpgradePolicy`, `MinCustodyAdapterVersion`, `MaxTargetCustodyAdapterVersion`, `DefaultCheckpointLeaseTtlSeconds`, `DefaultSubmissionMode`; exact snake-case JSON key spellings) and `Argon2idOverrideField` (`MemoryKib`, `TimeCost`, `Lanes`; spellings `"memory_kib"`, `"time_cost"`, `"lanes"`) typing missing-field, type-mismatch, and integer-range refusals.
//! - Validated `Argon2idParameterSet` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private `memory_kib: u32`, `time_cost: u32`, `lanes: u32`):
//!   - Constructed via `Argon2idParameterSet::from_preset(preset: Argon2idPresetIdentifier) -> Self` (`const fn`) or `Argon2idParameterSet::try_new(params: Argon2idParameterSetConstructorParams) -> Argon2idParameterSetReturn` (`Result<Argon2idParameterSet, IdentityStageSettingsError>` over `Argon2idParameterSetConstructorParams { pub memory_kib: u32, pub time_cost: u32, pub lanes: u32 }`).
//!   - Exposes `const fn memory_kib(self) -> u32`, `const fn time_cost(self) -> u32`, `const fn lanes(self) -> u32`, and `const fn memory_time_product_kib(self) -> u64`.
//! - Validated `IdentityStageSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private fields; zero production `Default` so defaults are always requested explicitly):
//!   - Named constructors and untrusted JSON admission entrypoints:
//!     - `IdentityStageSettings::defaults() -> Self` returning the canonical validated default settings (`V1`, `Standard64MiB` / `(65_536, 3, 4)`, `tau_soft = 300`, `quorum = 2-of-3`, `overflow_chunk_size = 64`, `max_overflow_chunks = 16`, `max_revocation_view_age_seconds = 300`, `minimum_revocation_tier = Soft`, `StrictNextVersion`, `min_custody_adapter_version = 1`, `max_target_custody_adapter_version = 16`, `default_checkpoint_lease_ttl_seconds = 60`, `default_submission_mode = PaymasterSponsored`).
//!     - `IdentityStageSettings::try_new(params: IdentityStageSettingsConstructorParams) -> IdentityStageSettingsReturn` (`Result<IdentityStageSettings, IdentityStageSettingsError>`) admitting pre-typed parameters and enforcing every cross-field bound.
//!     - `IdentityStageSettings::admit_json_bytes(raw_json: &[u8]) -> IdentityStageSettingsReturn` enforcing `raw_json.len() <= MAX_SETTINGS_JSON_BYTES`, UTF-8 validity, pre-parse nesting depth `<= MAX_SETTINGS_JSON_DEPTH`, and duplicate-key refusal ahead of `serde_json::from_slice`, then delegating to `admit_json_value`.
//!     - `IdentityStageSettings::admit_json_value(document: &serde_json::Value) -> IdentityStageSettingsReturn` narrowing an untrusted `serde_json::Value` object under depth `<= MAX_SETTINGS_JSON_DEPTH`, key count `<= MAX_SETTINGS_JSON_KEY_COUNT`, mandatory `"schema_version": "v1"`, strict unknown-field refusal, optional defaults for every non-version field, and delegation to `try_new`.
//!   - Read-only `const fn` accessors: `schema_version`, `member_identifier` (always returning `IdentityStageIdentifier::AccountLifecycle` from [`identity_stage_port::declaration`]), `argon2id_preset`, `argon2id_params`, `tau_soft_freshness_seconds`, `quorum_endpoint_count`, `quorum_agreement_threshold`, `overflow_envelope_chunk_size`, `max_overflow_envelope_chunks`, `max_revocation_view_age_seconds`, `minimum_revocation_tier`, `custody_upgrade_policy`, `min_custody_adapter_version`, `max_target_custody_adapter_version`, `default_checkpoint_lease_ttl_seconds`, and `default_submission_mode`.
//!   - Policy evaluation helpers (used by downstream `recovery_bundle`, `restore_fsm`, and `concrete` folders without duplicating bounds logic):
//!     - `validate_argon2id_intake(&self, params: Argon2idParameterSetConstructorParams) -> Argon2idParameterSetReturn` validating untrusted `.ctrecovery.json` `Argon2id` parameters against the hard `XA-01` bounds.
//!     - `validate_custody_upgrade_versions(&self, params: CustodyUpgradeVersionCheckParams) -> CustodyUpgradeVersionCheckReturn` (`Result<(), IdentityStageSettingsError>` over `CustodyUpgradeVersionCheckParams { pub previous_version: u32, pub target_version: u32 }`) enforcing `IW-02` version progression under `custody_upgrade_policy`, `min_custody_adapter_version`, and `max_target_custody_adapter_version`.
//!     - `plan_overflow_envelope_chunks(&self, total_envelopes: usize) -> OverflowEnvelopeChunkPlanReturn` (`Result<OverflowEnvelopeChunkPlan, IdentityStageSettingsError>` returning `OverflowEnvelopeChunkPlan { pub inline_count: u16, pub overflow_count: usize, pub chunk_size: u16, pub chunk_count: u16 }`) partitioning `total_envelopes` into `<= RECOVER_ROOT_INLINE_ENVELOPE_CAP` (`256`) inline entries plus bounded checkpointed `PersistEntitlementEnvelope` overflow chunks using checked arithmetic (`checked_sub`, `checked_mul`, `div_ceil`).
//! - Secret-free, uniquely owned, thread-safe configuration refusal `IdentityStageSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw untrusted payload bytes echoed in diagnostics):
//!   - Pre-parse and JSON framing variants: `JsonBytesExceedMaximum { actual_bytes: usize, max_bytes: usize }`, `InvalidUtf8Json`, `JsonDepthExceedsMaximum { max_depth: usize }`, `JsonKeyCountExceedsMaximum { actual_keys: usize, max_keys: usize }`, `DuplicateJsonKey { key: String }`, `MalformedJsonSyntax`, `ExpectedJsonObject`, `MissingRequiredField { field: IdentityStageSettingsField }`, `MissingRequiredArgon2idField { field: Argon2idOverrideField }`, `UnknownTopLevelField { field_name: String }`, `UnknownArgon2idField { field_name: String }`, `InvalidFieldType { field: IdentityStageSettingsField }`, `InvalidArgon2idFieldType { field: Argon2idOverrideField }`, `IntegerOutOfRange { field: IdentityStageSettingsField }`, and `Argon2idIntegerOutOfRange { field: Argon2idOverrideField }`.
//!   - Identifier and schema-version admission variants: `UnknownIdentifierName { domain: IdentityStageSettingsDomain, unrecognized_name: String }`, `UnsupportedSchemaVersion { version_text: String }`, `InvalidMinimumRevocationTier { unrecognized_name: String }`, and `InvalidDefaultSubmissionMode { unrecognized_name: String }`.
//!   - `Argon2id` bound variants: `Argon2idMemoryOutOfBounds { memory_kib: u32, min_kib: u32, max_kib: u32 }`, `Argon2idTimeCostOutOfBounds { time_cost: u32, min_time: u32, max_time: u32 }`, `Argon2idLanesOutOfBounds { lanes: u32, min_lanes: u32, max_lanes: u32 }`, `Argon2idMemoryBelowLaneMinimum { memory_kib: u32, lanes: u32, min_required_kib: u32 }`, and `Argon2idMemoryTimeProductOutOfBounds { product_kib: u64, min_product_kib: u64, max_product_kib: u64 }`.
//!   - Quorum and overflow bound variants: `TauSoftFreshnessOutOfBounds { seconds: u32, min_seconds: u32, max_seconds: u32 }`, `QuorumEndpointCountOutOfBounds { count: u16, min_count: u16, max_count: u16 }`, `QuorumAgreementThresholdInvalid { threshold: u16, endpoint_count: u16 }`, `OverflowChunkSizeOutOfBounds { chunk_size: u16, min_size: u16, max_size: u16 }`, `MaxOverflowChunksOutOfBounds { requested_chunks: u16, min_chunks: u16, max_chunks: u16 }`, and `OverflowEnvelopeCountExceedsCapacity { overflow_count: usize, max_overflow_capacity: usize }`.
//!   - Revocation, lease, and custody-upgrade bound variants: `RevocationViewAgeOutOfBounds { seconds: u32, min_seconds: u32, max_seconds: u32 }`, `CheckpointLeaseTtlOutOfBounds { seconds: u32, min_seconds: u32, max_seconds: u32 }`, `CustodyAdapterVersionBoundsInvalid { min_version: u32, max_target_version: u32, floor_version: u32, ceiling_version: u32 }`, and `CustodyUpgradeVersionRefused { policy: CustodyUpgradeVersionPolicy, previous_version: u32, target_version: u32, min_version: u32, max_target_version: u32 }`.
//!
//! Test-support, `proptest`, and fuzzing contract:
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `Argon2idParameterSetConstructorParams`, `Argon2idParameterSet`, `IdentityStageSettingsConstructorParams`, `IdentityStageSettings`, `CustodyUpgradeVersionCheckParams`, `OverflowEnvelopeChunkPlan`, and `SettingsRegressionCase`.
//!   - Multi-sample seeded `proptest` valid generator `arb_valid_identity_stage_settings_json` (returning `ValidIdentityStageSettingsJsonStrategy` `BoxedStrategy` alias): covers all three `Argon2idPresetIdentifier` variants, exact boundary extremes across `m`, `t`, `p`, `m >= 8 * p`, `m * t`, `τ_soft`, quorum `3..=15` with strict-majority thresholds, chunk sizes `1..=256`, `EC-04` age `1..=86_400`, both `CustodyUpgradeVersionPolicy` modes, and all `IdentitySubmissionMode` variants.
//!   - Shrinking malformed-input `proptest` generator `arb_malformed_identity_stage_settings_json` (returning `MalformedIdentityStageSettingsJsonStrategy` `BoxedStrategy` alias): composes oversized buffers `> MAX_SETTINGS_JSON_BYTES`, invalid UTF-8 sequences, deep JSON nesting `> 4`, duplicate keys, unknown top-level and nested keys, unsupported schema versions, out-of-bounds `Argon2id` parameters including `m < 8 * p` and `m * t > 1_048_576`, non-majority quorum thresholds, and invalid custody-upgrade version ranges.
//!   - Persisted regression fixture struct `SettingsRegressionCase` replayed deterministically by unit tests (`FileFailurePersistence::SourceParallel("proptest-regressions")`).
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/concrete-identity-stage/fuzz` exercises `IdentityStageSettings::admit_json_bytes`, `IdentityStageSettings::admit_json_value`, and every closed identifier `try_from_name` admission over untrusted input bytes, seeded from `arb_malformed_identity_stage_settings_json` with a `65_536`-byte maximum input length (strictly above `MAX_SETTINGS_JSON_BYTES` so pre-parse truncation/refusal paths are fuzzed) and bounded run count/duration, persisting reduced failing inputs as `SettingsRegressionCase` fixtures replayed by the folder's unit tests (`XA-01`).
//!
//! Branches (canonical `Ord` and `ALL` ordering across all closed identifier enums):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `IdentityStageSettingsDomain`, `IdentityStageSettingsSchemaVersion`, `Argon2idPresetIdentifier`, `CustodyUpgradeVersionPolicy`, `IdentityStageSettingsField`, and `Argon2idOverrideField` is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every closed-set variant in strictly ascending `ALL` order with zero hand-written `Ord` implementations.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//!
//! Branches (`name`, `try_from_name`, and `TryFrom<&str>` across all closed identifier enums):
//! - `BRANCH-SETTINGS-IDENTIFIER-SPELLING`: Condition: any closed variant of `IdentityStageSettingsDomain`, `IdentityStageSettingsSchemaVersion`, `Argon2idPresetIdentifier`, `CustodyUpgradeVersionPolicy`, `IdentityStageSettingsField`, or `Argon2idOverrideField` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//! - `BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN`: Condition: boundary `name` equals the declared spelling of one variant in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison locates the unique owning variant.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(IdentityStageSettingsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })` (or `Err(IdentityStageSettingsError::UnsupportedSchemaVersion { version_text: name.to_owned() })` on `IdentityStageSettingsSchemaVersion::try_from_name`).
//!
//! Branches (`Argon2idPresetIdentifier::parameter_set`):
//! - `BRANCH-ARGON2ID-PRESET-PARAMETERS`: Condition: `self` is `Standard64MiB`, `LowRam19MiB`, or `HighAssurance256MiB`.
//!   Decision: exhaustive `match` maps `Standard64MiB` to `(65_536, 3, 4)`, `LowRam19MiB` to `(19_456, 4, 1)`, and `HighAssurance256MiB` to `(262_144, 3, 4)`.
//!   Dependency: none.
//!   Outcome: returns the validated `Argon2idParameterSet`.
//!
//! Branches (`Argon2idParameterSet::try_new`, `Argon2idParameterSet::from_preset`, and accessors):
//! - `BRANCH-ARGON2ID-LANES-OUT-OF-BOUNDS`: Condition: `params.lanes < MIN_ARGON2ID_LANES` (`1`) or `params.lanes > MAX_ARGON2ID_LANES` (`8`).
//!   Decision: refuses lane count outside `1..=8` ahead of per-lane memory validation.
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageSettingsError::Argon2idLanesOutOfBounds { lanes: params.lanes, min_lanes: MIN_ARGON2ID_LANES, max_lanes: MAX_ARGON2ID_LANES })`.
//! - `BRANCH-ARGON2ID-MEMORY-BELOW-LANE-MINIMUM`: Condition: `params.lanes` lies within `1..=8` and `params.memory_kib < min_required_kib` where `min_required_kib = params.lanes.checked_mul(ARGON2ID_MIN_MEMORY_PER_LANE_KIB)`.
//!   Decision: enforces RFC 9106 / `argon2` `m >= 8 * p` invariant using checked multiplication ahead of the `19 MiB` policy floor so lane-minimum violations remain distinctly testable.
//!   Dependency: `u32::checked_mul`.
//!   Outcome: returns `Err(IdentityStageSettingsError::Argon2idMemoryBelowLaneMinimum { memory_kib: params.memory_kib, lanes: params.lanes, min_required_kib })`.
//! - `BRANCH-ARGON2ID-MEMORY-OUT-OF-BOUNDS`: Condition: `params.lanes` lies within `1..=8`, `params.memory_kib >= min_required_kib`, and `params.memory_kib < MIN_ARGON2ID_MEMORY_KIB` (`19_456`) or `params.memory_kib > MAX_ARGON2ID_MEMORY_KIB` (`262_144`).
//!   Decision: refuses memory cost outside the `19 MiB..=256 MiB` `XA-01` ceiling ahead of product computation.
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageSettingsError::Argon2idMemoryOutOfBounds { memory_kib: params.memory_kib, min_kib: MIN_ARGON2ID_MEMORY_KIB, max_kib: MAX_ARGON2ID_MEMORY_KIB })`.
//! - `BRANCH-ARGON2ID-TIME-OUT-OF-BOUNDS`: Condition: `lanes` and `memory_kib` bounds hold and `params.time_cost < MIN_ARGON2ID_TIME_COST` (`2`) or `params.time_cost > MAX_ARGON2ID_TIME_COST` (`16`).
//!   Decision: refuses iteration count outside `2..=16`.
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageSettingsError::Argon2idTimeCostOutOfBounds { time_cost: params.time_cost, min_time: MIN_ARGON2ID_TIME_COST, max_time: MAX_ARGON2ID_TIME_COST })`.
//! - `BRANCH-ARGON2ID-PRODUCT-OUT-OF-BOUNDS`: Condition: `lanes`, lane-minimum, `memory_kib`, and `time_cost` bounds hold and `product_kib = u64::from(params.memory_kib).checked_mul(u64::from(params.time_cost))` lies outside `MIN_ARGON2ID_MEMORY_TIME_PRODUCT_KIB..=MAX_ARGON2ID_MEMORY_TIME_PRODUCT_KIB` (`38_912..=1_048_576`).
//!   Decision: enforces work-factor floor and DoS ceiling `38_912 <= m * t <= 1_048_576` using checked `u64` multiplication.
//!   Dependency: `u64::checked_mul`.
//!   Outcome: returns `Err(IdentityStageSettingsError::Argon2idMemoryTimeProductOutOfBounds { product_kib, min_product_kib: MIN_ARGON2ID_MEMORY_TIME_PRODUCT_KIB, max_product_kib: MAX_ARGON2ID_MEMORY_TIME_PRODUCT_KIB })`.
//! - `BRANCH-ARGON2ID-VALID-AND-ACCESSORS`: Condition: all five `Argon2id` bounds hold (or `from_preset` is called), and `memory_kib`, `time_cost`, `lanes`, or `memory_time_product_kib` is queried.
//!   Decision: seals `(memory_kib, time_cost, lanes)` into private fields and returns exact copied values (`memory_time_product_kib` computed in `u64` without overflow because `262_144 * 16 <= u64::MAX`).
//!   Dependency: `Argon2idPresetIdentifier::parameter_set` on `from_preset`.
//!   Outcome: returns `Ok(Argon2idParameterSet)` and exact accessor values.
//!
//! Branches (`IdentityStageSettings::defaults` and read-only accessors):
//! - `BRANCH-SETTINGS-DEFAULTS-AND-ACCESSORS`: Condition: `IdentityStageSettings::defaults()` is invoked or any `const fn` accessor (`schema_version`, `member_identifier`, `argon2id_preset`, `argon2id_params`, `tau_soft_freshness_seconds`, `quorum_endpoint_count`, `quorum_agreement_threshold`, `overflow_envelope_chunk_size`, `max_overflow_envelope_chunks`, `max_revocation_view_age_seconds`, `minimum_revocation_tier`, `custody_upgrade_policy`, `min_custody_adapter_version`, `max_target_custody_adapter_version`, `default_checkpoint_lease_ttl_seconds`, `default_submission_mode`) is queried on a validated `IdentityStageSettings`.
//!   Decision: `defaults()` constructs the canonical validated default configuration directly from declared constants and `Argon2idPresetIdentifier::Standard64MiB.parameter_set()`; each accessor reads its private field (or returns `IdentityStageIdentifier::AccountLifecycle`).
//!   Dependency: `Argon2idPresetIdentifier::parameter_set`.
//!   Outcome: returns the validated `IdentityStageSettings` or exact field value.
//!
//! Branches (`IdentityStageSettings::try_new`):
//! - `BRANCH-SETTINGS-TAU-SOFT-OUT-OF-BOUNDS`: Condition: `params.tau_soft_freshness_seconds < MIN_TAU_SOFT_FRESHNESS_SECONDS` (`1`) or `params.tau_soft_freshness_seconds > MAX_TAU_SOFT_FRESHNESS_SECONDS` (`86_400`).
//!   Decision: refuses zero or over-day `XA-06` quorum freshness window.
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageSettingsError::TauSoftFreshnessOutOfBounds { seconds: params.tau_soft_freshness_seconds, min_seconds: MIN_TAU_SOFT_FRESHNESS_SECONDS, max_seconds: MAX_TAU_SOFT_FRESHNESS_SECONDS })`.
//! - `BRANCH-SETTINGS-QUORUM-ENDPOINTS-OUT-OF-BOUNDS`: Condition: `tau_soft_freshness_seconds` is valid and `params.quorum_endpoint_count < MIN_QUORUM_ENDPOINT_COUNT` (`3`) or `params.quorum_endpoint_count > MAX_QUORUM_ENDPOINT_COUNT` (`15`).
//!   Decision: refuses configured `XA-06` quorum size below `3` or above `15`.
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageSettingsError::QuorumEndpointCountOutOfBounds { count: params.quorum_endpoint_count, min_count: MIN_QUORUM_ENDPOINT_COUNT, max_count: MAX_QUORUM_ENDPOINT_COUNT })`.
//! - `BRANCH-SETTINGS-QUORUM-THRESHOLD-INVALID`: Condition: `quorum_endpoint_count` is valid and `params.quorum_agreement_threshold < MIN_QUORUM_AGREEMENT_THRESHOLD` (`2`), `params.quorum_agreement_threshold > params.quorum_endpoint_count`, or `params.quorum_agreement_threshold.checked_mul(2) <= Some(params.quorum_endpoint_count)`.
//!   Decision: enforces strict-majority `>= 2` quorum agreement using checked multiplication so split-brain quorums are unrepresentable (`XA-06`).
//!   Dependency: `u16::checked_mul`.
//!   Outcome: returns `Err(IdentityStageSettingsError::QuorumAgreementThresholdInvalid { threshold: params.quorum_agreement_threshold, endpoint_count: params.quorum_endpoint_count })`.
//! - `BRANCH-SETTINGS-OVERFLOW-CHUNK-SIZE-OUT-OF-BOUNDS`: Condition: prior checks pass and `params.overflow_envelope_chunk_size < MIN_OVERFLOW_ENVELOPE_CHUNK_SIZE` (`1`) or `params.overflow_envelope_chunk_size > MAX_OVERFLOW_ENVELOPE_CHUNK_SIZE` (`256`).
//!   Decision: refuses zero or oversized `PersistEntitlementEnvelope` overflow batch size (`IW-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageSettingsError::OverflowChunkSizeOutOfBounds { chunk_size: params.overflow_envelope_chunk_size, min_size: MIN_OVERFLOW_ENVELOPE_CHUNK_SIZE, max_size: MAX_OVERFLOW_ENVELOPE_CHUNK_SIZE })`.
//! - `BRANCH-SETTINGS-MAX-OVERFLOW-CHUNKS-OUT-OF-BOUNDS`: Condition: prior checks pass and `params.max_overflow_envelope_chunks < MIN_OVERFLOW_ENVELOPE_CHUNKS` (`1`) or `params.max_overflow_envelope_chunks > MAX_OVERFLOW_ENVELOPE_CHUNKS` (`64`).
//!   Decision: refuses zero or unbounded overflow chunk count ceiling (`IW-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageSettingsError::MaxOverflowChunksOutOfBounds { requested_chunks: params.max_overflow_envelope_chunks, min_chunks: MIN_OVERFLOW_ENVELOPE_CHUNKS, max_chunks: MAX_OVERFLOW_ENVELOPE_CHUNKS })`.
//! - `BRANCH-SETTINGS-REVOCATION-AGE-OUT-OF-BOUNDS`: Condition: prior checks pass and `params.max_revocation_view_age_seconds < MIN_REVOCATION_VIEW_AGE_SECONDS` (`1`) or `params.max_revocation_view_age_seconds > MAX_REVOCATION_VIEW_AGE_SECONDS` (`86_400`).
//!   Decision: refuses zero or unbounded `EC-04` revocation-view age ceiling.
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageSettingsError::RevocationViewAgeOutOfBounds { seconds: params.max_revocation_view_age_seconds, min_seconds: MIN_REVOCATION_VIEW_AGE_SECONDS, max_seconds: MAX_REVOCATION_VIEW_AGE_SECONDS })`.
//! - `BRANCH-SETTINGS-LEASE-TTL-OUT-OF-BOUNDS`: Condition: prior checks pass and `params.default_checkpoint_lease_ttl_seconds < MIN_CHECKPOINT_LEASE_TTL_SECONDS` (`5`) or `params.default_checkpoint_lease_ttl_seconds > MAX_CHECKPOINT_LEASE_TTL_SECONDS` (`3_600`).
//!   Decision: refuses sub-minimum or over-hour checkpoint lease TTL (`XA-03`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageSettingsError::CheckpointLeaseTtlOutOfBounds { seconds: params.default_checkpoint_lease_ttl_seconds, min_seconds: MIN_CHECKPOINT_LEASE_TTL_SECONDS, max_seconds: MAX_CHECKPOINT_LEASE_TTL_SECONDS })`.
//! - `BRANCH-SETTINGS-CUSTODY-VERSION-BOUNDS-INVALID`: Condition: prior checks pass and `params.min_custody_adapter_version < MIN_CUSTODY_ADAPTER_VERSION` (`1`), `params.max_target_custody_adapter_version > MAX_CUSTODY_ADAPTER_VERSION` (`1_024`), or `params.max_target_custody_adapter_version <= params.min_custody_adapter_version`.
//!   Decision: refuses zero, over-ceiling, or non-advancing `IW-02` custody-upgrade version windows.
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageSettingsError::CustodyAdapterVersionBoundsInvalid { min_version: params.min_custody_adapter_version, max_target_version: params.max_target_custody_adapter_version, floor_version: MIN_CUSTODY_ADAPTER_VERSION, ceiling_version: MAX_CUSTODY_ADAPTER_VERSION })`.
//! - `BRANCH-SETTINGS-TRY-NEW-VALID`: Condition: all operational bounds and `Argon2idParameterSet` invariants hold.
//!   Decision: seals all validated fields into private `IdentityStageSettings` storage.
//!   Dependency: none.
//!   Outcome: returns `Ok(IdentityStageSettings)`.
//!
//! Branches (`IdentityStageSettings::admit_json_bytes`):
//! - `BRANCH-JSON-BYTES-EXCEED-MAXIMUM`: Condition: `raw_json.len() > MAX_SETTINGS_JSON_BYTES` (`16_384`).
//!   Decision: enforces pre-parse byte ceiling before UTF-8 decoding or `serde_json` allocation (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageSettingsError::JsonBytesExceedMaximum { actual_bytes: raw_json.len(), max_bytes: MAX_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-JSON-BYTES-INVALID-UTF8`: Condition: `raw_json.len() <= MAX_SETTINGS_JSON_BYTES` and `std::str::from_utf8(raw_json)` fails.
//!   Decision: rejects non-UTF-8 configuration bytes ahead of scanning or parsing.
//!   Dependency: `std::str::from_utf8`.
//!   Outcome: returns `Err(IdentityStageSettingsError::InvalidUtf8Json)`.
//! - `BRANCH-JSON-BYTES-DEPTH-EXCEEDED`: Condition: bounded UTF-8 pre-scan detects JSON container nesting depth exceeding `MAX_SETTINGS_JSON_DEPTH` (`4`).
//!   Decision: refuses deeply nested JSON before `serde_json::from_slice` recurses (`XA-01`).
//!   Dependency: bounded JSON lexical pre-scanner.
//!   Outcome: returns `Err(IdentityStageSettingsError::JsonDepthExceedsMaximum { max_depth: MAX_SETTINGS_JSON_DEPTH })`.
//! - `BRANCH-JSON-BYTES-DUPLICATE-KEY`: Condition: bounded UTF-8 pre-scan detects two identical object keys within the same JSON object scope (top-level or `argon2id_override`).
//!   Decision: refuses ambiguous duplicate JSON keys fail-closed instead of letting `serde_json::Value` silently keep last-write-wins (`XA-01`).
//!   Dependency: bounded JSON lexical pre-scanner.
//!   Outcome: returns `Err(IdentityStageSettingsError::DuplicateJsonKey { key })`.
//! - `BRANCH-JSON-BYTES-MALFORMED-SYNTAX`: Condition: pre-scan passes and `serde_json::from_slice::<serde_json::Value>(raw_json)` returns `Err(_)`.
//!   Decision: maps syntax errors to secret-free `MalformedJsonSyntax` without echoing raw bytes.
//!   Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(IdentityStageSettingsError::MalformedJsonSyntax)`.
//! - `BRANCH-JSON-BYTES-DELEGATE-VALUE`: Condition: pre-scan and `serde_json::from_slice` produce a `serde_json::Value`.
//!   Decision: delegates structural, schema-version, field-type, identifier, and bound validation to `IdentityStageSettings::admit_json_value`.
//!   Dependency: `IdentityStageSettings::admit_json_value`.
//!   Outcome: returns the `IdentityStageSettingsReturn` produced by `admit_json_value`.
//!
//! Branches (`IdentityStageSettings::admit_json_value`):
//! - `BRANCH-JSON-VALUE-NOT-OBJECT`: Condition: `document` is not `serde_json::Value::Object`.
//!   Decision: refuses non-object JSON roots fail-closed.
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageSettingsError::ExpectedJsonObject)`.
//! - `BRANCH-JSON-VALUE-DEPTH-OR-KEYS-EXCEEDED`: Condition: structural walk over `document` observes nesting depth `> MAX_SETTINGS_JSON_DEPTH` (`4`) or total visited object keys `> MAX_SETTINGS_JSON_KEY_COUNT` (`32`).
//!   Decision: enforces pre-decode depth and key-count bounds on pre-parsed `serde_json::Value` inputs (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageSettingsError::JsonDepthExceedsMaximum { max_depth: MAX_SETTINGS_JSON_DEPTH })` or `Err(IdentityStageSettingsError::JsonKeyCountExceedsMaximum { actual_keys, max_keys: MAX_SETTINGS_JSON_KEY_COUNT })`.
//! - `BRANCH-JSON-VALUE-UNKNOWN-FIELD`: Condition: top-level object contains any key failing `IdentityStageSettingsField::try_from_name`, or `argon2id_override` object contains any key failing `Argon2idOverrideField::try_from_name`.
//!   Decision: refuses unknown configuration keys fail-closed (`XA-01`).
//!   Dependency: `IdentityStageSettingsField::try_from_name` and `Argon2idOverrideField::try_from_name`.
//!   Outcome: returns `Err(IdentityStageSettingsError::UnknownTopLevelField { field_name })` or `Err(IdentityStageSettingsError::UnknownArgon2idField { field_name })`.
//! - `BRANCH-JSON-VALUE-MISSING-OR-INVALID-SCHEMA-VERSION`: Condition: `"schema_version"` is absent, is not a JSON string, or fails `IdentityStageSettingsSchemaVersion::try_from_name`.
//!   Decision: requires an explicit admitted configuration schema version (`"v1"`) on every document.
//!   Dependency: `IdentityStageSettingsSchemaVersion::try_from_name`.
//!   Outcome: returns `Err(IdentityStageSettingsError::MissingRequiredField { field: IdentityStageSettingsField::SchemaVersion })`, `Err(IdentityStageSettingsError::InvalidFieldType { field: IdentityStageSettingsField::SchemaVersion })`, or `Err(IdentityStageSettingsError::UnsupportedSchemaVersion { version_text })`.
//! - `BRANCH-JSON-VALUE-INVALID-FIELD-TYPE-OR-RANGE`: Condition: any present optional top-level field or `argon2id_override` field has the wrong JSON type (e.g. float, negative integer, bool, null, or array where an unsigned integer, string, or object is required) or overflows its target unsigned integer type (`u16` or `u32`).
//!   Decision: refuses wrong JSON types and integer truncation without lossy `as` conversions.
//!   Dependency: `u16::try_from` and `u32::try_from`.
//!   Outcome: returns `Err(IdentityStageSettingsError::InvalidFieldType { field })`, `Err(IdentityStageSettingsError::InvalidArgon2idFieldType { field })`, `Err(IdentityStageSettingsError::IntegerOutOfRange { field })`, or `Err(IdentityStageSettingsError::Argon2idIntegerOutOfRange { field })`.
//! - `BRANCH-JSON-VALUE-INVALID-IDENTIFIER`: Condition: `"argon2id_preset"`, `"custody_upgrade_policy"`, `"minimum_revocation_tier"`, or `"default_submission_mode"` carries a string matching no declared variant spelling.
//!   Decision: admits boundary strings strictly through each closed identifier's `try_from_name` and refuses unknown spellings fail-closed.
//!   Dependency: `Argon2idPresetIdentifier::try_from_name`, `CustodyUpgradeVersionPolicy::try_from_name`, `SettlementTierIdentifier::try_from_name` from [`protocol_products::deployment_identity`], and `IdentitySubmissionMode::try_from_name` from [`identity_stage_port::declaration`].
//!   Outcome: returns `Err(IdentityStageSettingsError::UnknownIdentifierName { .. })`, `Err(IdentityStageSettingsError::InvalidMinimumRevocationTier { unrecognized_name })`, or `Err(IdentityStageSettingsError::InvalidDefaultSubmissionMode { unrecognized_name })`.
//! - `BRANCH-JSON-VALUE-ARGON2ID-OVERRIDE-REFUSED`: Condition: `"argon2id_override"` is present and omits any of `memory_kib`, `time_cost`, or `lanes`, or fails `Argon2idParameterSet::try_new`.
//!   Decision: requires all three parameters when overriding the preset and enforces all five hard `Argon2id` bounds.
//!   Dependency: `Argon2idParameterSet::try_new`.
//!   Outcome: returns `Err(IdentityStageSettingsError::MissingRequiredArgon2idField { field })` or the `Argon2id*` bound error from `Argon2idParameterSet::try_new`.
//! - `BRANCH-JSON-VALUE-ADMITTED`: Condition: all present keys are recognized, `"schema_version"` is `V1`, every present field narrows cleanly, omitted optional fields take their declared defaults (`argon2id_params` defaulting to `argon2id_preset.parameter_set()`), and `IdentityStageSettings::try_new` succeeds.
//!   Decision: delegates final cross-field validation and sealing to `IdentityStageSettings::try_new`.
//!   Dependency: `Argon2idPresetIdentifier::parameter_set` and `IdentityStageSettings::try_new`.
//!   Outcome: returns `Ok(IdentityStageSettings)`.
//!
//! Branches (`IdentityStageSettings::validate_argon2id_intake`):
//! - `BRANCH-VALIDATE-ARGON2ID-INTAKE`: Condition: untrusted `.ctrecovery.json` `Argon2id` parameters are presented for hard-bound admission.
//!   Decision: delegates directly to `Argon2idParameterSet::try_new(params)` so intake and configuration enforce identical `XA-01` bounds.
//!   Dependency: `Argon2idParameterSet::try_new`.
//!   Outcome: returns `Ok(Argon2idParameterSet)` or the exact `Argon2id*` refusal variant.
//!
//! Branches (`IdentityStageSettings::validate_custody_upgrade_versions`):
//! - `BRANCH-UPGRADE-VERSION-BELOW-MIN`: Condition: `params.previous_version < self.min_custody_adapter_version`.
//!   Decision: refuses custody upgrade starting below the configured `IW-02` minimum adapter version floor.
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageSettingsError::CustodyUpgradeVersionRefused { policy: self.custody_upgrade_policy, previous_version: params.previous_version, target_version: params.target_version, min_version: self.min_custody_adapter_version, max_target_version: self.max_target_custody_adapter_version })`.
//! - `BRANCH-UPGRADE-VERSION-NON-ADVANCING-OR-ABOVE-MAX`: Condition: `params.previous_version >= self.min_custody_adapter_version` and (`params.target_version <= params.previous_version` or `params.target_version > self.max_target_custody_adapter_version`).
//!   Decision: refuses non-advancing, downgrade, or over-ceiling `UpgradeCustodyInPlace` target versions (`IW-02`, `IW-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityStageSettingsError::CustodyUpgradeVersionRefused { .. })`.
//! - `BRANCH-UPGRADE-VERSION-STRICT-NEXT-VIOLATED`: Condition: `self.custody_upgrade_policy == CustodyUpgradeVersionPolicy::StrictNextVersion`, prior checks pass, and `params.previous_version.checked_add(1) != Some(params.target_version)`.
//!   Decision: enforces single-step sequential custody-adapter upgrade when `StrictNextVersion` is active (`IW-02`).
//!   Dependency: `u32::checked_add`.
//!   Outcome: returns `Err(IdentityStageSettingsError::CustodyUpgradeVersionRefused { .. })`.
//! - `BRANCH-UPGRADE-VERSION-ADMITTED`: Condition: `params.previous_version >= self.min_custody_adapter_version`, `params.target_version > params.previous_version`, `params.target_version <= self.max_target_custody_adapter_version`, and either `self.custody_upgrade_policy == CustodyUpgradeVersionPolicy::AnyStrictlyAdvancing` or `params.previous_version.checked_add(1) == Some(params.target_version)`.
//!   Decision: admits the custody-upgrade version transition.
//!   Dependency: `u32::checked_add` on `StrictNextVersion`.
//!   Outcome: returns `Ok(())`.
//!
//! Branches (`IdentityStageSettings::plan_overflow_envelope_chunks`):
//! - `BRANCH-OVERFLOW-PLAN-INLINE-ONLY`: Condition: `total_envelopes <= usize::from(RECOVER_ROOT_INLINE_ENVELOPE_CAP)` (`256`).
//!   Decision: fits all envelopes into the single `ICustodyPort::invoke(RecoverRootFromHolderSeed)` call with zero overflow chunks (`IW-05`).
//!   Dependency: `u16::try_from`.
//!   Outcome: returns `Ok(OverflowEnvelopeChunkPlan { inline_count, overflow_count: 0, chunk_size: self.overflow_envelope_chunk_size, chunk_count: 0 })`.
//! - `BRANCH-OVERFLOW-PLAN-EXCEEDS-CAPACITY`: Condition: `total_envelopes > usize::from(RECOVER_ROOT_INLINE_ENVELOPE_CAP)` and `overflow_count = total_envelopes - 256` exceeds `max_overflow_capacity = usize::from(self.max_overflow_envelope_chunks).checked_mul(usize::from(self.overflow_envelope_chunk_size))`.
//!   Decision: refuses overflow backfill exceeding the configured bounded chunk capacity (`IW-05`, `XA-01`).
//!   Dependency: `usize::checked_sub` and `usize::checked_mul`.
//!   Outcome: returns `Err(IdentityStageSettingsError::OverflowEnvelopeCountExceedsCapacity { overflow_count, max_overflow_capacity })`.
//! - `BRANCH-OVERFLOW-PLAN-CHUNKED`: Condition: `total_envelopes > usize::from(RECOVER_ROOT_INLINE_ENVELOPE_CAP)` and `overflow_count <= max_overflow_capacity`.
//!   Decision: assigns `inline_count = RECOVER_ROOT_INLINE_ENVELOPE_CAP` (`256`) and computes `chunk_count = u16::try_from(overflow_count.div_ceil(usize::from(self.overflow_envelope_chunk_size)))` for checkpointed `PersistEntitlementEnvelope` (`4_u8`) backfill (`IW-05`).
//!   Dependency: `usize::checked_sub`, `usize::div_ceil`, and `u16::try_from`.
//!   Outcome: returns `Ok(OverflowEnvelopeChunkPlan { inline_count: RECOVER_ROOT_INLINE_ENVELOPE_CAP, overflow_count, chunk_size: self.overflow_envelope_chunk_size, chunk_count })`.

mod error_fmt;
mod identifiers;
mod interface;
mod json_intake;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
mod settings_impl;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error;
#[cfg(test)]
mod test_json_and_proptest;
#[cfg(test)]
mod test_policy;

pub use self::interface::{
    ARGON2ID_MIN_MEMORY_PER_LANE_KIB, ARGON2ID_OUTPUT_BYTE_LENGTH, ARGON2ID_SALT_BYTE_LENGTH,
    ARGON2ID_VERSION_TAG, Argon2idOverrideField, Argon2idOverrideFieldAdmissionReturn,
    Argon2idParameterSet, Argon2idParameterSetConstructorParams, Argon2idParameterSetReturn,
    Argon2idPresetIdentifier, Argon2idPresetIdentifierAdmissionReturn,
    CustodyUpgradeVersionCheckParams, CustodyUpgradeVersionCheckReturn,
    CustodyUpgradeVersionPolicy, CustodyUpgradeVersionPolicyAdmissionReturn,
    DEFAULT_CHECKPOINT_LEASE_TTL_SECONDS, DEFAULT_MAX_OVERFLOW_ENVELOPE_CHUNKS,
    DEFAULT_MAX_REVOCATION_VIEW_AGE_SECONDS, DEFAULT_MAX_TARGET_CUSTODY_ADAPTER_VERSION,
    DEFAULT_MIN_CUSTODY_ADAPTER_VERSION, DEFAULT_OVERFLOW_ENVELOPE_CHUNK_SIZE,
    DEFAULT_QUORUM_AGREEMENT_THRESHOLD, DEFAULT_QUORUM_ENDPOINT_COUNT,
    DEFAULT_TAU_SOFT_FRESHNESS_SECONDS, HIGH_ASSURANCE_256MIB_LANES,
    HIGH_ASSURANCE_256MIB_MEMORY_KIB, HIGH_ASSURANCE_256MIB_TIME_COST, IdentityStageSettings,
    IdentityStageSettingsConstructorParams, IdentityStageSettingsDomain,
    IdentityStageSettingsDomainAdmissionReturn, IdentityStageSettingsError,
    IdentityStageSettingsField, IdentityStageSettingsFieldAdmissionReturn,
    IdentityStageSettingsReturn, IdentityStageSettingsSchemaVersion,
    IdentityStageSettingsSchemaVersionAdmissionReturn, LOW_RAM_19MIB_LANES,
    LOW_RAM_19MIB_MEMORY_KIB, LOW_RAM_19MIB_TIME_COST, MAX_ARGON2ID_LANES, MAX_ARGON2ID_MEMORY_KIB,
    MAX_ARGON2ID_MEMORY_TIME_PRODUCT_KIB, MAX_ARGON2ID_TIME_COST, MAX_CHECKPOINT_LEASE_TTL_SECONDS,
    MAX_CUSTODY_ADAPTER_VERSION, MAX_OVERFLOW_ENVELOPE_CHUNK_SIZE, MAX_OVERFLOW_ENVELOPE_CHUNKS,
    MAX_QUORUM_ENDPOINT_COUNT, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_KEY_COUNT, MAX_TAU_SOFT_FRESHNESS_SECONDS, MIN_ARGON2ID_LANES,
    MIN_ARGON2ID_MEMORY_KIB, MIN_ARGON2ID_MEMORY_TIME_PRODUCT_KIB, MIN_ARGON2ID_TIME_COST,
    MIN_CHECKPOINT_LEASE_TTL_SECONDS, MIN_OVERFLOW_ENVELOPE_CHUNK_SIZE,
    MIN_OVERFLOW_ENVELOPE_CHUNKS, MIN_QUORUM_AGREEMENT_THRESHOLD, MIN_QUORUM_ENDPOINT_COUNT,
    MIN_REVOCATION_VIEW_AGE_SECONDS, MIN_TAU_SOFT_FRESHNESS_SECONDS, OverflowEnvelopeChunkPlan,
    OverflowEnvelopeChunkPlanReturn, RECOVER_ROOT_INLINE_ENVELOPE_CAP, STANDARD_64MIB_LANES,
    STANDARD_64MIB_MEMORY_KIB, STANDARD_64MIB_TIME_COST,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    MalformedIdentityStageSettingsJsonStrategy, SettingsRegressionCase,
    ValidIdentityStageSettingsJsonStrategy,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Argon2idParameterSetConstructorParamsOverrides, Argon2idParameterSetOverrides,
    CustodyUpgradeVersionCheckParamsOverrides, IdentityStageSettingsConstructorParamsOverrides,
    IdentityStageSettingsOverrides, OverflowEnvelopeChunkPlanOverrides,
    SettingsRegressionCaseOverrides, build_argon2id_parameter_set,
    build_argon2id_parameter_set_constructor_params, build_custody_upgrade_version_check_params,
    build_identity_stage_settings, build_identity_stage_settings_constructor_params,
    build_overflow_envelope_chunk_plan, build_settings_regression_case,
    persisted_settings_regression_cases,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_malformed_identity_stage_settings_json, arb_valid_identity_stage_settings_json,
};
