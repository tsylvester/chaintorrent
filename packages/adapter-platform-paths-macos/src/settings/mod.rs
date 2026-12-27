//! macOS Application Support, Caches, and Logs platform-paths call-bounds, path-byte ceiling, and non-coincidence store-root override settings admission over [`platform_paths_port::declaration`].
//!
//! This adapter settings folder owns pre-fold configuration intake for `PlatformPathsIdentifier::Macos`, narrowing untrusted JSON documents into validated `MacosPlatformPathsSettings` carrying holder-scoped `PlatformPathsCallBounds`, a bounded POSIX `StoreRootPathByteLimit`, and pairwise distinct non-overlapping `ST-02` store-root overrides (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
//! Every refusal raised here is a distinct pre-fold configuration refusal (`MacosPlatformPathsSettingsError`), separate from `PlatformPathsError` and runtime value refusals, and production value types declare zero `Default` implementations so operational defaults apply explicitly through declared constants during settings admission.
//!
//! Requirements:
//! - `XA-01`
//! - `SI-03`
//! - `SI-05`
//! - `ST-02`
//!
//! Architectural surface and owned types:
//! - Declared schema version, pre-admission JSON structural ceilings (`XA-01`), and macOS operational defaults (bounded within `platform_paths_port::declaration` constants):
//!   - `MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION: u16 = 1` — sole admitted configuration document schema version; omitted or mismatched versions fail closed as configuration refusals.
//!   - `MAX_SETTINGS_JSON_BYTES: usize = 16_384` — pre-parse raw JSON byte ceiling enforced before `serde_json::from_slice` so oversized untrusted documents fail closed without unbounded allocation.
//!   - `MAX_SETTINGS_JSON_DEPTH: usize = 4` — pre-decode JSON nesting ceiling covering root object, `call_bounds` / `store_root_overrides` sub-objects, and leaf arrays/values.
//!   - `MAX_SETTINGS_JSON_NODES: usize = 64` — pre-decode total JSON value-node ceiling preventing structural amplification across sibling trees.
//!   - `MAX_SETTINGS_JSON_KEYS_PER_OBJECT: usize = 16` — pre-decode per-object key-count ceiling preventing oversized object maps.
//!   - `MAX_SETTINGS_JSON_STRING_BYTES: usize = 4_096` — pre-decode per-string UTF-8 byte ceiling aligned with `MAX_STORE_ROOT_PATH_BYTES`.
//!   - `MAX_SETTINGS_JSON_ARRAY_LEN: usize = 8` — pre-decode array length ceiling covering `retryable_transient_failures`.
//!   - `DEFAULT_MACOS_MAX_PATH_BYTES: u16 = 1_024` — declared macOS POSIX `PATH_MAX` path-byte ceiling (within `[MIN_STORE_ROOT_PATH_BYTES, MAX_STORE_ROOT_PATH_BYTES]`) applied when `max_path_bytes` is omitted (rationale: Darwin `PATH_MAX` is `1_024` bytes, bounding default macOS Application Support, Caches, and Logs paths to the host OS ceiling while explicit settings remain admissible up to `MAX_STORE_ROOT_PATH_BYTES`).
//!   - `DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS: u64 = 2_000` — declared per-call macOS OS discovery deadline in `[MIN_DISCOVERY_DEADLINE_MILLIS, MAX_DISCOVERY_DEADLINE_MILLIS]` applied when `call_bounds.deadline_millis` (or `call_bounds`) is omitted.
//!   - `DEFAULT_MACOS_MAX_RETRY_ATTEMPTS: u8 = 2` — declared bounded non-irreversible retry budget in `0..=MAX_DISCOVERY_RETRY_ATTEMPTS` applied when `call_bounds.max_retry_attempts` (or `call_bounds`) is omitted.
//!   - `DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS: u64 = 50` — declared base retry backoff in `[MIN_RETRY_BACKOFF_MILLIS, MAX_RETRY_BACKOFF_MILLIS]` applied when `call_bounds.retry_base_backoff_millis` (or `call_bounds`) is omitted.
//!   - Default `retryable_transient_failures` when omitted under nonzero `max_retry_attempts`: every member of `PlatformPathsTransientFailureClass::ALL` (`OsEnvironmentLookupBusy`, `PlatformDirectoryApiTemporarilyUnavailable`); when `max_retry_attempts == 0` and omitted, empty `BTreeSet` with `0` base backoff.
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero `Default`), each declaring `ALL` in strictly ascending derived `Ord` and nonzero `wire_code` (`1_u8..=N_u8`; `0_u8` reserved and refused), total lowercase snake-case `const fn name(self) -> &'static str`, total `const fn wire_code(self) -> u8`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `MacosPlatformPathsSettingsDomain` (`MacosPlatformPathsSettingsDomainAdmissionReturn`; `ALL: [Self; 4]`; `SettingsDomain` `"settings_domain"` `1_u8`, `TopLevelKey` `"top_level_key"` `2_u8`, `CallBoundsKey` `"call_bounds_key"` `3_u8`, `OverridePathRejectionReason` `"override_path_rejection_reason"` `4_u8`) typing closed-set admission refusals without holding closed-set names as text.
//!   - `MacosSettingsTopLevelKey` (`MacosSettingsTopLevelKeyAdmissionReturn`; `ALL: [Self; 4]`; `SchemaVersion` `"schema_version"` `1_u8`, `MaxPathBytes` `"max_path_bytes"` `2_u8`, `CallBounds` `"call_bounds"` `3_u8`, `StoreRootOverrides` `"store_root_overrides"` `4_u8`) naming every admitted root JSON object key.
//!   - `MacosCallBoundsKey` (`MacosCallBoundsKeyAdmissionReturn`; `ALL: [Self; 4]`; `DeadlineMillis` `"deadline_millis"` `1_u8`, `MaxRetryAttempts` `"max_retry_attempts"` `2_u8`, `RetryBaseBackoffMillis` `"retry_base_backoff_millis"` `3_u8`, `RetryableTransientFailures` `"retryable_transient_failures"` `4_u8`) naming every admitted key inside the `call_bounds` JSON object.
//!   - `MacosOverridePathRejectionReason` (`MacosOverridePathRejectionReasonAdmissionReturn`; `ALL: [Self; 7]`; `EmptyPath` `"empty_path"` `1_u8`, `NotPosixAbsolute` `"not_posix_absolute"` `2_u8`, `ContainsNulByte` `"contains_nul_byte"` `3_u8`, `ContainsControlCharacter` `"contains_control_character"` `4_u8`, `ContainsNonCanonicalSegment` `"contains_non_canonical_segment"` `5_u8`, `RootDirectoryForbidden` `"root_directory_forbidden"` `6_u8`, `ExceedsPathByteLimit` `"exceeds_path_byte_limit"` `7_u8`) classifying macOS POSIX override-path syntax and bound refusals without echoing untrusted path text.
//! - Owned validated value types (private fields, zero production `Default`, `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `MacosStoreRootOverridePath` holding private canonical POSIX absolute path `canonical_posix_path: String` (starts with `/`, never bare `/`, zero NUL or ASCII control bytes `< 0x20` or `0x7F`, zero trailing `/`, zero empty `//` segments, zero `.` or `..` segments, UTF-8 byte length within `[2, path_byte_limit.as_u16()]`), constructed via `MacosStoreRootOverridePath::try_new(params: MacosStoreRootOverridePathConstructorParams) -> MacosStoreRootOverridePathReturn` (`MacosStoreRootOverridePathConstructorParams { pub store_root: StoreRootKind, pub raw_path: String, pub path_byte_limit: StoreRootPathByteLimit }`), exposing infallible accessors `as_str(&self) -> &str` and `byte_len(&self) -> u16`.
//!   - `MacosPlatformPathsSettings` holding private `schema_version: u16`, `path_byte_limit: StoreRootPathByteLimit`, `call_bounds: PlatformPathsCallBounds`, and `store_root_overrides: BTreeMap<StoreRootKind, MacosStoreRootOverridePath>` (zero to `ST02_STORE_ROOT_COUNT` entries, every entry within `path_byte_limit`, pairwise distinct and non-overlapping so no two `ST-02` store roots coincide or nest inside one another):
//!     - Constructed infallibly from already-validated state with zero overrides via `MacosPlatformPathsSettings::from_validated_no_overrides(params: ValidatedMacosPlatformPathsSettingsNoOverridesParams) -> MacosPlatformPathsSettings` (`ValidatedMacosPlatformPathsSettingsNoOverridesParams { pub path_byte_limit: StoreRootPathByteLimit, pub call_bounds: PlatformPathsCallBounds }`), fixing `schema_version` to `MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION` and `store_root_overrides` to empty `BTreeMap` with zero runtime checks.
//!     - Constructed at typed boundaries via `MacosPlatformPathsSettings::try_new(params: MacosPlatformPathsSettingsConstructorParams) -> MacosPlatformPathsSettingsReturn` (`MacosPlatformPathsSettingsConstructorParams { pub schema_version: u16, pub max_path_bytes: u16, pub call_bounds: PlatformPathsCallBoundsConstructorParams, pub store_root_overrides: BTreeMap<StoreRootKind, String> }`).
//!     - Exposes infallible accessors `schema_version(&self) -> u16`, `path_byte_limit(&self) -> StoreRootPathByteLimit`, `max_path_bytes(&self) -> u16`, `call_bounds(&self) -> &PlatformPathsCallBounds`, `store_root_overrides(&self) -> &BTreeMap<StoreRootKind, MacosStoreRootOverridePath>`, and `override_for(&self, store_root: StoreRootKind) -> Option<&MacosStoreRootOverridePath>`.
//! - Pre-fold settings admission entrypoints using strict four-slot validating standalone signatures (`deps`, fieldless `params`, untrusted `payload`, `*Fn` aliases):
//!   - `admit_macos_platform_paths_settings(deps: &AdmitMacosPlatformPathsSettingsDeps, params: AdmitMacosPlatformPathsSettingsParams, payload: serde_json::Value) -> MacosPlatformPathsSettingsReturn` (`AdmitMacosPlatformPathsSettingsFn`) enforcing pre-decode JSON structural ceilings, schema version admission, closed-key refusal, macOS default application, and `MacosPlatformPathsSettings::try_new` domain invariants.
//!   - `admit_macos_platform_paths_settings_bytes(deps: &AdmitMacosPlatformPathsSettingsBytesDeps, params: AdmitMacosPlatformPathsSettingsBytesParams, payload: &[u8]) -> MacosPlatformPathsSettingsReturn` (`AdmitMacosPlatformPathsSettingsBytesFn`) enforcing `MAX_SETTINGS_JSON_BYTES` prior to `serde_json::from_slice`, refusing invalid UTF-8 or JSON syntax, and delegating the parsed `serde_json::Value` to `admit_macos_platform_paths_settings`.
//! - Secret-free, uniquely owned pre-fold configuration refusal `MacosPlatformPathsSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero `Default`):
//!   - Closed-set identifier admission variants: `UnknownIdentifierName { domain: MacosPlatformPathsSettingsDomain }`, `UnknownWireCode { domain: MacosPlatformPathsSettingsDomain, wire_code: u8 }`.
//!   - Pre-admission JSON structural and parse variants (`XA-01`): `JsonDocumentBytesExceedLimit { actual_bytes: usize, max_allowed: usize }`, `JsonDocumentDepthExceedsLimit { max_allowed: usize }`, `JsonDocumentNodesExceedLimit { max_allowed: usize }`, `JsonObjectKeysExceedLimit { actual_keys: usize, max_allowed: usize }`, `JsonStringBytesExceedLimit { actual_bytes: usize, max_allowed: usize }`, `JsonArrayLengthExceedsLimit { actual_len: usize, max_allowed: usize }`, `InvalidJsonSyntax`.
//!   - Document schema and key-narrowing variants: `RootDocumentMustBeObject`, `UnknownTopLevelKey`, `MissingSchemaVersion`, `UnsupportedSchemaVersion { schema_version: u16, supported_version: u16 }`, `InvalidFieldType { key: MacosSettingsTopLevelKey }`, `UnknownCallBoundsKey`, `InvalidCallBoundsFieldType { key: MacosCallBoundsKey }`, `UnknownTransientFailureClassName`, `DuplicateTransientFailureClass { failure_class: PlatformPathsTransientFailureClass }`, `UnknownStoreRootKey`, `InvalidStoreRootOverrideValueType { store_root: StoreRootKind }`.
//!   - Domain validation variants (`SI-03`, `SI-05`, `ST-02`): `InvalidPathByteLimit(PlatformPathsDeclarationError)`, `InvalidCallBounds(PlatformPathsDeclarationError)`, `InvalidStoreRootOverridePath { store_root: StoreRootKind, reason: MacosOverridePathRejectionReason }`, `CoincidingStoreRootOverrides { first_root: StoreRootKind, second_root: StoreRootKind }`, `OverlappingStoreRootOverrides { ancestor_root: StoreRootKind, descendant_root: StoreRootKind }` (rationale: checkpointed reversible `ST-02` store migration relocates each store root independently, so nesting one store root inside another would relocate or clobber the nested store).
//! - `#[cfg(any(test, feature = "test-support"))]` builders, shrinking malformed-settings generators, and coverage-guided fuzz target:
//!   - `#[derive(Default)]` `*Overrides` structs and `build_*` functions for owned objects and parameter structs (zero enum builders on enum types): `MacosStoreRootOverridePathConstructorParamsOverrides`, `build_macos_store_root_override_path_constructor_params`, `build_macos_store_root_override_path`, `MacosPlatformPathsSettingsConstructorParamsOverrides`, `build_macos_platform_paths_settings_constructor_params`, `ValidatedMacosPlatformPathsSettingsNoOverridesParamsOverrides`, `build_validated_macos_platform_paths_settings_no_overrides_params`, `build_macos_platform_paths_settings`, `build_admit_macos_platform_paths_settings_deps`, `build_admit_macos_platform_paths_settings_params`, `build_admit_macos_platform_paths_settings_bytes_deps`, `build_admit_macos_platform_paths_settings_bytes_params`, and `build_valid_macos_platform_paths_settings_json`.
//!   - Shrinking `proptest` malformed-settings generator `arb_malformed_macos_settings_json_bytes` covering oversized byte payloads, malformed UTF-8/JSON, structural ceiling violations, non-object roots, unknown/missing/wrong-type fields, out-of-bounds limits/deadlines/retries, malformed POSIX paths, and coinciding/overlapping overrides.
//!   - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` (`fuzz/Cargo.toml`) driving `admit_macos_platform_paths_settings_bytes` over untrusted `&[u8]` inputs, seeded from `arb_malformed_macos_settings_json_bytes`, with persisted regression fixtures replayed by unit tests (`XA-01`).
//!
//! Branches (canonical `Ord` and `ALL` ordering across closed-set identifiers):
//! - `BRANCH-MACOS-SETTINGS-CLOSED-SET-ORDER`: Condition: `ALL` on every unit closed-set identifier (`MacosPlatformPathsSettingsDomain`, `MacosSettingsTopLevelKey`, `MacosCallBoundsKey`, `MacosOverridePathRejectionReason`) is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every unit identifier in strictly ascending `ALL` and `wire_code` order (`1_u8..=N_u8`).
//!   Dependency: `Ord::cmp` and each identifier's `wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero wire codes.
//!
//! Branches (`name` on every settings closed-set identifier):
//! - `BRANCH-MACOS-SETTINGS-IDENTIFIER-SPELLING`: Condition: `self` is any closed variant of `MacosPlatformPathsSettingsDomain`, `MacosSettingsTopLevelKey`, `MacosCallBoundsKey`, or `MacosOverridePathRejectionReason`.
//!   Decision: exhaustive `match` maps every variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct canonical `&'static str` spelling.
//!
//! Branches (`wire_code` on every settings closed-set identifier):
//! - `BRANCH-MACOS-SETTINGS-IDENTIFIER-WIRE-CODE`: Condition: `self` is any closed variant of `MacosPlatformPathsSettingsDomain`, `MacosSettingsTopLevelKey`, `MacosCallBoundsKey`, or `MacosOverridePathRejectionReason`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code in `1_u8..=N_u8` ascending with `ALL`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` on every settings closed-set identifier):
//! - `BRANCH-MACOS-SETTINGS-ADMIT-NAME-VALID`: Condition: `name` equals the canonical `name()` spelling of one member in the identifier's closed set.
//!   Decision: matches the canonical spelling to its unique typed identifier (`TryFrom<&str>` delegates to `try_from_name`).
//!   Dependency: none.
//!   Outcome: returns `Ok(member)`.
//! - `BRANCH-MACOS-SETTINGS-ADMIT-NAME-UNKNOWN`: Condition: `name` matches no member spelling (including empty text, whitespace, uppercase variants, or spellings from another domain).
//!   Decision: refuses unrecognized text fail-closed under the identifier's `MacosPlatformPathsSettingsDomain`.
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::UnknownIdentifierName { domain })`.
//!
//! Branches (`try_from_wire_code` and `TryFrom<u8>` on every settings closed-set identifier):
//! - `BRANCH-MACOS-SETTINGS-ADMIT-WIRE-CODE-VALID`: Condition: `wire_code` lies within the identifier's declared `1_u8..=N_u8` range.
//!   Decision: matches the nonzero wire code to its unique typed identifier (`TryFrom<u8>` delegates to `try_from_wire_code`).
//!   Dependency: none.
//!   Outcome: returns `Ok(member)`.
//! - `BRANCH-MACOS-SETTINGS-ADMIT-WIRE-CODE-UNKNOWN`: Condition: `wire_code` is `0_u8` or exceeds the identifier's maximum wire code.
//!   Decision: refuses reserved-zero and out-of-range wire codes fail-closed under the identifier's `MacosPlatformPathsSettingsDomain`.
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`MacosStoreRootOverridePath::try_new`, `as_str`, `byte_len`):
//! - `BRANCH-OVERRIDE-PATH-EMPTY`: Condition: `params.raw_path.is_empty()`.
//!   Decision: refuses empty override paths fail-closed (`XA-01`, `SI-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root: params.store_root, reason: MacosOverridePathRejectionReason::EmptyPath })`.
//! - `BRANCH-OVERRIDE-PATH-NOT-POSIX-ABSOLUTE`: Condition: `params.raw_path` is non-empty and does not start with `'/'`.
//!   Decision: refuses relative or Windows-style paths on the macOS `PosixAbsolute` adapter fail-closed (`SI-03`, `ST-02`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root: params.store_root, reason: MacosOverridePathRejectionReason::NotPosixAbsolute })`.
//! - `BRANCH-OVERRIDE-PATH-NUL-BYTE`: Condition: `params.raw_path` starts with `'/'` and contains `'\0'`.
//!   Decision: refuses interior NUL bytes that truncate POSIX C-string syscalls fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root: params.store_root, reason: MacosOverridePathRejectionReason::ContainsNulByte })`.
//! - `BRANCH-OVERRIDE-PATH-CONTROL-CHAR`: Condition: `params.raw_path` starts with `'/'`, contains no NUL byte, and contains any ASCII control byte (`< 0x20` or `0x7F`).
//!   Decision: refuses control characters in store-root directory paths fail-closed (`XA-01`, `SI-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root: params.store_root, reason: MacosOverridePathRejectionReason::ContainsControlCharacter })`.
//! - `BRANCH-OVERRIDE-PATH-ROOT-DIR-FORBIDDEN`: Condition: `params.raw_path == "/"`.
//!   Decision: refuses the filesystem root `/` as a principal-exclusive store root fail-closed (`SI-05`, `ST-02`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root: params.store_root, reason: MacosOverridePathRejectionReason::RootDirectoryForbidden })`.
//! - `BRANCH-OVERRIDE-PATH-NON-CANONICAL-SEGMENT`: Condition: `params.raw_path` passes prior checks and ends with `'/'` or contains any empty (`//`), `"."`, or `".."` path segment.
//!   Decision: refuses non-canonical or traversal segments so macOS non-coincidence and ancestor comparisons are exact without ambient filesystem resolution (`XA-01`, `ST-02`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root: params.store_root, reason: MacosOverridePathRejectionReason::ContainsNonCanonicalSegment })`.
//! - `BRANCH-OVERRIDE-PATH-EXCEEDS-BYTE-LIMIT`: Condition: `params.raw_path` is a canonical non-root POSIX absolute path and `params.raw_path.len() > usize::from(params.path_byte_limit.as_u16())`.
//!   Decision: enforces the admitted `StoreRootPathByteLimit` ceiling fail-closed (`XA-01`, `SI-03`).
//!   Dependency: `StoreRootPathByteLimit::as_u16`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root: params.store_root, reason: MacosOverridePathRejectionReason::ExceedsPathByteLimit })`.
//! - `BRANCH-OVERRIDE-PATH-VALID`: Condition: `params.raw_path` is a canonical non-root POSIX absolute path free of NUL/control bytes whose UTF-8 byte length is within `params.path_byte_limit`.
//!   Decision: admits `MacosStoreRootOverridePath` and exposes `as_str` and `byte_len` infallibly.
//!   Dependency: `StoreRootPathByteLimit::as_u16`.
//!   Outcome: returns `Ok(MacosStoreRootOverridePath)` whose `as_str` equals `params.raw_path` and `byte_len` equals its UTF-8 byte length.
//!
//! Branches (`MacosPlatformPathsSettings::from_validated_no_overrides`, `try_new`, and accessors):
//! - `BRANCH-SETTINGS-FROM-VALIDATED-NO-OVERRIDES`: Condition: `params` carries validated `StoreRootPathByteLimit` and `PlatformPathsCallBounds`.
//!   Decision: constructs `MacosPlatformPathsSettings` directly with `schema_version = MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION` and empty `store_root_overrides`, applying zero runtime checks.
//!   Dependency: `StoreRootPathByteLimit::as_u16`.
//!   Outcome: returns `MacosPlatformPathsSettings` exposing all accessors (`override_for` returning `None` for every `StoreRootKind`).
//! - `BRANCH-SETTINGS-UNSUPPORTED-SCHEMA-VERSION`: Condition: `params.schema_version != MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION`.
//!   Decision: refuses undeclared settings schema versions fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::UnsupportedSchemaVersion { schema_version: params.schema_version, supported_version: MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION })`.
//! - `BRANCH-SETTINGS-INVALID-PATH-BYTE-LIMIT`: Condition: `params.schema_version == MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION` and `StoreRootPathByteLimit::try_new` rejects `params.max_path_bytes`.
//!   Decision: delegates path-byte ceiling admission to `StoreRootPathByteLimit::try_new` and wraps the declaration refusal.
//!   Dependency: `StoreRootPathByteLimit::try_new`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidPathByteLimit(err))`.
//! - `BRANCH-SETTINGS-INVALID-CALL-BOUNDS`: Condition: prior checks pass and `PlatformPathsCallBounds::try_new` rejects `params.call_bounds`.
//!   Decision: delegates call-bounds admission to `PlatformPathsCallBounds::try_new` and wraps the declaration refusal.
//!   Dependency: `PlatformPathsCallBounds::try_new`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidCallBounds(err))`.
//! - `BRANCH-SETTINGS-INVALID-OVERRIDE-PATH`: Condition: prior checks pass and at least one entry in `params.store_root_overrides` (iterated in canonical `StoreRootKind` `Ord` order) fails `MacosStoreRootOverridePath::try_new` against the admitted `path_byte_limit`.
//!   Decision: validates every override path via `MacosStoreRootOverridePath::try_new` and fails closed on the first invalid root.
//!   Dependency: `MacosStoreRootOverridePath::try_new`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root, reason })`.
//! - `BRANCH-SETTINGS-COINCIDING-OVERRIDES`: Condition: all override paths are valid and two distinct `StoreRootKind` entries (`first_root < second_root` in `StoreRootKind` `Ord` order) have equal canonical POSIX paths.
//!   Decision: refuses pointing two `ST-02` store roots at one location fail-closed (`ST-02`, `SI-05`).
//!   Dependency: `MacosStoreRootOverridePath::as_str`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::CoincidingStoreRootOverrides { first_root, second_root })`.
//! - `BRANCH-SETTINGS-OVERLAPPING-OVERRIDES`: Condition: all override paths are valid and pairwise distinct, and one store root's canonical POSIX path is a strict directory ancestor of another store root's canonical POSIX path (`descendant` starts with `ancestor` followed by `'/'`).
//!   Decision: refuses nested `ST-02` store roots fail-closed so independent checkpointed store migration never relocates or clobbers another store (`ST-02`, `SI-05`).
//!   Dependency: `MacosStoreRootOverridePath::as_str`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::OverlappingStoreRootOverrides { ancestor_root, descendant_root })`.
//! - `BRANCH-SETTINGS-TRY-NEW-VALID`: Condition: `schema_version` is `1`, `path_byte_limit` and `call_bounds` are valid, and every entry in `store_root_overrides` is a valid canonical POSIX path within `path_byte_limit` with zero coinciding or overlapping pairs.
//!   Decision: admits `MacosPlatformPathsSettings` and exposes all accessors (`schema_version`, `path_byte_limit`, `max_path_bytes`, `call_bounds`, `store_root_overrides`, `override_for`).
//!   Dependency: `StoreRootPathByteLimit::try_new`, `PlatformPathsCallBounds::try_new`, and `MacosStoreRootOverridePath::try_new`.
//!   Outcome: returns `Ok(MacosPlatformPathsSettings)`.
//!
//! Branches (`admit_macos_platform_paths_settings`):
//! - `BRANCH-ADMIT-JSON-DEPTH-EXCEEDED`: Condition: pre-admission structural walk of `payload` encounters nesting depth exceeding `MAX_SETTINGS_JSON_DEPTH`.
//!   Decision: refuses overly deep untrusted JSON before decoding any field (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit { max_allowed: MAX_SETTINGS_JSON_DEPTH })`.
//! - `BRANCH-ADMIT-JSON-NODES-EXCEEDED`: Condition: pre-admission structural walk encounters more than `MAX_SETTINGS_JSON_NODES` total JSON value nodes.
//!   Decision: refuses oversized JSON node trees before decoding any field (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::JsonDocumentNodesExceedLimit { max_allowed: MAX_SETTINGS_JSON_NODES })`.
//! - `BRANCH-ADMIT-JSON-OBJECT-KEYS-EXCEEDED`: Condition: pre-admission structural walk encounters any JSON object with more than `MAX_SETTINGS_JSON_KEYS_PER_OBJECT` keys.
//!   Decision: refuses oversized JSON objects before decoding any field (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::JsonObjectKeysExceedLimit { actual_keys, max_allowed: MAX_SETTINGS_JSON_KEYS_PER_OBJECT })`.
//! - `BRANCH-ADMIT-JSON-STRING-BYTES-EXCEEDED`: Condition: pre-admission structural walk encounters any JSON string whose UTF-8 byte length exceeds `MAX_SETTINGS_JSON_STRING_BYTES`.
//!   Decision: refuses oversized JSON string values before decoding any field (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::JsonStringBytesExceedLimit { actual_bytes, max_allowed: MAX_SETTINGS_JSON_STRING_BYTES })`.
//! - `BRANCH-ADMIT-JSON-ARRAY-LEN-EXCEEDED`: Condition: pre-admission structural walk encounters any JSON array whose length exceeds `MAX_SETTINGS_JSON_ARRAY_LEN`.
//!   Decision: refuses oversized JSON arrays before decoding any field (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::JsonArrayLengthExceedsLimit { actual_len, max_allowed: MAX_SETTINGS_JSON_ARRAY_LEN })`.
//! - `BRANCH-ADMIT-JSON-ROOT-NOT-OBJECT`: Condition: structural ceilings pass and `payload` is not a `serde_json::Value::Object`.
//!   Decision: refuses non-object configuration documents fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::RootDocumentMustBeObject)`.
//! - `BRANCH-ADMIT-JSON-UNKNOWN-TOP-LEVEL-KEY`: Condition: root object contains any key rejected by `MacosSettingsTopLevelKey::try_from_name`.
//!   Decision: refuses unrecognized top-level configuration keys fail-closed (`XA-01`).
//!   Dependency: `MacosSettingsTopLevelKey::try_from_name`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::UnknownTopLevelKey)`.
//! - `BRANCH-ADMIT-JSON-MISSING-SCHEMA-VERSION`: Condition: root object keys are all known and `schema_version` is absent.
//!   Decision: refuses unversioned configuration documents fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::MissingSchemaVersion)`.
//! - `BRANCH-ADMIT-JSON-INVALID-TOP-LEVEL-FIELD-TYPE`: Condition: `schema_version` or `max_path_bytes` is not an unsigned integer fitting in `u16`, or `call_bounds` or `store_root_overrides` is present and not a JSON object.
//!   Decision: refuses wrongly typed top-level fields fail-closed naming the typed `MacosSettingsTopLevelKey` (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidFieldType { key })`.
//! - `BRANCH-ADMIT-JSON-UNSUPPORTED-SCHEMA-VERSION`: Condition: `schema_version` decodes as a `u16` not equal to `MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION`.
//!   Decision: refuses unsupported schema versions fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::UnsupportedSchemaVersion { schema_version, supported_version: MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION })`.
//! - `BRANCH-ADMIT-JSON-INVALID-PATH-BYTE-LIMIT`: Condition: `max_path_bytes` is present as a `u16` outside `[MIN_STORE_ROOT_PATH_BYTES, MAX_STORE_ROOT_PATH_BYTES]`.
//!   Decision: delegates through `MacosPlatformPathsSettings::try_new` / `StoreRootPathByteLimit::try_new` to refuse out-of-range ceilings (`XA-01`, `SI-03`).
//!   Dependency: `MacosPlatformPathsSettings::try_new`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidPathByteLimit(err))`.
//! - `BRANCH-ADMIT-JSON-UNKNOWN-CALL-BOUNDS-KEY`: Condition: `call_bounds` object contains any key rejected by `MacosCallBoundsKey::try_from_name`.
//!   Decision: refuses unrecognized `call_bounds` keys fail-closed (`XA-01`).
//!   Dependency: `MacosCallBoundsKey::try_from_name`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::UnknownCallBoundsKey)`.
//! - `BRANCH-ADMIT-JSON-INVALID-CALL-BOUNDS-FIELD-TYPE`: Condition: inside `call_bounds`, `deadline_millis` or `retry_base_backoff_millis` is not a `u64`, `max_retry_attempts` is not a `u8`, or `retryable_transient_failures` is not an array of JSON strings.
//!   Decision: refuses wrongly typed `call_bounds` fields fail-closed naming the typed `MacosCallBoundsKey` (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidCallBoundsFieldType { key })`.
//! - `BRANCH-ADMIT-JSON-UNKNOWN-TRANSIENT-FAILURE-CLASS`: Condition: an element of `call_bounds.retryable_transient_failures` is rejected by `PlatformPathsTransientFailureClass::try_from_name`.
//!   Decision: refuses unrecognized transient failure class spellings fail-closed (`XA-01`).
//!   Dependency: `PlatformPathsTransientFailureClass::try_from_name`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::UnknownTransientFailureClassName)`.
//! - `BRANCH-ADMIT-JSON-DUPLICATE-TRANSIENT-FAILURE-CLASS`: Condition: `call_bounds.retryable_transient_failures` repeats a valid `PlatformPathsTransientFailureClass` member.
//!   Decision: refuses duplicate closed-set entries fail-closed instead of silently deduplicating untrusted configuration (`XA-01`).
//!   Dependency: `PlatformPathsTransientFailureClass::try_from_name`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::DuplicateTransientFailureClass { failure_class })`.
//! - `BRANCH-ADMIT-JSON-INVALID-CALL-BOUNDS`: Condition: narrowed `call_bounds` values violate `PlatformPathsCallBounds::try_new` bounds or zero-retry consistency rules.
//!   Decision: delegates through `MacosPlatformPathsSettings::try_new` / `PlatformPathsCallBounds::try_new` to refuse invalid call bounds fail-closed (`XA-01`).
//!   Dependency: `MacosPlatformPathsSettings::try_new`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidCallBounds(err))`.
//! - `BRANCH-ADMIT-JSON-UNKNOWN-STORE-ROOT-KEY`: Condition: `store_root_overrides` object contains any key rejected by `StoreRootKind::try_from_name`.
//!   Decision: refuses unrecognized store-root override keys fail-closed (`XA-01`, `ST-02`).
//!   Dependency: `StoreRootKind::try_from_name`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::UnknownStoreRootKey)`.
//! - `BRANCH-ADMIT-JSON-INVALID-OVERRIDE-VALUE-TYPE`: Condition: an entry in `store_root_overrides` maps a valid `StoreRootKind` to a non-string JSON value.
//!   Decision: refuses non-string override values fail-closed naming the `StoreRootKind` (`XA-01`, `ST-02`).
//!   Dependency: `StoreRootKind::try_from_name`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidStoreRootOverrideValueType { store_root })`.
//! - `BRANCH-ADMIT-JSON-INVALID-OVERRIDE-PATH`: Condition: an override string violates macOS POSIX canonical path rules or exceeds the admitted `max_path_bytes`.
//!   Decision: delegates through `MacosPlatformPathsSettings::try_new` to refuse invalid override paths fail-closed (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `MacosPlatformPathsSettings::try_new`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root, reason })`.
//! - `BRANCH-ADMIT-JSON-COINCIDING-OVERRIDES`: Condition: two distinct `StoreRootKind` override strings resolve to the same canonical POSIX path.
//!   Decision: delegates through `MacosPlatformPathsSettings::try_new` to refuse coinciding store roots fail-closed (`ST-02`, `SI-05`).
//!   Dependency: `MacosPlatformPathsSettings::try_new`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::CoincidingStoreRootOverrides { first_root, second_root })`.
//! - `BRANCH-ADMIT-JSON-OVERLAPPING-OVERRIDES`: Condition: one `StoreRootKind` override string is a strict directory ancestor of another `StoreRootKind` override string.
//!   Decision: delegates through `MacosPlatformPathsSettings::try_new` to refuse nested store roots fail-closed (`ST-02`, `SI-05`).
//!   Dependency: `MacosPlatformPathsSettings::try_new`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::OverlappingStoreRootOverrides { ancestor_root, descendant_root })`.
//! - `BRANCH-ADMIT-JSON-VALID-DEFAULTS`: Condition: `payload` is a valid object carrying `schema_version: 1` and omitting `max_path_bytes`, `call_bounds`, and `store_root_overrides` (or omitting optional keys inside `call_bounds`).
//!   Decision: fills omitted operational fields from declared macOS constants (`DEFAULT_MACOS_MAX_PATH_BYTES`, `DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS`, `DEFAULT_MACOS_MAX_RETRY_ATTEMPTS`, `DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS`, all `PlatformPathsTransientFailureClass::ALL` when retries enabled, empty `store_root_overrides`) and validates via `MacosPlatformPathsSettings::try_new`.
//!   Dependency: `MacosPlatformPathsSettings::try_new`.
//!   Outcome: returns `Ok(MacosPlatformPathsSettings)` carrying the declared macOS defaults.
//! - `BRANCH-ADMIT-JSON-VALID-EXPLICIT-OVERRIDES`: Condition: `payload` is a valid object carrying `schema_version: 1` with explicit valid `max_path_bytes`, `call_bounds` (including either zero-retry or retry-enabled bounded settings), and pairwise distinct non-overlapping canonical POSIX `store_root_overrides`.
//!   Decision: narrows every JSON field into typed values and validates via `MacosPlatformPathsSettings::try_new`.
//!   Dependency: `MacosPlatformPathsSettings::try_new`.
//!   Outcome: returns `Ok(MacosPlatformPathsSettings)` carrying the admitted explicit settings and overrides.
//!
//! Branches (`admit_macos_platform_paths_settings_bytes`):
//! - `BRANCH-ADMIT-BYTES-EXCEEDS-LIMIT`: Condition: `payload.len() > MAX_SETTINGS_JSON_BYTES`.
//!   Decision: refuses oversized raw payloads before invoking `serde_json::from_slice` (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::JsonDocumentBytesExceedLimit { actual_bytes: payload.len(), max_allowed: MAX_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-BYTES-INVALID-JSON-SYNTAX`: Condition: `payload.len() <= MAX_SETTINGS_JSON_BYTES` and `serde_json::from_slice` fails on invalid UTF-8 or malformed JSON syntax.
//!   Decision: refuses malformed JSON syntax fail-closed without leaking parser internals (`XA-01`).
//!   Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(MacosPlatformPathsSettingsError::InvalidJsonSyntax)`.
//! - `BRANCH-ADMIT-BYTES-DELEGATE-VALUE`: Condition: `payload` is within `MAX_SETTINGS_JSON_BYTES` and parses into a `serde_json::Value`.
//!   Decision: delegates structural ceiling checks and field admission to `admit_macos_platform_paths_settings`.
//!   Dependency: `serde_json::from_slice` and `admit_macos_platform_paths_settings`.
//!   Outcome: returns the exact `MacosPlatformPathsSettingsReturn` produced by `admit_macos_platform_paths_settings`.
//!
//! Branches (`MacosPlatformPathsSettingsError::fmt` and `std::error::Error::source`):
//! - `BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE`: Condition: any `MacosPlatformPathsSettingsError` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic message using canonical identifier `name()` spellings and bounded numeric values (never echoing raw untrusted keys or path strings), and `source` returns `Some(inner)` for `InvalidPathByteLimit(inner)` and `InvalidCallBounds(inner)` and `None` for all local configuration-refusal variants.
//!   Dependency: `MacosPlatformPathsSettingsDomain::name`, `MacosSettingsTopLevelKey::name`, `MacosCallBoundsKey::name`, `MacosOverridePathRejectionReason::name`, `StoreRootKind::name`, and `PlatformPathsTransientFailureClass::name`.
//!   Outcome: writes non-empty secret-free `Display` output and preserves upstream `PlatformPathsDeclarationError` via `Error::source` where wrapped.

mod admission;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test_admission;
#[cfg(test)]
mod test_error;
#[cfg(test)]
mod test_types;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use std::collections::BTreeMap;

use platform_paths_port::declaration::{
    PlatformPathsCallBounds, StoreRootKind, StoreRootPathByteLimit,
    StoreRootPathByteLimitConstructorParams,
};
use serde_json::{Map, Value};

use admission::{check_json_structural_ceilings, decode_call_bounds, decode_store_root_overrides};

impl MacosStoreRootOverridePath {
    /// Validates and constructs a canonical non-root macOS POSIX absolute store-root override path bounded within `params.path_byte_limit` (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
    ///
    /// # Errors
    /// Returns [`MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath`] classifying the first violated macOS POSIX path rule without echoing untrusted path text.
    pub fn try_new(
        params: MacosStoreRootOverridePathConstructorParams,
    ) -> MacosStoreRootOverridePathReturn {
        let reject = |reason: MacosOverridePathRejectionReason| {
            Err(
                MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root: params.store_root,
                    reason,
                },
            )
        };
        if params.raw_path.is_empty() {
            return reject(MacosOverridePathRejectionReason::EmptyPath);
        }
        if !params.raw_path.starts_with('/') {
            return reject(MacosOverridePathRejectionReason::NotPosixAbsolute);
        }
        if params.raw_path.as_bytes().contains(&0_u8) {
            return reject(MacosOverridePathRejectionReason::ContainsNulByte);
        }
        if params
            .raw_path
            .as_bytes()
            .iter()
            .any(|&byte| byte < 0x20_u8 || byte == 0x7F_u8)
        {
            return reject(MacosOverridePathRejectionReason::ContainsControlCharacter);
        }
        if params.raw_path == "/" {
            return reject(MacosOverridePathRejectionReason::RootDirectoryForbidden);
        }
        let has_non_canonical = params.raw_path.ends_with('/')
            || params.raw_path.strip_prefix('/').is_none_or(|rest| {
                rest.split('/')
                    .any(|segment| segment.is_empty() || segment == "." || segment == "..")
            });
        if has_non_canonical {
            return reject(MacosOverridePathRejectionReason::ContainsNonCanonicalSegment);
        }
        if params.raw_path.len() > usize::from(params.path_byte_limit.as_u16()) {
            return reject(MacosOverridePathRejectionReason::ExceedsPathByteLimit);
        }
        Ok(Self {
            canonical_posix_path: params.raw_path,
        })
    }

    /// Returns the validated canonical POSIX absolute path slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.canonical_posix_path.as_str()
    }

    /// Returns the UTF-8 byte length of the validated canonical POSIX path.
    #[must_use]
    pub fn byte_len(&self) -> u16 {
        u16::try_from(self.canonical_posix_path.len()).unwrap_or(u16::MAX)
    }
}

fn is_strict_posix_ancestor(ancestor: &str, descendant: &str) -> bool {
    descendant
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.starts_with('/'))
}

impl MacosPlatformPathsSettings {
    /// Constructs [`MacosPlatformPathsSettings`] infallibly from pre-validated path-byte limit and call bounds with zero store-root overrides.
    #[must_use]
    pub fn from_validated_no_overrides(
        params: ValidatedMacosPlatformPathsSettingsNoOverridesParams,
    ) -> Self {
        Self {
            schema_version: MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
            path_byte_limit: params.path_byte_limit,
            call_bounds: params.call_bounds,
            store_root_overrides: BTreeMap::new(),
        }
    }

    /// Validates and constructs [`MacosPlatformPathsSettings`] enforcing schema version, path-byte ceiling, call bounds, canonical POSIX overrides, and pairwise non-coincidence / non-overlap (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
    ///
    /// # Errors
    /// Returns [`MacosPlatformPathsSettingsError`] on schema mismatch, declaration bound refusal, invalid override path, coinciding overrides, or overlapping ancestor/descendant overrides.
    pub fn try_new(
        params: MacosPlatformPathsSettingsConstructorParams,
    ) -> MacosPlatformPathsSettingsReturn {
        if params.schema_version != MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION {
            return Err(MacosPlatformPathsSettingsError::UnsupportedSchemaVersion {
                schema_version: params.schema_version,
                supported_version: MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
            });
        }
        let path_byte_limit =
            StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams {
                max_path_bytes: params.max_path_bytes,
            })
            .map_err(MacosPlatformPathsSettingsError::InvalidPathByteLimit)?;
        let call_bounds = PlatformPathsCallBounds::try_new(params.call_bounds)
            .map_err(MacosPlatformPathsSettingsError::InvalidCallBounds)?;
        let mut validated_overrides = BTreeMap::new();
        for (store_root, raw_path) in params.store_root_overrides {
            let override_path =
                MacosStoreRootOverridePath::try_new(MacosStoreRootOverridePathConstructorParams {
                    store_root,
                    raw_path,
                    path_byte_limit,
                })?;
            validated_overrides.insert(store_root, override_path);
        }
        let entries: Vec<(StoreRootKind, &str)> = validated_overrides
            .iter()
            .map(|(&root, path)| (root, path.as_str()))
            .collect();
        for (first_idx, &(first_root, first_path)) in entries.iter().enumerate() {
            let Some(next_idx) = first_idx.checked_add(1) else {
                continue;
            };
            for &(second_root, second_path) in entries.get(next_idx..).unwrap_or(&[]) {
                if first_path == second_path {
                    return Err(
                        MacosPlatformPathsSettingsError::CoincidingStoreRootOverrides {
                            first_root,
                            second_root,
                        },
                    );
                }
            }
        }
        for (first_idx, &(first_root, first_path)) in entries.iter().enumerate() {
            let Some(next_idx) = first_idx.checked_add(1) else {
                continue;
            };
            for &(second_root, second_path) in entries.get(next_idx..).unwrap_or(&[]) {
                if is_strict_posix_ancestor(first_path, second_path) {
                    return Err(
                        MacosPlatformPathsSettingsError::OverlappingStoreRootOverrides {
                            ancestor_root: first_root,
                            descendant_root: second_root,
                        },
                    );
                }
                if is_strict_posix_ancestor(second_path, first_path) {
                    return Err(
                        MacosPlatformPathsSettingsError::OverlappingStoreRootOverrides {
                            ancestor_root: second_root,
                            descendant_root: first_root,
                        },
                    );
                }
            }
        }
        Ok(Self {
            schema_version: params.schema_version,
            path_byte_limit,
            call_bounds,
            store_root_overrides: validated_overrides,
        })
    }

    /// Returns the admitted settings schema version.
    #[must_use]
    pub const fn schema_version(&self) -> u16 {
        self.schema_version
    }

    /// Returns the admitted [`StoreRootPathByteLimit`].
    #[must_use]
    pub const fn path_byte_limit(&self) -> StoreRootPathByteLimit {
        self.path_byte_limit
    }

    /// Returns the admitted path-byte ceiling as `u16`.
    #[must_use]
    pub const fn max_path_bytes(&self) -> u16 {
        self.path_byte_limit.as_u16()
    }

    /// Returns the admitted [`PlatformPathsCallBounds`].
    #[must_use]
    pub const fn call_bounds(&self) -> &PlatformPathsCallBounds {
        &self.call_bounds
    }

    /// Returns the validated map of `ST-02` store-root overrides.
    #[must_use]
    pub const fn store_root_overrides(
        &self,
    ) -> &BTreeMap<StoreRootKind, MacosStoreRootOverridePath> {
        &self.store_root_overrides
    }

    /// Looks up the validated override path for `store_root`, if configured.
    #[must_use]
    pub fn override_for(&self, store_root: StoreRootKind) -> Option<&MacosStoreRootOverridePath> {
        self.store_root_overrides.get(&store_root)
    }
}

/// Admits an untrusted parsed JSON document into validated [`MacosPlatformPathsSettings`], enforcing pre-decode structural ceilings, closed keys, schema version `1`, macOS defaults, and domain invariants (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
///
/// # Errors
/// Returns [`MacosPlatformPathsSettingsError`] on any structural ceiling violation, schema/key/type defect, or domain invariant refusal.
pub fn admit_macos_platform_paths_settings(
    _deps: &AdmitMacosPlatformPathsSettingsDeps,
    _params: AdmitMacosPlatformPathsSettingsParams,
    payload: Value,
) -> MacosPlatformPathsSettingsReturn {
    check_json_structural_ceilings(&payload)?;
    let root = payload
        .as_object()
        .ok_or(MacosPlatformPathsSettingsError::RootDocumentMustBeObject)?;

    let mut schema_version: Option<u16> = None;
    let mut max_path_bytes: Option<u16> = None;
    let mut call_bounds_obj: Option<&Map<String, Value>> = None;
    let mut overrides_obj: Option<&Map<String, Value>> = None;

    for (raw_key, val) in root {
        let key = MacosSettingsTopLevelKey::try_from_name(raw_key)
            .map_err(|_| MacosPlatformPathsSettingsError::UnknownTopLevelKey)?;
        match key {
            MacosSettingsTopLevelKey::SchemaVersion => {
                let parsed = val
                    .as_u64()
                    .and_then(|v| u16::try_from(v).ok())
                    .ok_or(MacosPlatformPathsSettingsError::InvalidFieldType { key })?;
                schema_version = Some(parsed);
            }
            MacosSettingsTopLevelKey::MaxPathBytes => {
                let parsed = val
                    .as_u64()
                    .and_then(|v| u16::try_from(v).ok())
                    .ok_or(MacosPlatformPathsSettingsError::InvalidFieldType { key })?;
                max_path_bytes = Some(parsed);
            }
            MacosSettingsTopLevelKey::CallBounds => {
                let obj = val
                    .as_object()
                    .ok_or(MacosPlatformPathsSettingsError::InvalidFieldType { key })?;
                call_bounds_obj = Some(obj);
            }
            MacosSettingsTopLevelKey::StoreRootOverrides => {
                let obj = val
                    .as_object()
                    .ok_or(MacosPlatformPathsSettingsError::InvalidFieldType { key })?;
                overrides_obj = Some(obj);
            }
        }
    }

    let resolved_schema =
        schema_version.ok_or(MacosPlatformPathsSettingsError::MissingSchemaVersion)?;
    if resolved_schema != MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION {
        return Err(MacosPlatformPathsSettingsError::UnsupportedSchemaVersion {
            schema_version: resolved_schema,
            supported_version: MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
        });
    }
    let call_bounds = decode_call_bounds(call_bounds_obj)?;
    let store_root_overrides = decode_store_root_overrides(overrides_obj)?;

    MacosPlatformPathsSettings::try_new(MacosPlatformPathsSettingsConstructorParams {
        schema_version: resolved_schema,
        max_path_bytes: max_path_bytes.unwrap_or(DEFAULT_MACOS_MAX_PATH_BYTES),
        call_bounds,
        store_root_overrides,
    })
}

/// Admits untrusted raw UTF-8 JSON bytes into validated [`MacosPlatformPathsSettings`], enforcing [`MAX_SETTINGS_JSON_BYTES`] prior to `serde_json::from_slice` and delegating parsed values to [`admit_macos_platform_paths_settings`] (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
///
/// # Errors
/// Returns [`MacosPlatformPathsSettingsError::JsonDocumentBytesExceedLimit`] when over limit, [`MacosPlatformPathsSettingsError::InvalidJsonSyntax`] on invalid UTF-8/JSON, or any refusal returned by [`admit_macos_platform_paths_settings`].
pub fn admit_macos_platform_paths_settings_bytes(
    _deps: &AdmitMacosPlatformPathsSettingsBytesDeps,
    _params: AdmitMacosPlatformPathsSettingsBytesParams,
    payload: &[u8],
) -> MacosPlatformPathsSettingsReturn {
    if payload.len() > MAX_SETTINGS_JSON_BYTES {
        return Err(
            MacosPlatformPathsSettingsError::JsonDocumentBytesExceedLimit {
                actual_bytes: payload.len(),
                max_allowed: MAX_SETTINGS_JSON_BYTES,
            },
        );
    }
    let document: Value = serde_json::from_slice(payload)
        .map_err(|_| MacosPlatformPathsSettingsError::InvalidJsonSyntax)?;
    admit_macos_platform_paths_settings(
        &AdmitMacosPlatformPathsSettingsDeps {},
        AdmitMacosPlatformPathsSettingsParams {},
        document,
    )
}
