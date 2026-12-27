//! Windows KnownFolders (`LocalAppData`/`ProgramData`) platform-paths call-bounds, path-byte ceiling, and non-coincidence store-root override settings admission over [`platform_paths_port::declaration`].
//!
//! This adapter settings folder owns pre-fold configuration intake for `PlatformPathsIdentifier::Windows`, narrowing untrusted JSON documents into validated `WindowsPlatformPathsSettings` carrying holder-scoped `PlatformPathsCallBounds`, a bounded Windows `StoreRootPathByteLimit`, and pairwise distinct non-overlapping `ST-02` store-root overrides under ASCII case-folding (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
//! Every refusal raised here is a distinct pre-fold configuration refusal (`WindowsPlatformPathsSettingsError`), separate from `PlatformPathsError` and runtime value refusals, and production value types declare zero `Default` implementations so operational defaults apply explicitly through declared constants during settings admission.
//!
//! Requirements:
//! - `XA-01`
//! - `SI-03`
//! - `SI-05`
//! - `ST-02`
//!
//! Architectural surface and owned types:
//! - Declared schema version, pre-admission JSON structural ceilings (`XA-01`), and Windows operational defaults (bounded within `platform_paths_port::declaration` constants):
//!   - `WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION: u16 = 1` — sole admitted configuration document schema version; omitted or mismatched versions fail closed as configuration refusals.
//!   - `MAX_SETTINGS_JSON_BYTES: usize = 16_384` — pre-parse raw JSON byte ceiling enforced before `serde_json::from_slice` so oversized untrusted documents fail closed without unbounded allocation.
//!   - `MAX_SETTINGS_JSON_DEPTH: usize = 4` — pre-decode JSON nesting ceiling covering root object, `call_bounds` / `store_root_overrides` sub-objects, and leaf arrays/values.
//!   - `MAX_SETTINGS_JSON_NODES: usize = 64` — pre-decode total JSON value-node ceiling preventing structural amplification across sibling trees.
//!   - `MAX_SETTINGS_JSON_KEYS_PER_OBJECT: usize = 16` — pre-decode per-object key-count ceiling preventing oversized object maps.
//!   - `MAX_SETTINGS_JSON_STRING_BYTES: usize = 4_096` — pre-decode per-string UTF-8 byte ceiling aligned with `MAX_STORE_ROOT_PATH_BYTES`.
//!   - `MAX_SETTINGS_JSON_ARRAY_LEN: usize = 8` — pre-decode array length ceiling covering `retryable_transient_failures`.
//!   - `DEFAULT_WINDOWS_MAX_PATH_BYTES: u16 = 4_096` — declared Windows path-byte ceiling (`MAX_STORE_ROOT_PATH_BYTES`) applied when `max_path_bytes` is omitted (rationale: supports long-path-enabled Windows directories within `platform_paths_port::declaration`'s upper bound while allowing operators to tighten `max_path_bytes` down to `260` or `MIN_STORE_ROOT_PATH_BYTES` when legacy `MAX_PATH` bounds are required).
//!   - `DEFAULT_WINDOWS_DISCOVERY_DEADLINE_MILLIS: u64 = 2_000` — declared per-call Windows OS discovery deadline in `[MIN_DISCOVERY_DEADLINE_MILLIS, MAX_DISCOVERY_DEADLINE_MILLIS]` applied when `call_bounds.deadline_millis` (or `call_bounds`) is omitted.
//!   - `DEFAULT_WINDOWS_MAX_RETRY_ATTEMPTS: u8 = 2` — declared bounded non-irreversible retry budget in `0..=MAX_DISCOVERY_RETRY_ATTEMPTS` applied when `call_bounds.max_retry_attempts` (or `call_bounds`) is omitted.
//!   - `DEFAULT_WINDOWS_RETRY_BASE_BACKOFF_MILLIS: u64 = 50` — declared base retry backoff in `[MIN_RETRY_BACKOFF_MILLIS, MAX_RETRY_BACKOFF_MILLIS]` applied when `call_bounds.retry_base_backoff_millis` (or `call_bounds`) is omitted.
//!   - Default `retryable_transient_failures` when omitted under nonzero `max_retry_attempts`: every member of `PlatformPathsTransientFailureClass::ALL` (`OsEnvironmentLookupBusy`, `PlatformDirectoryApiTemporarilyUnavailable`); when `max_retry_attempts == 0` and omitted, empty `BTreeSet` with `0` base backoff.
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero `Default`), each declaring `ALL` in strictly ascending derived `Ord` and nonzero `wire_code` (`1_u8..=N_u8`; `0_u8` reserved and refused), total lowercase snake-case `const fn name(self) -> &'static str`, total `const fn wire_code(self) -> u8`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `WindowsPlatformPathsSettingsDomain` (`WindowsPlatformPathsSettingsDomainAdmissionReturn`; `ALL: [Self; 4]`; `SettingsDomain` `"settings_domain"` `1_u8`, `TopLevelKey` `"top_level_key"` `2_u8`, `CallBoundsKey` `"call_bounds_key"` `3_u8`, `OverridePathRejectionReason` `"override_path_rejection_reason"` `4_u8`) typing closed-set admission refusals without holding closed-set names as text.
//!   - `WindowsSettingsTopLevelKey` (`WindowsSettingsTopLevelKeyAdmissionReturn`; `ALL: [Self; 4]`; `SchemaVersion` `"schema_version"` `1_u8`, `MaxPathBytes` `"max_path_bytes"` `2_u8`, `CallBounds` `"call_bounds"` `3_u8`, `StoreRootOverrides` `"store_root_overrides"` `4_u8`) naming every admitted root JSON object key.
//!   - `WindowsCallBoundsKey` (`WindowsCallBoundsKeyAdmissionReturn`; `ALL: [Self; 4]`; `DeadlineMillis` `"deadline_millis"` `1_u8`, `MaxRetryAttempts` `"max_retry_attempts"` `2_u8`, `RetryBaseBackoffMillis` `"retry_base_backoff_millis"` `3_u8`, `RetryableTransientFailures` `"retryable_transient_failures"` `4_u8`) naming every admitted key inside the `call_bounds` JSON object.
//!   - `WindowsOverridePathRejectionReason` (`WindowsOverridePathRejectionReasonAdmissionReturn`; `ALL: [Self; 7]`; `EmptyPath` `"empty_path"` `1_u8`, `NotWindowsAbsolute` `"not_windows_absolute"` `2_u8`, `ContainsNulByte` `"contains_nul_byte"` `3_u8`, `ContainsControlCharacter` `"contains_control_character"` `4_u8`, `ContainsNonCanonicalSegment` `"contains_non_canonical_segment"` `5_u8`, `RootDirectoryForbidden` `"root_directory_forbidden"` `6_u8`, `ExceedsPathByteLimit` `"exceeds_path_byte_limit"` `7_u8`) classifying Windows drive-letter override-path syntax and bound refusals without echoing untrusted path text.
//! - Owned validated value types (private fields, zero production `Default`, `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `WindowsStoreRootOverridePath` holding private canonical Windows drive-letter absolute path `canonical_windows_path: String`:
//!     - Requires an ASCII drive letter followed by `:\`, never a bare drive root such as `C:\`, zero NUL or ASCII control bytes `< 0x20` or `0x7F`, zero `/` forward slashes, zero trailing `\`, zero empty `\\` segments, zero `.` or `..` segments, zero Windows-forbidden segment characters `< > : " | ? *`, zero segments ending in space or `.`, zero segments whose ASCII-lowercased base stem before any `.` is a Windows reserved DOS device name (`con`, `prn`, `aux`, `nul`, `com1`..`com9`, or `lpt1`..`lpt9`), and UTF-8 byte length within `[4, path_byte_limit.as_u16()]`.
//!     - Constructed via `WindowsStoreRootOverridePath::try_new(params: WindowsStoreRootOverridePathConstructorParams) -> WindowsStoreRootOverridePathReturn` (`WindowsStoreRootOverridePathConstructorParams { pub store_root: StoreRootKind, pub raw_path: String, pub path_byte_limit: StoreRootPathByteLimit }`), exposing infallible accessors `as_str(&self) -> &str` and `byte_len(&self) -> u16`.
//!   - `WindowsPlatformPathsSettings` holding private `schema_version: u16`, `path_byte_limit: StoreRootPathByteLimit`, `call_bounds: PlatformPathsCallBounds`, and `store_root_overrides: BTreeMap<StoreRootKind, WindowsStoreRootOverridePath>` (zero to `ST02_STORE_ROOT_COUNT` entries, every entry within `path_byte_limit`, pairwise distinct and non-overlapping under ASCII case-folding so no two `ST-02` store roots coincide or nest inside one another on case-insensitive Windows volumes):
//!     - Constructed infallibly from already-validated state with zero overrides via `WindowsPlatformPathsSettings::from_validated_no_overrides(params: ValidatedWindowsPlatformPathsSettingsNoOverridesParams) -> WindowsPlatformPathsSettings` (`ValidatedWindowsPlatformPathsSettingsNoOverridesParams { pub path_byte_limit: StoreRootPathByteLimit, pub call_bounds: PlatformPathsCallBounds }`), fixing `schema_version` to `WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION` and `store_root_overrides` to empty `BTreeMap` with zero runtime checks.
//!     - Constructed at typed boundaries via `WindowsPlatformPathsSettings::try_new(params: WindowsPlatformPathsSettingsConstructorParams) -> WindowsPlatformPathsSettingsReturn` (`WindowsPlatformPathsSettingsConstructorParams { pub schema_version: u16, pub max_path_bytes: u16, pub call_bounds: PlatformPathsCallBoundsConstructorParams, pub store_root_overrides: BTreeMap<StoreRootKind, String> }`).
//!     - Exposes infallible accessors `schema_version(&self) -> u16`, `path_byte_limit(&self) -> StoreRootPathByteLimit`, `max_path_bytes(&self) -> u16`, `call_bounds(&self) -> &PlatformPathsCallBounds`, `store_root_overrides(&self) -> &BTreeMap<StoreRootKind, WindowsStoreRootOverridePath>`, and `override_for(&self, store_root: StoreRootKind) -> Option<&WindowsStoreRootOverridePath>`.
//! - Pre-fold settings admission entrypoints using the four-slot validating standalone signature (`deps`, fieldless `params`, untrusted `payload`, `*Fn` aliases):
//!   - `AdmitWindowsPlatformPathsSettingsDeps {}`, `AdmitWindowsPlatformPathsSettingsParams {}`, `AdmitWindowsPlatformPathsSettingsFn = fn(&AdmitWindowsPlatformPathsSettingsDeps, AdmitWindowsPlatformPathsSettingsParams, serde_json::Value) -> WindowsPlatformPathsSettingsReturn`, and `admit_windows_platform_paths_settings(deps: &AdmitWindowsPlatformPathsSettingsDeps, params: AdmitWindowsPlatformPathsSettingsParams, payload: serde_json::Value) -> WindowsPlatformPathsSettingsReturn` enforcing pre-decode JSON structural ceilings, schema version admission, closed-key refusal, Windows default application, and `WindowsPlatformPathsSettings::try_new` domain invariants.
//!   - `AdmitWindowsPlatformPathsSettingsBytesDeps {}`, `AdmitWindowsPlatformPathsSettingsBytesParams {}`, `AdmitWindowsPlatformPathsSettingsBytesFn = for<'a> fn(&AdmitWindowsPlatformPathsSettingsBytesDeps, AdmitWindowsPlatformPathsSettingsBytesParams, &'a [u8]) -> WindowsPlatformPathsSettingsReturn`, and `admit_windows_platform_paths_settings_bytes(deps: &AdmitWindowsPlatformPathsSettingsBytesDeps, params: AdmitWindowsPlatformPathsSettingsBytesParams, payload: &[u8]) -> WindowsPlatformPathsSettingsReturn` enforcing `MAX_SETTINGS_JSON_BYTES` prior to `serde_json::from_slice`, refusing invalid UTF-8 or JSON syntax, and delegating the parsed `serde_json::Value` to `admit_windows_platform_paths_settings`.
//! - Secret-free, uniquely owned pre-fold configuration refusal `WindowsPlatformPathsSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero `Default`):
//!   - Closed-set identifier admission variants: `UnknownIdentifierName { domain: WindowsPlatformPathsSettingsDomain }`, `UnknownWireCode { domain: WindowsPlatformPathsSettingsDomain, wire_code: u8 }`.
//!   - Pre-admission JSON structural and parse variants (`XA-01`): `JsonDocumentBytesExceedLimit { actual_bytes: usize, max_allowed: usize }`, `JsonDocumentDepthExceedsLimit { max_allowed: usize }`, `JsonDocumentNodesExceedLimit { max_allowed: usize }`, `JsonObjectKeysExceedLimit { actual_keys: usize, max_allowed: usize }`, `JsonStringBytesExceedLimit { actual_bytes: usize, max_allowed: usize }`, `JsonArrayLengthExceedsLimit { actual_len: usize, max_allowed: usize }`, `InvalidJsonSyntax`.
//!   - Document schema and key-narrowing variants: `RootDocumentMustBeObject`, `UnknownTopLevelKey`, `MissingSchemaVersion`, `UnsupportedSchemaVersion { schema_version: u16, supported_version: u16 }`, `InvalidFieldType { key: WindowsSettingsTopLevelKey }`, `UnknownCallBoundsKey`, `InvalidCallBoundsFieldType { key: WindowsCallBoundsKey }`, `UnknownTransientFailureClassName`, `DuplicateTransientFailureClass { failure_class: PlatformPathsTransientFailureClass }`, `UnknownStoreRootKey`, `InvalidStoreRootOverrideValueType { store_root: StoreRootKind }`.
//!   - Domain validation variants (`SI-03`, `SI-05`, `ST-02`): `InvalidPathByteLimit(PlatformPathsDeclarationError)`, `InvalidCallBounds(PlatformPathsDeclarationError)`, `InvalidStoreRootOverridePath { store_root: StoreRootKind, reason: WindowsOverridePathRejectionReason }`, `CoincidingStoreRootOverrides { first_root: StoreRootKind, second_root: StoreRootKind }`, `OverlappingStoreRootOverrides { ancestor_root: StoreRootKind, descendant_root: StoreRootKind }` (rationale: checkpointed reversible `ST-02` store migration relocates each store root independently, so nesting one store root inside another on a case-insensitive Windows filesystem would relocate or clobber the nested store).
//! - `#[cfg(any(test, feature = "test-support"))]` builders, shrinking malformed-settings generators, and coverage-guided fuzz target:
//!   - `#[derive(Default)]` `*Overrides` structs and `build_*` functions for owned objects and parameter structs (zero enum builders on enum types):
//!     - Override-path and settings builders: `WindowsStoreRootOverridePathConstructorParamsOverrides`, `build_windows_store_root_override_path_constructor_params`, `build_windows_store_root_override_path`, `WindowsPlatformPathsSettingsConstructorParamsOverrides`, `build_windows_platform_paths_settings_constructor_params`, `ValidatedWindowsPlatformPathsSettingsNoOverridesParamsOverrides`, `build_validated_windows_platform_paths_settings_no_overrides_params`, and `build_windows_platform_paths_settings`.
//!     - Admission-slot and JSON payload builders: `build_admit_windows_platform_paths_settings_deps`, `build_admit_windows_platform_paths_settings_params`, `build_admit_windows_platform_paths_settings_bytes_deps`, `build_admit_windows_platform_paths_settings_bytes_params`, and `build_valid_windows_platform_paths_settings_json`.
//!   - Shrinking `proptest` malformed-settings generator `arb_malformed_windows_settings_json_bytes` covering oversized byte payloads, malformed UTF-8/JSON, structural ceiling violations, non-object roots, unknown/missing/wrong-type fields, out-of-bounds limits/deadlines/retries, malformed Windows paths (relative, POSIX, UNC, device prefixes, forward slashes, traversal, reserved DOS names, forbidden characters), and ASCII case-folded coinciding/overlapping overrides.
//!   - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` (`fuzz/Cargo.toml`) driving `admit_windows_platform_paths_settings_bytes` over untrusted `&[u8]` inputs, seeded from `arb_malformed_windows_settings_json_bytes`, with persisted regression fixtures replayed by unit tests (`XA-01`).
//!
//! Branches (canonical `Ord` and `ALL` ordering across closed-set identifiers):
//! - `BRANCH-WINDOWS-SETTINGS-CLOSED-SET-ORDER`: Condition: `ALL` on every unit closed-set identifier (`WindowsPlatformPathsSettingsDomain`, `WindowsSettingsTopLevelKey`, `WindowsCallBoundsKey`, `WindowsOverridePathRejectionReason`) is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every unit identifier in strictly ascending `ALL` and `wire_code` order (`1_u8..=N_u8`).
//!   Dependency: `Ord::cmp` and each identifier's `wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero wire codes.
//!
//! Branches (`name` on every settings closed-set identifier):
//! - `BRANCH-WINDOWS-SETTINGS-IDENTIFIER-SPELLING`: Condition: `self` is any closed variant of `WindowsPlatformPathsSettingsDomain`, `WindowsSettingsTopLevelKey`, `WindowsCallBoundsKey`, or `WindowsOverridePathRejectionReason`.
//!   Decision: exhaustive `match` maps every variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct canonical `&'static str` spelling.
//!
//! Branches (`wire_code` on every settings closed-set identifier):
//! - `BRANCH-WINDOWS-SETTINGS-IDENTIFIER-WIRE-CODE`: Condition: `self` is any closed variant of `WindowsPlatformPathsSettingsDomain`, `WindowsSettingsTopLevelKey`, `WindowsCallBoundsKey`, or `WindowsOverridePathRejectionReason`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code in `1_u8..=N_u8` ascending with `ALL`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` on every settings closed-set identifier):
//! - `BRANCH-WINDOWS-SETTINGS-ADMIT-NAME-VALID`: Condition: `name` equals the canonical `name()` spelling of one member in the identifier's closed set.
//!   Decision: matches the canonical spelling to its unique typed identifier (`TryFrom<&str>` delegates to `try_from_name`).
//!   Dependency: none.
//!   Outcome: returns `Ok(member)`.
//! - `BRANCH-WINDOWS-SETTINGS-ADMIT-NAME-UNKNOWN`: Condition: `name` matches no member spelling (including empty text, whitespace, uppercase variants, or spellings from another domain).
//!   Decision: refuses unrecognized text fail-closed under the identifier's `WindowsPlatformPathsSettingsDomain`.
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::UnknownIdentifierName { domain })`.
//!
//! Branches (`try_from_wire_code` and `TryFrom<u8>` on every settings closed-set identifier):
//! - `BRANCH-WINDOWS-SETTINGS-ADMIT-WIRE-CODE-VALID`: Condition: `wire_code` lies within the identifier's declared `1_u8..=N_u8` range.
//!   Decision: matches the nonzero wire code to its unique typed identifier (`TryFrom<u8>` delegates to `try_from_wire_code`).
//!   Dependency: none.
//!   Outcome: returns `Ok(member)`.
//! - `BRANCH-WINDOWS-SETTINGS-ADMIT-WIRE-CODE-UNKNOWN`: Condition: `wire_code` is `0_u8` or exceeds the identifier's maximum wire code.
//!   Decision: refuses reserved-zero and out-of-range wire codes fail-closed under the identifier's `WindowsPlatformPathsSettingsDomain`.
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`WindowsStoreRootOverridePath::try_new`, `as_str`, `byte_len`):
//! - `BRANCH-OVERRIDE-PATH-EMPTY`: Condition: `params.raw_path.is_empty()`.
//!   Decision: refuses empty override paths fail-closed (`XA-01`, `SI-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root: params.store_root, reason: WindowsOverridePathRejectionReason::EmptyPath })`.
//! - `BRANCH-OVERRIDE-PATH-NOT-WINDOWS-ABSOLUTE`: Condition: `params.raw_path` is non-empty and does not start with an ASCII drive letter followed by `:\` (refusing POSIX `/...`, relative paths, drive-relative `C:foo`, forward-slash `C:/...`, UNC `\\server\share`, and Win32 device prefixes `\\?\...` or `\\.\...`).
//!   Decision: refuses non-drive-letter or non-Windows paths on the Windows `WindowsAbsolute` adapter fail-closed (`SI-03`, `ST-02`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root: params.store_root, reason: WindowsOverridePathRejectionReason::NotWindowsAbsolute })`.
//! - `BRANCH-OVERRIDE-PATH-NUL-BYTE`: Condition: `params.raw_path` starts with `<ASCII-letter>:\` and contains `'\0'`.
//!   Decision: refuses interior NUL bytes that truncate Win32 UTF-16/C-string syscalls fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root: params.store_root, reason: WindowsOverridePathRejectionReason::ContainsNulByte })`.
//! - `BRANCH-OVERRIDE-PATH-CONTROL-CHAR`: Condition: `params.raw_path` starts with `<ASCII-letter>:\`, contains no NUL byte, and contains any ASCII control byte (`< 0x20` or `0x7F`).
//!   Decision: refuses control characters in store-root directory paths fail-closed (`XA-01`, `SI-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root: params.store_root, reason: WindowsOverridePathRejectionReason::ContainsControlCharacter })`.
//! - `BRANCH-OVERRIDE-PATH-ROOT-DIR-FORBIDDEN`: Condition: `params.raw_path` is a bare drive root of length `3` (such as `C:\` or `d:\`).
//!   Decision: refuses a bare drive root as a principal-exclusive store root fail-closed (`SI-05`, `ST-02`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root: params.store_root, reason: WindowsOverridePathRejectionReason::RootDirectoryForbidden })`.
//! - `BRANCH-OVERRIDE-PATH-NON-CANONICAL-SEGMENT`: Condition: `params.raw_path` passes prior checks and ends with `'\\'`, contains `'/'`, contains any empty (`\\`), `"."`, or `".."` segment, contains any Windows-forbidden segment character (`<`, `>`, `:`, `"`, `|`, `?`, `*`), has a segment ending in `' '` or `'.'`, or has a segment whose ASCII-lowercased base stem (before any `'.'`) is a Windows reserved DOS device name (`con`, `prn`, `aux`, `nul`, `com1`..`com9`, `lpt1`..`lpt9`).
//!   Decision: refuses non-canonical, traversal, or Win32-reserved segments so Windows ASCII case-folded non-coincidence and ancestor comparisons are exact without ambient filesystem resolution (`XA-01`, `ST-02`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root: params.store_root, reason: WindowsOverridePathRejectionReason::ContainsNonCanonicalSegment })`.
//! - `BRANCH-OVERRIDE-PATH-EXCEEDS-BYTE-LIMIT`: Condition: `params.raw_path` is a canonical non-root Windows absolute path and `params.raw_path.len() > usize::from(params.path_byte_limit.as_u16())`.
//!   Decision: enforces the admitted `StoreRootPathByteLimit` ceiling fail-closed (`XA-01`, `SI-03`).
//!   Dependency: `StoreRootPathByteLimit::as_u16`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root: params.store_root, reason: WindowsOverridePathRejectionReason::ExceedsPathByteLimit })`.
//! - `BRANCH-OVERRIDE-PATH-VALID`: Condition: `params.raw_path` is a canonical non-root Windows drive-letter absolute path free of NUL/control/forbidden/reserved segments whose UTF-8 byte length is within `params.path_byte_limit`.
//!   Decision: admits `WindowsStoreRootOverridePath` and exposes `as_str` and `byte_len` infallibly.
//!   Dependency: `StoreRootPathByteLimit::as_u16`.
//!   Outcome: returns `Ok(WindowsStoreRootOverridePath)` whose `as_str` equals `params.raw_path` and `byte_len` equals its UTF-8 byte length.
//!
//! Branches (`WindowsPlatformPathsSettings::from_validated_no_overrides`, `try_new`, and accessors):
//! - `BRANCH-SETTINGS-FROM-VALIDATED-NO-OVERRIDES`: Condition: `params` carries validated `StoreRootPathByteLimit` and `PlatformPathsCallBounds`.
//!   Decision: constructs `WindowsPlatformPathsSettings` directly with `schema_version = WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION` and empty `store_root_overrides`, applying zero runtime checks.
//!   Dependency: `StoreRootPathByteLimit::as_u16`.
//!   Outcome: returns `WindowsPlatformPathsSettings` exposing all accessors (`override_for` returning `None` for every `StoreRootKind`).
//! - `BRANCH-SETTINGS-UNSUPPORTED-SCHEMA-VERSION`: Condition: `params.schema_version != WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION`.
//!   Decision: refuses undeclared settings schema versions fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::UnsupportedSchemaVersion { schema_version: params.schema_version, supported_version: WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION })`.
//! - `BRANCH-SETTINGS-INVALID-PATH-BYTE-LIMIT`: Condition: `params.schema_version == WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION` and `StoreRootPathByteLimit::try_new` rejects `params.max_path_bytes`.
//!   Decision: delegates path-byte ceiling admission to `StoreRootPathByteLimit::try_new` and wraps the declaration refusal.
//!   Dependency: `StoreRootPathByteLimit::try_new`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidPathByteLimit(err))`.
//! - `BRANCH-SETTINGS-INVALID-CALL-BOUNDS`: Condition: prior checks pass and `PlatformPathsCallBounds::try_new` rejects `params.call_bounds`.
//!   Decision: delegates call-bounds admission to `PlatformPathsCallBounds::try_new` and wraps the declaration refusal.
//!   Dependency: `PlatformPathsCallBounds::try_new`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidCallBounds(err))`.
//! - `BRANCH-SETTINGS-INVALID-OVERRIDE-PATH`: Condition: prior checks pass and at least one entry in `params.store_root_overrides` (iterated in canonical `StoreRootKind` `Ord` order) fails `WindowsStoreRootOverridePath::try_new` against the admitted `path_byte_limit`.
//!   Decision: validates every override path via `WindowsStoreRootOverridePath::try_new` and fails closed on the first invalid root.
//!   Dependency: `WindowsStoreRootOverridePath::try_new`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root, reason })`.
//! - `BRANCH-SETTINGS-COINCIDING-OVERRIDES`: Condition: all override paths are valid and two distinct `StoreRootKind` entries (`first_root < second_root` in `StoreRootKind` `Ord` order) have equal canonical Windows paths under ASCII case-folding (`eq_ignore_ascii_case`).
//!   Decision: refuses pointing two `ST-02` store roots at one case-insensitive Windows location fail-closed (`ST-02`, `SI-05`).
//!   Dependency: `WindowsStoreRootOverridePath::as_str`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::CoincidingStoreRootOverrides { first_root, second_root })`.
//! - `BRANCH-SETTINGS-OVERLAPPING-OVERRIDES`: Condition: all override paths are valid and pairwise distinct under ASCII case-folding, and one store root's canonical Windows path is a strict directory ancestor of another store root's canonical Windows path under ASCII case-folding (`descendant` starts with `ancestor` ASCII case-insensitively, immediately followed by `'\\'`).
//!   Decision: refuses nested `ST-02` store roots fail-closed so independent checkpointed store migration never relocates or clobbers another store on case-insensitive Windows volumes (`ST-02`, `SI-05`).
//!   Dependency: `WindowsStoreRootOverridePath::as_str`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::OverlappingStoreRootOverrides { ancestor_root, descendant_root })`.
//! - `BRANCH-SETTINGS-TRY-NEW-VALID`: Condition: `schema_version` is `1`, `path_byte_limit` and `call_bounds` are valid, and every entry in `store_root_overrides` is a valid canonical Windows path within `path_byte_limit` with zero ASCII case-folded coinciding or overlapping pairs.
//!   Decision: admits `WindowsPlatformPathsSettings` and exposes all accessors (`schema_version`, `path_byte_limit`, `max_path_bytes`, `call_bounds`, `store_root_overrides`, `override_for`).
//!   Dependency: `StoreRootPathByteLimit::try_new`, `PlatformPathsCallBounds::try_new`, and `WindowsStoreRootOverridePath::try_new`.
//!   Outcome: returns `Ok(WindowsPlatformPathsSettings)`.
//!
//! Branches (`admit_windows_platform_paths_settings`):
//! - `BRANCH-ADMIT-JSON-DEPTH-EXCEEDED`: Condition: pre-admission structural walk of `payload` encounters nesting depth exceeding `MAX_SETTINGS_JSON_DEPTH`.
//!   Decision: refuses overly deep untrusted JSON before decoding any field (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit { max_allowed: MAX_SETTINGS_JSON_DEPTH })`.
//! - `BRANCH-ADMIT-JSON-NODES-EXCEEDED`: Condition: pre-admission structural walk encounters more than `MAX_SETTINGS_JSON_NODES` total JSON value nodes.
//!   Decision: refuses oversized JSON node trees before decoding any field (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::JsonDocumentNodesExceedLimit { max_allowed: MAX_SETTINGS_JSON_NODES })`.
//! - `BRANCH-ADMIT-JSON-OBJECT-KEYS-EXCEEDED`: Condition: pre-admission structural walk encounters any JSON object with more than `MAX_SETTINGS_JSON_KEYS_PER_OBJECT` keys.
//!   Decision: refuses oversized JSON objects before decoding any field (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::JsonObjectKeysExceedLimit { actual_keys, max_allowed: MAX_SETTINGS_JSON_KEYS_PER_OBJECT })`.
//! - `BRANCH-ADMIT-JSON-STRING-BYTES-EXCEEDED`: Condition: pre-admission structural walk encounters any JSON string whose UTF-8 byte length exceeds `MAX_SETTINGS_JSON_STRING_BYTES`.
//!   Decision: refuses oversized JSON string values before decoding any field (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::JsonStringBytesExceedLimit { actual_bytes, max_allowed: MAX_SETTINGS_JSON_STRING_BYTES })`.
//! - `BRANCH-ADMIT-JSON-ARRAY-LEN-EXCEEDED`: Condition: pre-admission structural walk encounters any JSON array whose length exceeds `MAX_SETTINGS_JSON_ARRAY_LEN`.
//!   Decision: refuses oversized JSON arrays before decoding any field (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::JsonArrayLengthExceedsLimit { actual_len, max_allowed: MAX_SETTINGS_JSON_ARRAY_LEN })`.
//! - `BRANCH-ADMIT-JSON-ROOT-NOT-OBJECT`: Condition: structural ceilings pass and `payload` is not a `serde_json::Value::Object`.
//!   Decision: refuses non-object configuration documents fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::RootDocumentMustBeObject)`.
//! - `BRANCH-ADMIT-JSON-UNKNOWN-TOP-LEVEL-KEY`: Condition: root object contains any key rejected by `WindowsSettingsTopLevelKey::try_from_name`.
//!   Decision: refuses unrecognized top-level configuration keys fail-closed (`XA-01`).
//!   Dependency: `WindowsSettingsTopLevelKey::try_from_name`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::UnknownTopLevelKey)`.
//! - `BRANCH-ADMIT-JSON-MISSING-SCHEMA-VERSION`: Condition: root object keys are all known and `schema_version` is absent.
//!   Decision: refuses unversioned configuration documents fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::MissingSchemaVersion)`.
//! - `BRANCH-ADMIT-JSON-INVALID-TOP-LEVEL-FIELD-TYPE`: Condition: `schema_version` or `max_path_bytes` is not an unsigned integer fitting in `u16`, or `call_bounds` or `store_root_overrides` is present and not a JSON object.
//!   Decision: refuses wrongly typed top-level fields fail-closed naming the typed `WindowsSettingsTopLevelKey` (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidFieldType { key })`.
//! - `BRANCH-ADMIT-JSON-UNSUPPORTED-SCHEMA-VERSION`: Condition: `schema_version` decodes as a `u16` not equal to `WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION`.
//!   Decision: refuses unsupported schema versions fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::UnsupportedSchemaVersion { schema_version, supported_version: WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION })`.
//! - `BRANCH-ADMIT-JSON-INVALID-PATH-BYTE-LIMIT`: Condition: `max_path_bytes` is present as a `u16` outside `[MIN_STORE_ROOT_PATH_BYTES, MAX_STORE_ROOT_PATH_BYTES]`.
//!   Decision: delegates through `WindowsPlatformPathsSettings::try_new` / `StoreRootPathByteLimit::try_new` to refuse out-of-range ceilings (`XA-01`, `SI-03`).
//!   Dependency: `WindowsPlatformPathsSettings::try_new`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidPathByteLimit(err))`.
//! - `BRANCH-ADMIT-JSON-UNKNOWN-CALL-BOUNDS-KEY`: Condition: `call_bounds` object contains any key rejected by `WindowsCallBoundsKey::try_from_name`.
//!   Decision: refuses unrecognized `call_bounds` keys fail-closed (`XA-01`).
//!   Dependency: `WindowsCallBoundsKey::try_from_name`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::UnknownCallBoundsKey)`.
//! - `BRANCH-ADMIT-JSON-INVALID-CALL-BOUNDS-FIELD-TYPE`: Condition: inside `call_bounds`, `deadline_millis` or `retry_base_backoff_millis` is not a `u64`, `max_retry_attempts` is not a `u8`, or `retryable_transient_failures` is not an array of JSON strings.
//!   Decision: refuses wrongly typed `call_bounds` fields fail-closed naming the typed `WindowsCallBoundsKey` (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidCallBoundsFieldType { key })`.
//! - `BRANCH-ADMIT-JSON-UNKNOWN-TRANSIENT-FAILURE-CLASS`: Condition: an element of `call_bounds.retryable_transient_failures` is rejected by `PlatformPathsTransientFailureClass::try_from_name`.
//!   Decision: refuses unrecognized transient failure class spellings fail-closed (`XA-01`).
//!   Dependency: `PlatformPathsTransientFailureClass::try_from_name`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::UnknownTransientFailureClassName)`.
//! - `BRANCH-ADMIT-JSON-DUPLICATE-TRANSIENT-FAILURE-CLASS`: Condition: `call_bounds.retryable_transient_failures` repeats a valid `PlatformPathsTransientFailureClass` member.
//!   Decision: refuses duplicate closed-set entries fail-closed instead of silently deduplicating untrusted configuration (`XA-01`).
//!   Dependency: `PlatformPathsTransientFailureClass::try_from_name`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::DuplicateTransientFailureClass { failure_class })`.
//! - `BRANCH-ADMIT-JSON-INVALID-CALL-BOUNDS`: Condition: narrowed `call_bounds` values violate `PlatformPathsCallBounds::try_new` bounds or zero-retry consistency rules.
//!   Decision: delegates through `WindowsPlatformPathsSettings::try_new` / `PlatformPathsCallBounds::try_new` to refuse invalid call bounds fail-closed (`XA-01`).
//!   Dependency: `WindowsPlatformPathsSettings::try_new`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidCallBounds(err))`.
//! - `BRANCH-ADMIT-JSON-UNKNOWN-STORE-ROOT-KEY`: Condition: `store_root_overrides` object contains any key rejected by `StoreRootKind::try_from_name`.
//!   Decision: refuses unrecognized store-root override keys fail-closed (`XA-01`, `ST-02`).
//!   Dependency: `StoreRootKind::try_from_name`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::UnknownStoreRootKey)`.
//! - `BRANCH-ADMIT-JSON-INVALID-OVERRIDE-VALUE-TYPE`: Condition: an entry in `store_root_overrides` maps a valid `StoreRootKind` to a non-string JSON value.
//!   Decision: refuses non-string override values fail-closed naming the `StoreRootKind` (`XA-01`, `ST-02`).
//!   Dependency: `StoreRootKind::try_from_name`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidStoreRootOverrideValueType { store_root })`.
//! - `BRANCH-ADMIT-JSON-INVALID-OVERRIDE-PATH`: Condition: an override string violates Windows canonical drive-letter path rules or exceeds the admitted `max_path_bytes`.
//!   Decision: delegates through `WindowsPlatformPathsSettings::try_new` to refuse invalid override paths fail-closed (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `WindowsPlatformPathsSettings::try_new`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath { store_root, reason })`.
//! - `BRANCH-ADMIT-JSON-COINCIDING-OVERRIDES`: Condition: two distinct `StoreRootKind` override strings resolve to the same canonical Windows path under ASCII case-folding.
//!   Decision: delegates through `WindowsPlatformPathsSettings::try_new` to refuse coinciding store roots fail-closed (`ST-02`, `SI-05`).
//!   Dependency: `WindowsPlatformPathsSettings::try_new`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::CoincidingStoreRootOverrides { first_root, second_root })`.
//! - `BRANCH-ADMIT-JSON-OVERLAPPING-OVERRIDES`: Condition: one `StoreRootKind` override string is a strict directory ancestor of another `StoreRootKind` override string under ASCII case-folding.
//!   Decision: delegates through `WindowsPlatformPathsSettings::try_new` to refuse nested store roots fail-closed (`ST-02`, `SI-05`).
//!   Dependency: `WindowsPlatformPathsSettings::try_new`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::OverlappingStoreRootOverrides { ancestor_root, descendant_root })`.
//! - `BRANCH-ADMIT-JSON-VALID-DEFAULTS`: Condition: `payload` is a valid object carrying `schema_version: 1` and omitting `max_path_bytes`, `call_bounds`, and `store_root_overrides` (or omitting optional keys inside `call_bounds`).
//!   Decision: fills omitted operational fields from declared Windows constants (`DEFAULT_WINDOWS_MAX_PATH_BYTES`, `DEFAULT_WINDOWS_DISCOVERY_DEADLINE_MILLIS`, `DEFAULT_WINDOWS_MAX_RETRY_ATTEMPTS`, `DEFAULT_WINDOWS_RETRY_BASE_BACKOFF_MILLIS`, all `PlatformPathsTransientFailureClass::ALL` when retries enabled, empty `store_root_overrides`) and validates via `WindowsPlatformPathsSettings::try_new`.
//!   Dependency: `WindowsPlatformPathsSettings::try_new`.
//!   Outcome: returns `Ok(WindowsPlatformPathsSettings)` carrying the declared Windows defaults.
//! - `BRANCH-ADMIT-JSON-VALID-EXPLICIT-OVERRIDES`: Condition: `payload` is a valid object carrying `schema_version: 1` with explicit valid `max_path_bytes`, `call_bounds` (including either zero-retry or retry-enabled bounded settings), and pairwise distinct non-overlapping canonical Windows `store_root_overrides` under ASCII case-folding.
//!   Decision: narrows every JSON field into typed values and validates via `WindowsPlatformPathsSettings::try_new`.
//!   Dependency: `WindowsPlatformPathsSettings::try_new`.
//!   Outcome: returns `Ok(WindowsPlatformPathsSettings)` carrying the admitted explicit settings and overrides.
//!
//! Branches (`admit_windows_platform_paths_settings_bytes`):
//! - `BRANCH-ADMIT-BYTES-EXCEEDS-LIMIT`: Condition: `payload.len() > MAX_SETTINGS_JSON_BYTES`.
//!   Decision: refuses oversized raw payloads before invoking `serde_json::from_slice` (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::JsonDocumentBytesExceedLimit { actual_bytes: payload.len(), max_allowed: MAX_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-BYTES-INVALID-JSON-SYNTAX`: Condition: `payload.len() <= MAX_SETTINGS_JSON_BYTES` and `serde_json::from_slice` fails on invalid UTF-8 or malformed JSON syntax.
//!   Decision: refuses malformed JSON syntax fail-closed without leaking parser internals (`XA-01`).
//!   Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(WindowsPlatformPathsSettingsError::InvalidJsonSyntax)`.
//! - `BRANCH-ADMIT-BYTES-DELEGATE-VALUE`: Condition: `payload` is within `MAX_SETTINGS_JSON_BYTES` and parses into a `serde_json::Value`.
//!   Decision: delegates structural ceiling checks and field admission to `admit_windows_platform_paths_settings`.
//!   Dependency: `serde_json::from_slice` and `admit_windows_platform_paths_settings`.
//!   Outcome: returns the exact `WindowsPlatformPathsSettingsReturn` produced by `admit_windows_platform_paths_settings`.
//!
//! Branches (`WindowsPlatformPathsSettingsError::fmt` and `std::error::Error::source`):
//! - `BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE`: Condition: any `WindowsPlatformPathsSettingsError` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic message using canonical identifier `name()` spellings and bounded numeric values (never echoing raw untrusted keys or path strings), and `source` returns `Some(inner)` for `InvalidPathByteLimit(inner)` and `InvalidCallBounds(inner)` and `None` for all local configuration-refusal variants.
//!   Dependency: `WindowsPlatformPathsSettingsDomain::name`, `WindowsSettingsTopLevelKey::name`, `WindowsCallBoundsKey::name`, `WindowsOverridePathRejectionReason::name`, `StoreRootKind::name`, and `PlatformPathsTransientFailureClass::name`.
//!   Outcome: writes non-empty secret-free `Display` output and preserves upstream `PlatformPathsDeclarationError` via `Error::source` where wrapped.

mod admission;
mod error_fmt;
mod identifiers;
mod interface;
mod override_path;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test_admission;
#[cfg(test)]
mod test_error_and_fuzz;
#[cfg(test)]
mod test_identifiers;
#[cfg(test)]
mod test_settings;

pub use admission::{
    admit_windows_platform_paths_settings, admit_windows_platform_paths_settings_bytes,
};
pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;
