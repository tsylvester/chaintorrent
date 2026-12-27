//! Holder-scoped Linux Secret Service namespace, D-Bus/keyring collection label, principal-allowlist ceiling, wrapping-key width, and call-deadline settings admission narrowing untrusted JSON documents for `CredentialStoreIdentifier::LinuxSecretService` over [`credential_store_port::declaration`].
//!
//! This leaf adapter-settings folder sits at the root of `adapter-credential-store-linux-secret-service` with zero sibling-folder or process-boundary dependencies. It binds target operating system (`Linux`) and member identifier (`CredentialStoreIdentifier::LinuxSecretService`) as non-configurable adapter constants with zero cross-OS selector fields or unreachable cross-OS refusal branches, enforces bounded pre-parse JSON byte, depth, and node ceilings before operational validation, and returns a distinct secret-free configuration refusal separate from family and runtime errors.
//!
//! Requirements:
//! - `XA-01`
//! - `IW-04`
//! - `CR-07`
//!
//! Architectural surface and owned types:
//! - Non-configurable Linux Secret Service adapter constants:
//!   - `MEMBER_IDENTIFIER: CredentialStoreIdentifier = CredentialStoreIdentifier::LinuxSecretService` (from [`credential_store_port::declaration`]; fixed to this adapter package so target OS and member identity are non-configurable).
//!   - `SETTINGS_SCHEMA_VERSION_V1: u16 = 1` (admitted configuration document schema version).
//! - Pre-parse untrusted JSON intake ceilings (`XA-01`):
//!   - `MAX_SETTINGS_JSON_BYTES: usize = 8_192` (`8 KiB` pre-parse byte ceiling on raw JSON slices and cumulative string/key byte ceiling on pre-parsed `serde_json::Value` documents; accommodates all admitted fields with headroom while refusing oversized untrusted inputs before operational validation).
//!   - `MAX_SETTINGS_JSON_DEPTH: usize = 8` (explicit-stack iterative nesting ceiling refusing adversarial deeply nested JSON without call-stack recursion).
//!   - `MAX_SETTINGS_JSON_NODES: usize = 128` (total JSON value and object-entry visit ceiling bounding admission CPU and memory).
//! - Declared operational bounds and fail-closed defaults (`XA-01`, `IW-04`):
//!   - Keystore namespace bounds reuse `MIN_KEYSTORE_NAMESPACE_LABEL_BYTES` (`1`) and `MAX_KEYSTORE_NAMESPACE_LABEL_BYTES` (`128`) from [`credential_store_port::declaration`], enforcing visible ASCII `0x21..=0x7E`; `DEFAULT_KEYSTORE_NAMESPACE: &str = "chaintorrent.linux_secret_service.v1"`.
//!   - Linux Secret Service D-Bus collection label bounds: `MIN_COLLECTION_LABEL_BYTES: usize = 1`, `MAX_COLLECTION_LABEL_BYTES: usize = 64`, `DEFAULT_COLLECTION_LABEL: &str = "chaintorrent_wrapping_keys"`, enforcing visible ASCII `0x21..=0x7E` while excluding `b'/'` (`0x2F`) and `b'\\'` (`0x5C`) so D-Bus object path segments under `/org/freedesktop/secrets/collection/<label>` cannot traverse outside the collection hierarchy.
//!   - Holder-scope principal allowlist ceiling reuses `MIN_HOLDER_SCOPE_PRINCIPALS` (`1`) and `MAX_HOLDER_SCOPE_PRINCIPALS` (`64`) from [`credential_store_port::declaration`]; `DEFAULT_MAX_AUTHORIZED_PRINCIPALS: usize = 1` (fail-closed single-principal least-authority default unless explicitly widened within `1..=64`, `IW-04`).
//!   - Call deadline bounds (milliseconds, `u64`): `MIN_CALL_DEADLINE_MILLIS: u64 = 100`, `DEFAULT_CALL_DEADLINE_MILLIS: u64 = 5_000`, `MAX_CALL_DEADLINE_MILLIS: u64 = 30_000` (`100 ms` prevents sub-tick timeout storms, `5_000 ms` covers local D-Bus Secret Service unlock/keyring round-trips, and `30_000 ms` bounds worst-case caller wait and teardown drain).
//!   - Retry bounds (`u8` / `u64`): `MIN_MAX_RETRY_ATTEMPTS: u8 = 0`, `DEFAULT_MAX_RETRY_ATTEMPTS: u8 = 2`, `MAX_MAX_RETRY_ATTEMPTS: u8 = 5`; `MIN_RETRY_BACKOFF_MILLIS: u64 = 25`, `DEFAULT_RETRY_BACKOFF_MILLIS: u64 = 150`, `MAX_RETRY_BACKOFF_MILLIS: u64 = 2_000`; cumulative retry backoff `u64::from(max_retry_attempts).checked_mul(retry_backoff_millis)` must not exceed `call_deadline_millis` (explicit checked arithmetic, zero bare `*` or `as` casts).
//!   - Default `backend_mode`: `LinuxSecretServiceBackendMode::DbusSecretService`.
//!   - Default `accepted_wrapping_key_widths`: `BTreeSet` containing all members of `WrappingKeyWidthClass::ALL` (`Bits256` and `Bits512` from [`credential_store_port::declaration`]).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero production `Default`, `Arc`, `Rc`, `tracing`, or `unsafe`), each exposing `ALL` in strictly ascending derived `Ord` and ascending `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, nonzero `const fn wire_code(self)`, `try_from_name(raw: &str) -> Option<Self>`, and `try_from_wire_code(...) -> Option<Self>`:
//!   - `LinuxSecretServiceSettingsSchemaVersion` (`V1`; `ALL: [Self; 1]`; spelling `"v1"`; wire code `1_u16`).
//!   - `LinuxSecretServiceBackendMode` (`DbusSecretService`, `KernelKeyringFallback`; `ALL: [Self; 2]`; spellings `"dbus_secret_service"`, `"kernel_keyring_fallback"`; wire codes `1_u8`, `2_u8`).
//!   - `LinuxSecretServiceSettingsField` (`SchemaVersion`, `KeystoreNamespace`, `CollectionLabel`, `BackendMode`, `MaxAuthorizedPrincipals`, `CallDeadlineMillis`, `MaxRetryAttempts`, `RetryBackoffMillis`, `AcceptedWrappingKeyWidths`; `ALL: [Self; 9]`; spellings `"schema_version"`, `"keystore_namespace"`, `"collection_label"`, `"backend_mode"`, `"max_authorized_principals"`, `"call_deadline_millis"`, `"max_retry_attempts"`, `"retry_backoff_millis"`, `"accepted_wrapping_key_widths"`; wire codes `1_u8..=9_u8`).
//! - Owned admitted settings record and constructor parameters (zero production `Default`, `Arc`, `Rc`, `tracing`, or `unsafe`):
//!   - `LinuxSecretServiceSettingsConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding `pub schema_version: LinuxSecretServiceSettingsSchemaVersion`, `pub keystore_namespace: String`, `pub collection_label: String`, `pub backend_mode: LinuxSecretServiceBackendMode`, `pub max_authorized_principals: usize`, `pub call_deadline_millis: u64`, `pub max_retry_attempts: u8`, `pub retry_backoff_millis: u64`, and `pub accepted_wrapping_key_widths: BTreeSet<WrappingKeyWidthClass>`.
//!   - `LinuxSecretServiceSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding private validated fields constructed exclusively via `LinuxSecretServiceSettings::try_new(params: LinuxSecretServiceSettingsConstructorParams) -> AdmitLinuxSecretServiceSettingsReturn`.
//!   - `LinuxSecretServiceSettings` read-only accessors: `const fn member_identifier(&self) -> CredentialStoreIdentifier`, `const fn schema_version(&self) -> LinuxSecretServiceSettingsSchemaVersion`, `keystore_namespace(&self) -> &str`, `collection_label(&self) -> &str`, `const fn backend_mode(&self) -> LinuxSecretServiceBackendMode`, `const fn max_authorized_principals(&self) -> usize`, `const fn call_deadline_millis(&self) -> u64`, `const fn max_retry_attempts(&self) -> u8`, `const fn retry_backoff_millis(&self) -> u64`, and `const fn accepted_wrapping_key_widths(&self) -> &BTreeSet<WrappingKeyWidthClass>`.
//! - Standalone four-slot validating signatures and `*Fn` aliases (zero production `Default`):
//!   - `AdmitLinuxSecretServiceSettingsDeps {}` (fieldless `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; this leaf folder invokes zero injected collaborators).
//!   - `AdmitLinuxSecretServiceSettingsParams {}` (fieldless `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`).
//!   - `pub type AdmitLinuxSecretServiceSettingsReturn = Result<LinuxSecretServiceSettings, LinuxSecretServiceSettingsError>;`
//!   - `pub type AdmitLinuxSecretServiceSettingsFn = fn(&AdmitLinuxSecretServiceSettingsDeps, AdmitLinuxSecretServiceSettingsParams, serde_json::Value) -> AdmitLinuxSecretServiceSettingsReturn;`
//!   - `pub type AdmitLinuxSecretServiceSettingsBytesFn = for<'a> fn(&AdmitLinuxSecretServiceSettingsDeps, AdmitLinuxSecretServiceSettingsParams, &'a [u8]) -> AdmitLinuxSecretServiceSettingsReturn;`
//!   - `pub fn admit_linux_secret_service_settings(deps: &AdmitLinuxSecretServiceSettingsDeps, params: AdmitLinuxSecretServiceSettingsParams, payload: serde_json::Value) -> AdmitLinuxSecretServiceSettingsReturn`
//!   - `pub fn admit_linux_secret_service_settings_bytes(deps: &AdmitLinuxSecretServiceSettingsDeps, params: AdmitLinuxSecretServiceSettingsParams, payload: &[u8]) -> AdmitLinuxSecretServiceSettingsReturn`
//! - Distinct secret-free pre-fold configuration refusal `LinuxSecretServiceSettingsError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `String`, `Arc`, `Rc`, or raw untrusted/secret bytes, `CR-07`):
//!   - Intake/structural variants: `JsonByteLengthExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, `InvalidJsonSyntax { line: usize, column: usize }`, `JsonDepthExceedsMaximum { max_depth: usize }`, `JsonNodeCountExceedsMaximum { max_nodes: usize }`, `RootMustBeJsonObject`, `UnknownSettingField { field_name_byte_length: usize }`, `MissingRequiredField { field: LinuxSecretServiceSettingsField }`, `InvalidFieldType { field: LinuxSecretServiceSettingsField }`, `UnsupportedSchemaVersion`, and `UnsupportedBackendMode`.
//!   - Label and principal-ceiling variants: `EmptyKeystoreNamespace`, `KeystoreNamespaceExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, `InvalidKeystoreNamespaceByte { byte_offset: usize, offending_byte: u8 }`, `EmptyCollectionLabel`, `CollectionLabelExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, `InvalidCollectionLabelByte { byte_offset: usize, offending_byte: u8 }`, and `MaxAuthorizedPrincipalsOutOfRange { actual: u64, min: usize, max: usize }`.
//!   - Deadline, retry, and wrapping-key width variants: `CallDeadlineMillisOutOfRange { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `MaxRetryAttemptsOutOfRange { actual: u64, min: u8, max: u8 }`, `RetryBackoffMillisOutOfRange { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryBudgetExceedsCallDeadline { total_backoff_millis: u64, call_deadline_millis: u64 }`, `EmptyAcceptedWrappingKeyWidths`, `UnsupportedWrappingKeyWidth { element_index: usize }`, and `DuplicateWrappingKeyWidth { width: WrappingKeyWidthClass }`.
//! - Test-support builders and generators behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `LinuxSecretServiceSettingsConstructorParamsOverrides`, `build_linux_secret_service_settings_constructor_params`, and `build_linux_secret_service_settings`.
//!   - Deterministic shrinking `proptest` valid and malformed settings-document generators (`valid_settings_json_strategy`, `malformed_settings_bytes_strategy`, `malformed_settings_value_strategy`) seeding `fuzz/fuzz_targets/settings.rs` and unit tests.
//!
//! Fuzz target contract (`fuzz/fuzz_targets/settings.rs` in `fuzz/Cargo.toml`):
//! - Input ceiling: `MAX_FUZZ_INPUT_BYTES: usize = 16_384` (strictly greater than `MAX_SETTINGS_JSON_BYTES = 8_192` so fuzzing exercises both in-budget JSON admission and pre-parse byte-ceiling refusals).
//! - Bounded execution budget: `-max_len=16384 -runs=100000 -max_total_time=60` (bounded run count and wall-clock duration).
//! - Cadence and runner: dispatched solely by the `orchestrate` role via `run-checks` (`fuzz` category) on settings-admission changes and pre-release verification; never invoked directly by implementation roles.
//! - Surface covered: exercises `admit_linux_secret_service_settings_bytes`, `admit_linux_secret_service_settings` (on parsed `serde_json::Value`), and `try_from_name` plus `try_from_wire_code` across `LinuxSecretServiceSettingsSchemaVersion`, `LinuxSecretServiceBackendMode`, and `LinuxSecretServiceSettingsField`, asserting panic-freedom, deterministic idempotent results, and secret-free `Display` formatting; every failing input is reduced and persisted as a regression fixture replayed by `settings/test.rs`.
//!
//! Branches (closed-set canonical `Ord`, `ALL`, `name`, `wire_code`, `try_from_name`, and `try_from_wire_code`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: adjacent elements of `ALL` on `LinuxSecretServiceSettingsSchemaVersion`, `LinuxSecretServiceBackendMode`, and `LinuxSecretServiceSettingsField` are compared under `Ord` and inserted into `BTreeSet`. Decision: derived `Ord` matches strictly ascending `ALL` and ascending nonzero `wire_code` order. Dependency: `Ord::cmp` and each closed set's `wire_code`. Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending wire codes.
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any variant of `LinuxSecretServiceSettingsSchemaVersion`, `LinuxSecretServiceBackendMode`, or `LinuxSecretServiceSettingsField` is queried via `name(self)` or `wire_code(self)`. Decision: exhaustive `match` returns the variant's distinct lowercase snake-case `&'static str` spelling or distinct nonzero wire code. Dependency: none. Outcome: returns the variant's canonical spelling or nonzero wire code.
//! - `BRANCH-TRY-FROM-NAME-MATCHED`: Condition: `raw` equals `variant.name()` for a member of `LinuxSecretServiceSettingsSchemaVersion`, `LinuxSecretServiceBackendMode`, or `LinuxSecretServiceSettingsField`. Decision: exhaustive `match` maps the canonical spelling to that unique variant. Dependency: none. Outcome: returns `Some(variant)`.
//! - `BRANCH-TRY-FROM-NAME-UNKNOWN`: Condition: `raw` matches no canonical spelling of the closed set (including empty, uppercase, or padded strings). Decision: refuses unrecognized text without normalization. Dependency: none. Outcome: returns `None`.
//! - `BRANCH-TRY-FROM-WIRE-CODE-MATCHED`: Condition: `code` equals `variant.wire_code()` for a member of `LinuxSecretServiceSettingsSchemaVersion`, `LinuxSecretServiceBackendMode`, or `LinuxSecretServiceSettingsField`. Decision: exhaustive `match` maps the wire code to that unique variant. Dependency: none. Outcome: returns `Some(variant)`.
//! - `BRANCH-TRY-FROM-WIRE-CODE-UNKNOWN`: Condition: `code` matches no declared wire code of the closed set (including `0`). Decision: refuses unrecognized numeric discriminants. Dependency: none. Outcome: returns `None`.
//!
//! Branches (`admit_linux_secret_service_settings_bytes`):
//! - `BRANCH-BYTES-EXCEEDS-MAX-JSON-BYTES`: Condition: `payload.len() > MAX_SETTINGS_JSON_BYTES` (`8_192`). Decision: refuses oversized raw input before invoking `serde_json::from_slice` (`XA-01`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::JsonByteLengthExceedsMaximum { actual_byte_length: payload.len(), max_byte_length: MAX_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-BYTES-INVALID-JSON-SYNTAX`: Condition: `payload.len() <= MAX_SETTINGS_JSON_BYTES` and `serde_json::from_slice::<serde_json::Value>(payload)` fails on invalid UTF-8 or malformed JSON syntax. Decision: maps parser error line and column into a secret-free refusal carrying zero raw input bytes (`XA-01`, `CR-07`). Dependency: `serde_json::from_slice`. Outcome: returns `Err(LinuxSecretServiceSettingsError::InvalidJsonSyntax { line, column })`.
//! - `BRANCH-BYTES-DELEGATE-ADMISSION`: Condition: `payload.len() <= MAX_SETTINGS_JSON_BYTES` and `serde_json::from_slice::<serde_json::Value>(payload)` succeeds. Decision: delegates the parsed `serde_json::Value` with `deps` and `params` to `admit_linux_secret_service_settings`. Dependency: `admit_linux_secret_service_settings`. Outcome: returns the `AdmitLinuxSecretServiceSettingsReturn` produced by `admit_linux_secret_service_settings` unchanged.
//!
//! Branches (`admit_linux_secret_service_settings`):
//! - `BRANCH-ADMIT-JSON-DEPTH-EXCEEDED`: Condition: iterative explicit-stack scan of `payload` encounters nesting depth greater than `MAX_SETTINGS_JSON_DEPTH` (`8`). Decision: refuses deeply nested JSON before field decoding (`XA-01`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::JsonDepthExceedsMaximum { max_depth: MAX_SETTINGS_JSON_DEPTH })`.
//! - `BRANCH-ADMIT-JSON-NODES-EXCEEDED`: Condition: iterative explicit-stack scan of `payload` visits more than `MAX_SETTINGS_JSON_NODES` (`128`) values or object entries. Decision: refuses high-cardinality JSON before field decoding (`XA-01`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::JsonNodeCountExceedsMaximum { max_nodes: MAX_SETTINGS_JSON_NODES })`.
//! - `BRANCH-ADMIT-JSON-CONTENT-BYTES-EXCEEDED`: Condition: iterative explicit-stack scan of `payload` accumulates UTF-8 string and object-key byte length (via `checked_add`) exceeding `MAX_SETTINGS_JSON_BYTES` (`8_192`). Decision: refuses oversized pre-parsed `serde_json::Value` documents (`XA-01`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::JsonByteLengthExceedsMaximum { actual_byte_length, max_byte_length: MAX_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-ROOT-NOT-OBJECT`: Condition: structural ceilings pass and `payload` is not `serde_json::Value::Object`. Decision: refuses non-object configuration documents (`XA-01`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::RootMustBeJsonObject)`.
//! - `BRANCH-ADMIT-UNKNOWN-FIELD`: Condition: top-level JSON object contains any key for which `LinuxSecretServiceSettingsField::try_from_name(key)` returns `None`. Decision: fails closed on unrecognized setting keys without echoing raw key text (`XA-01`, `CR-07`). Dependency: `LinuxSecretServiceSettingsField::try_from_name`. Outcome: returns `Err(LinuxSecretServiceSettingsError::UnknownSettingField { field_name_byte_length: key.len() })`.
//! - `BRANCH-ADMIT-MISSING-SCHEMA-VERSION`: Condition: top-level JSON object contains only recognized keys and omits `"schema_version"`. Decision: fails closed when configuration schema version is absent (`XA-01`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::MissingRequiredField { field: LinuxSecretServiceSettingsField::SchemaVersion })`.
//! - `BRANCH-ADMIT-INVALID-FIELD-TYPE`: Condition: any present admitted field carries an incompatible JSON value type (including `null`, negative or floating-point numbers where unsigned integers are required, or non-string elements in `"accepted_wrapping_key_widths"`). Decision: rejects mismatched JSON types without coercion (`XA-01`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::InvalidFieldType { field })`.
//! - `BRANCH-ADMIT-UNSUPPORTED-SCHEMA-VERSION`: Condition: `"schema_version"` is a string failing `LinuxSecretServiceSettingsSchemaVersion::try_from_name` or an unsigned integer failing `u16::try_from` or `LinuxSecretServiceSettingsSchemaVersion::try_from_wire_code`. Decision: refuses undeclared schema versions (`XA-01`). Dependency: `LinuxSecretServiceSettingsSchemaVersion::try_from_name` and `LinuxSecretServiceSettingsSchemaVersion::try_from_wire_code`. Outcome: returns `Err(LinuxSecretServiceSettingsError::UnsupportedSchemaVersion)`.
//! - `BRANCH-ADMIT-UNSUPPORTED-BACKEND-MODE`: Condition: `"backend_mode"` is present and is a string failing `LinuxSecretServiceBackendMode::try_from_name` or an unsigned integer failing `u8::try_from` or `LinuxSecretServiceBackendMode::try_from_wire_code`. Decision: refuses undeclared Linux Secret Service backend modes (`XA-01`). Dependency: `LinuxSecretServiceBackendMode::try_from_name` and `LinuxSecretServiceBackendMode::try_from_wire_code`. Outcome: returns `Err(LinuxSecretServiceSettingsError::UnsupportedBackendMode)`.
//! - `BRANCH-ADMIT-ACCEPTED-WIDTHS-EMPTY`: Condition: `"accepted_wrapping_key_widths"` is present as an empty JSON array `[]`. Decision: refuses empty wrapping-key width list (`IW-04`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::EmptyAcceptedWrappingKeyWidths)`.
//! - `BRANCH-ADMIT-ACCEPTED-WIDTHS-UNKNOWN`: Condition: `"accepted_wrapping_key_widths"` contains a string element matching no `WrappingKeyWidthClass::name()` across `WrappingKeyWidthClass::ALL` from [`credential_store_port::declaration`]. Decision: refuses unrecognized wrapping-key width spelling at its earliest index (`XA-01`, `IW-04`). Dependency: `WrappingKeyWidthClass::name` from [`credential_store_port::declaration`]. Outcome: returns `Err(LinuxSecretServiceSettingsError::UnsupportedWrappingKeyWidth { element_index })`.
//! - `BRANCH-ADMIT-ACCEPTED-WIDTHS-DUPLICATE`: Condition: `"accepted_wrapping_key_widths"` repeats a `WrappingKeyWidthClass` already inserted into the `BTreeSet`. Decision: refuses duplicate wrapping-key width entries (`XA-01`). Dependency: `BTreeSet::insert`. Outcome: returns `Err(LinuxSecretServiceSettingsError::DuplicateWrappingKeyWidth { width })`.
//! - `BRANCH-ADMIT-UNSIGNED-CONVERSION-OUT-OF-RANGE`: Condition: `"max_authorized_principals"` fails `usize::try_from` or `"max_retry_attempts"` fails `u8::try_from` on an out-of-range unsigned integer. Decision: refuses integer overflow without narrowing `as` casts (`XA-01`). Dependency: `usize::try_from` and `u8::try_from`. Outcome: returns `Err(LinuxSecretServiceSettingsError::MaxAuthorizedPrincipalsOutOfRange { actual, min: MIN_HOLDER_SCOPE_PRINCIPALS, max: MAX_HOLDER_SCOPE_PRINCIPALS })` or `Err(LinuxSecretServiceSettingsError::MaxRetryAttemptsOutOfRange { actual, min: MIN_MAX_RETRY_ATTEMPTS, max: MAX_MAX_RETRY_ATTEMPTS })`.
//! - `BRANCH-ADMIT-DELEGATE-CONSTRUCTOR`: Condition: all JSON keys, types, schema version, backend mode, and wrapping-key widths are admitted, with omitted optional fields filled from declared `DEFAULT_*` constants. Decision: delegates operational-bound validation to `LinuxSecretServiceSettings::try_new`. Dependency: `LinuxSecretServiceSettings::try_new`. Outcome: returns the `AdmitLinuxSecretServiceSettingsReturn` produced by `LinuxSecretServiceSettings::try_new` unchanged.
//!
//! Branches (`LinuxSecretServiceSettings::try_new`):
//! - `BRANCH-SETTINGS-EMPTY-NAMESPACE`: Condition: `params.keystore_namespace.is_empty()`. Decision: refuses empty keystore namespace below `MIN_KEYSTORE_NAMESPACE_LABEL_BYTES` (`1`) from [`credential_store_port::declaration`]. Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::EmptyKeystoreNamespace)`.
//! - `BRANCH-SETTINGS-NAMESPACE-EXCEEDS-MAX`: Condition: `params.keystore_namespace.len() > MAX_KEYSTORE_NAMESPACE_LABEL_BYTES` (`128`). Decision: refuses oversized keystore namespace above `MAX_KEYSTORE_NAMESPACE_LABEL_BYTES` (`XA-01`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::KeystoreNamespaceExceedsMaximum { actual_byte_length: params.keystore_namespace.len(), max_byte_length: MAX_KEYSTORE_NAMESPACE_LABEL_BYTES })`.
//! - `BRANCH-SETTINGS-INVALID-NAMESPACE-BYTE`: Condition: `params.keystore_namespace.len()` lies in `1..=128` and contains any byte outside visible ASCII `0x21..=0x7E`. Decision: rejects whitespace, control, or non-ASCII bytes at the earliest offending byte offset (`XA-01`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::InvalidKeystoreNamespaceByte { byte_offset, offending_byte })`.
//! - `BRANCH-SETTINGS-EMPTY-COLLECTION-LABEL`: Condition: `params.keystore_namespace` is valid and `params.collection_label.is_empty()`. Decision: refuses empty Linux Secret Service collection label below `MIN_COLLECTION_LABEL_BYTES` (`1`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::EmptyCollectionLabel)`.
//! - `BRANCH-SETTINGS-COLLECTION-LABEL-EXCEEDS-MAX`: Condition: `params.keystore_namespace` is valid and `params.collection_label.len() > MAX_COLLECTION_LABEL_BYTES` (`64`). Decision: refuses oversized collection label above `MAX_COLLECTION_LABEL_BYTES` (`XA-01`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::CollectionLabelExceedsMaximum { actual_byte_length: params.collection_label.len(), max_byte_length: MAX_COLLECTION_LABEL_BYTES })`.
//! - `BRANCH-SETTINGS-INVALID-COLLECTION-LABEL-BYTE`: Condition: `params.collection_label.len()` lies in `1..=64` and contains any byte outside visible ASCII `0x21..=0x7E`, or `b'/'` (`0x2F`), or `b'\\'` (`0x5C`). Decision: rejects path separators, whitespace, control, or non-ASCII bytes at the earliest offending offset (`XA-01`, `IW-04`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::InvalidCollectionLabelByte { byte_offset, offending_byte })`.
//! - `BRANCH-SETTINGS-MAX-PRINCIPALS-OUT-OF-RANGE`: Condition: preceding labels are valid and `params.max_authorized_principals` lies outside `MIN_HOLDER_SCOPE_PRINCIPALS..=MAX_HOLDER_SCOPE_PRINCIPALS` (`1..=64`). Decision: refuses unscoped zero-principal or unbounded principal allowlist ceilings (`IW-04`). Dependency: `u64::try_from`. Outcome: returns `Err(LinuxSecretServiceSettingsError::MaxAuthorizedPrincipalsOutOfRange { actual, min: MIN_HOLDER_SCOPE_PRINCIPALS, max: MAX_HOLDER_SCOPE_PRINCIPALS })`.
//! - `BRANCH-SETTINGS-CALL-DEADLINE-OUT-OF-RANGE`: Condition: preceding checks pass and `params.call_deadline_millis` lies outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS` (`100..=30_000`). Decision: refuses call deadlines outside declared bounds (`XA-01`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::CallDeadlineMillisOutOfRange { actual_millis: params.call_deadline_millis, min_millis: MIN_CALL_DEADLINE_MILLIS, max_millis: MAX_CALL_DEADLINE_MILLIS })`.
//! - `BRANCH-SETTINGS-MAX-RETRY-ATTEMPTS-OUT-OF-RANGE`: Condition: preceding checks pass and `params.max_retry_attempts > MAX_MAX_RETRY_ATTEMPTS` (`5`). Decision: refuses retry counts above `MAX_MAX_RETRY_ATTEMPTS` (`XA-01`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::MaxRetryAttemptsOutOfRange { actual: u64::from(params.max_retry_attempts), min: MIN_MAX_RETRY_ATTEMPTS, max: MAX_MAX_RETRY_ATTEMPTS })`.
//! - `BRANCH-SETTINGS-RETRY-BACKOFF-OUT-OF-RANGE`: Condition: preceding checks pass and `params.retry_backoff_millis` lies outside `MIN_RETRY_BACKOFF_MILLIS..=MAX_RETRY_BACKOFF_MILLIS` (`25..=2_000`). Decision: refuses retry backoff delays outside declared bounds (`XA-01`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::RetryBackoffMillisOutOfRange { actual_millis: params.retry_backoff_millis, min_millis: MIN_RETRY_BACKOFF_MILLIS, max_millis: MAX_RETRY_BACKOFF_MILLIS })`.
//! - `BRANCH-SETTINGS-RETRY-BUDGET-EXCEEDS-DEADLINE`: Condition: preceding checks pass and `u64::from(params.max_retry_attempts).checked_mul(params.retry_backoff_millis)` exceeds `params.call_deadline_millis`. Decision: refuses retry schedules whose cumulative backoff exceeds the per-call deadline (`XA-01`). Dependency: `u64::checked_mul`. Outcome: returns `Err(LinuxSecretServiceSettingsError::RetryBudgetExceedsCallDeadline { total_backoff_millis, call_deadline_millis: params.call_deadline_millis })`.
//! - `BRANCH-SETTINGS-EMPTY-ACCEPTED-WIDTHS`: Condition: preceding checks pass and `params.accepted_wrapping_key_widths.is_empty()`. Decision: refuses settings accepting zero wrapping-key widths (`IW-04`). Dependency: none. Outcome: returns `Err(LinuxSecretServiceSettingsError::EmptyAcceptedWrappingKeyWidths)`.
//! - `BRANCH-SETTINGS-VALID`: Condition: all label, principal-ceiling, deadline, retry-budget, and wrapping-key width checks hold. Decision: admits all validated fields into private storage with fixed `MEMBER_IDENTIFIER`. Dependency: none. Outcome: returns `Ok(LinuxSecretServiceSettings)` exposing all declared read-only accessors.
//!
//! Branches (`LinuxSecretServiceSettingsError::fmt` for `std::fmt::Display`):
//! - `BRANCH-SETTINGS-ERROR-DISPLAY-SECRET-FREE`: Condition: any `LinuxSecretServiceSettingsError` variant is formatted via `std::fmt::Display`. Decision: exhaustive `match` emits a deterministic diagnostic description naming only closed-set fields, byte offsets, and numeric bounds with zero raw untrusted strings or secret bytes (`CR-07`). Dependency: `LinuxSecretServiceSettingsField::name` and `WrappingKeyWidthClass::name` from [`credential_store_port::declaration`]. Outcome: writes a secret-free diagnostic string to the formatter.

mod admission;
mod interface;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test;

#[cfg(test)]
mod test_admission;

pub use admission::{
    admit_linux_secret_service_settings, admit_linux_secret_service_settings_bytes,
};
pub use interface::{
    AdmitLinuxSecretServiceSettingsBytesFn, AdmitLinuxSecretServiceSettingsDeps,
    AdmitLinuxSecretServiceSettingsFn, AdmitLinuxSecretServiceSettingsParams,
    AdmitLinuxSecretServiceSettingsReturn, DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_COLLECTION_LABEL,
    DEFAULT_KEYSTORE_NAMESPACE, DEFAULT_MAX_AUTHORIZED_PRINCIPALS, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_RETRY_BACKOFF_MILLIS, LinuxSecretServiceBackendMode, LinuxSecretServiceSettings,
    LinuxSecretServiceSettingsConstructorParams, LinuxSecretServiceSettingsError,
    LinuxSecretServiceSettingsField, LinuxSecretServiceSettingsSchemaVersion,
    MAX_CALL_DEADLINE_MILLIS, MAX_COLLECTION_LABEL_BYTES, MAX_MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_MILLIS, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_NODES, MEMBER_IDENTIFIER, MIN_CALL_DEADLINE_MILLIS,
    MIN_COLLECTION_LABEL_BYTES, MIN_MAX_RETRY_ATTEMPTS, MIN_RETRY_BACKOFF_MILLIS,
    SETTINGS_SCHEMA_VERSION_V1,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    LinuxSecretServiceSettingsConstructorParamsOverrides, build_linux_secret_service_settings,
    build_linux_secret_service_settings_constructor_params, malformed_settings_bytes_strategy,
    malformed_settings_value_strategy, valid_settings_json_strategy,
};

use std::collections::BTreeSet;

use credential_store_port::declaration::{
    CredentialStoreIdentifier, MAX_HOLDER_SCOPE_PRINCIPALS, MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
    MIN_HOLDER_SCOPE_PRINCIPALS, WrappingKeyWidthClass,
};

impl LinuxSecretServiceSettingsSchemaVersion {
    /// All closed schema version variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase snake-case spelling of this schema version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the distinct nonzero wire code of this schema version.
    #[must_use]
    pub const fn wire_code(self) -> u16 {
        match self {
            Self::V1 => SETTINGS_SCHEMA_VERSION_V1,
        }
    }

    /// Decodes a schema version from its exact canonical spelling without normalization.
    #[must_use]
    pub fn try_from_name(raw: &str) -> Option<Self> {
        match raw {
            "v1" => Some(Self::V1),
            _ => None,
        }
    }

    /// Decodes a schema version from its exact nonzero wire code.
    #[must_use]
    pub const fn try_from_wire_code(code: u16) -> Option<Self> {
        match code {
            SETTINGS_SCHEMA_VERSION_V1 => Some(Self::V1),
            _ => None,
        }
    }
}

impl LinuxSecretServiceBackendMode {
    /// All closed backend mode variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::DbusSecretService, Self::KernelKeyringFallback];

    /// Returns the canonical lowercase snake-case spelling of this backend mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DbusSecretService => "dbus_secret_service",
            Self::KernelKeyringFallback => "kernel_keyring_fallback",
        }
    }

    /// Returns the distinct nonzero wire code of this backend mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DbusSecretService => 1,
            Self::KernelKeyringFallback => 2,
        }
    }

    /// Decodes a backend mode from its exact canonical spelling without normalization.
    #[must_use]
    pub fn try_from_name(raw: &str) -> Option<Self> {
        match raw {
            "dbus_secret_service" => Some(Self::DbusSecretService),
            "kernel_keyring_fallback" => Some(Self::KernelKeyringFallback),
            _ => None,
        }
    }

    /// Decodes a backend mode from its exact nonzero wire code.
    #[must_use]
    pub const fn try_from_wire_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::DbusSecretService),
            2 => Some(Self::KernelKeyringFallback),
            _ => None,
        }
    }
}

impl LinuxSecretServiceSettingsField {
    /// All closed settings field variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 9] = [
        Self::SchemaVersion,
        Self::KeystoreNamespace,
        Self::CollectionLabel,
        Self::BackendMode,
        Self::MaxAuthorizedPrincipals,
        Self::CallDeadlineMillis,
        Self::MaxRetryAttempts,
        Self::RetryBackoffMillis,
        Self::AcceptedWrappingKeyWidths,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling of this field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::KeystoreNamespace => "keystore_namespace",
            Self::CollectionLabel => "collection_label",
            Self::BackendMode => "backend_mode",
            Self::MaxAuthorizedPrincipals => "max_authorized_principals",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
            Self::RetryBackoffMillis => "retry_backoff_millis",
            Self::AcceptedWrappingKeyWidths => "accepted_wrapping_key_widths",
        }
    }

    /// Returns the distinct nonzero wire code of this field.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1,
            Self::KeystoreNamespace => 2,
            Self::CollectionLabel => 3,
            Self::BackendMode => 4,
            Self::MaxAuthorizedPrincipals => 5,
            Self::CallDeadlineMillis => 6,
            Self::MaxRetryAttempts => 7,
            Self::RetryBackoffMillis => 8,
            Self::AcceptedWrappingKeyWidths => 9,
        }
    }

    /// Decodes a field identifier from its exact canonical JSON key spelling without normalization.
    #[must_use]
    pub fn try_from_name(raw: &str) -> Option<Self> {
        match raw {
            "schema_version" => Some(Self::SchemaVersion),
            "keystore_namespace" => Some(Self::KeystoreNamespace),
            "collection_label" => Some(Self::CollectionLabel),
            "backend_mode" => Some(Self::BackendMode),
            "max_authorized_principals" => Some(Self::MaxAuthorizedPrincipals),
            "call_deadline_millis" => Some(Self::CallDeadlineMillis),
            "max_retry_attempts" => Some(Self::MaxRetryAttempts),
            "retry_backoff_millis" => Some(Self::RetryBackoffMillis),
            "accepted_wrapping_key_widths" => Some(Self::AcceptedWrappingKeyWidths),
            _ => None,
        }
    }

    /// Decodes a field identifier from its exact nonzero wire code.
    #[must_use]
    pub const fn try_from_wire_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::SchemaVersion),
            2 => Some(Self::KeystoreNamespace),
            3 => Some(Self::CollectionLabel),
            4 => Some(Self::BackendMode),
            5 => Some(Self::MaxAuthorizedPrincipals),
            6 => Some(Self::CallDeadlineMillis),
            7 => Some(Self::MaxRetryAttempts),
            8 => Some(Self::RetryBackoffMillis),
            9 => Some(Self::AcceptedWrappingKeyWidths),
            _ => None,
        }
    }
}

impl LinuxSecretServiceSettings {
    /// Validates operational bounds and constructs an immutable [`LinuxSecretServiceSettings`] record.
    pub fn try_new(
        params: LinuxSecretServiceSettingsConstructorParams,
    ) -> AdmitLinuxSecretServiceSettingsReturn {
        if params.keystore_namespace.is_empty() {
            return Err(LinuxSecretServiceSettingsError::EmptyKeystoreNamespace);
        }
        if params.keystore_namespace.len() > MAX_KEYSTORE_NAMESPACE_LABEL_BYTES {
            return Err(
                LinuxSecretServiceSettingsError::KeystoreNamespaceExceedsMaximum {
                    actual_byte_length: params.keystore_namespace.len(),
                    max_byte_length: MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
                },
            );
        }
        if let Some((byte_offset, &offending_byte)) = params
            .keystore_namespace
            .as_bytes()
            .iter()
            .enumerate()
            .find(|(_, byte)| !(0x21..=0x7E).contains(*byte))
        {
            return Err(
                LinuxSecretServiceSettingsError::InvalidKeystoreNamespaceByte {
                    byte_offset,
                    offending_byte,
                },
            );
        }
        if params.collection_label.is_empty() {
            return Err(LinuxSecretServiceSettingsError::EmptyCollectionLabel);
        }
        if params.collection_label.len() > MAX_COLLECTION_LABEL_BYTES {
            return Err(
                LinuxSecretServiceSettingsError::CollectionLabelExceedsMaximum {
                    actual_byte_length: params.collection_label.len(),
                    max_byte_length: MAX_COLLECTION_LABEL_BYTES,
                },
            );
        }
        if let Some((byte_offset, &offending_byte)) = params
            .collection_label
            .as_bytes()
            .iter()
            .enumerate()
            .find(|(_, byte)| !(0x21..=0x7E).contains(*byte) || **byte == b'/' || **byte == b'\\')
        {
            return Err(
                LinuxSecretServiceSettingsError::InvalidCollectionLabelByte {
                    byte_offset,
                    offending_byte,
                },
            );
        }
        if !(MIN_HOLDER_SCOPE_PRINCIPALS..=MAX_HOLDER_SCOPE_PRINCIPALS)
            .contains(&params.max_authorized_principals)
        {
            return Err(
                LinuxSecretServiceSettingsError::MaxAuthorizedPrincipalsOutOfRange {
                    actual: u64::try_from(params.max_authorized_principals).unwrap_or(u64::MAX),
                    min: MIN_HOLDER_SCOPE_PRINCIPALS,
                    max: MAX_HOLDER_SCOPE_PRINCIPALS,
                },
            );
        }
        if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
            .contains(&params.call_deadline_millis)
        {
            return Err(
                LinuxSecretServiceSettingsError::CallDeadlineMillisOutOfRange {
                    actual_millis: params.call_deadline_millis,
                    min_millis: MIN_CALL_DEADLINE_MILLIS,
                    max_millis: MAX_CALL_DEADLINE_MILLIS,
                },
            );
        }
        if params.max_retry_attempts > MAX_MAX_RETRY_ATTEMPTS {
            return Err(
                LinuxSecretServiceSettingsError::MaxRetryAttemptsOutOfRange {
                    actual: u64::from(params.max_retry_attempts),
                    min: MIN_MAX_RETRY_ATTEMPTS,
                    max: MAX_MAX_RETRY_ATTEMPTS,
                },
            );
        }
        if !(MIN_RETRY_BACKOFF_MILLIS..=MAX_RETRY_BACKOFF_MILLIS)
            .contains(&params.retry_backoff_millis)
        {
            return Err(
                LinuxSecretServiceSettingsError::RetryBackoffMillisOutOfRange {
                    actual_millis: params.retry_backoff_millis,
                    min_millis: MIN_RETRY_BACKOFF_MILLIS,
                    max_millis: MAX_RETRY_BACKOFF_MILLIS,
                },
            );
        }
        let Some(total_backoff_millis) =
            u64::from(params.max_retry_attempts).checked_mul(params.retry_backoff_millis)
        else {
            return Err(
                LinuxSecretServiceSettingsError::RetryBudgetExceedsCallDeadline {
                    total_backoff_millis: u64::MAX,
                    call_deadline_millis: params.call_deadline_millis,
                },
            );
        };
        if total_backoff_millis > params.call_deadline_millis {
            return Err(
                LinuxSecretServiceSettingsError::RetryBudgetExceedsCallDeadline {
                    total_backoff_millis,
                    call_deadline_millis: params.call_deadline_millis,
                },
            );
        }
        if params.accepted_wrapping_key_widths.is_empty() {
            return Err(LinuxSecretServiceSettingsError::EmptyAcceptedWrappingKeyWidths);
        }
        Ok(Self {
            schema_version: params.schema_version,
            keystore_namespace: params.keystore_namespace,
            collection_label: params.collection_label,
            backend_mode: params.backend_mode,
            max_authorized_principals: params.max_authorized_principals,
            call_deadline_millis: params.call_deadline_millis,
            max_retry_attempts: params.max_retry_attempts,
            retry_backoff_millis: params.retry_backoff_millis,
            accepted_wrapping_key_widths: params.accepted_wrapping_key_widths,
        })
    }

    /// Returns the non-configurable Linux Secret Service adapter member identifier.
    #[must_use]
    pub const fn member_identifier(&self) -> CredentialStoreIdentifier {
        MEMBER_IDENTIFIER
    }

    /// Returns the admitted configuration document schema version.
    #[must_use]
    pub const fn schema_version(&self) -> LinuxSecretServiceSettingsSchemaVersion {
        self.schema_version
    }

    /// Returns the validated visible-ASCII keystore namespace label.
    #[must_use]
    pub fn keystore_namespace(&self) -> &str {
        &self.keystore_namespace
    }

    /// Returns the validated D-Bus collection label.
    #[must_use]
    pub fn collection_label(&self) -> &str {
        &self.collection_label
    }

    /// Returns the admitted Linux Secret Service backend mode.
    #[must_use]
    pub const fn backend_mode(&self) -> LinuxSecretServiceBackendMode {
        self.backend_mode
    }

    /// Returns the validated holder-scope principal allowlist ceiling.
    #[must_use]
    pub const fn max_authorized_principals(&self) -> usize {
        self.max_authorized_principals
    }

    /// Returns the validated per-call deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Returns the validated maximum retry attempts.
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }

    /// Returns the validated per-retry backoff delay in milliseconds.
    #[must_use]
    pub const fn retry_backoff_millis(&self) -> u64 {
        self.retry_backoff_millis
    }

    /// Returns the non-empty set of accepted symmetric wrapping-key widths.
    #[must_use]
    pub const fn accepted_wrapping_key_widths(&self) -> &BTreeSet<WrappingKeyWidthClass> {
        &self.accepted_wrapping_key_widths
    }
}
