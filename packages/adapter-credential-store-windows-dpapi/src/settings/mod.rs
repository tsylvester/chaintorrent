//! Holder-scoped Windows DPAPI namespace, entropy-scope, and call-deadline settings admission over [`credential_store_port::declaration`].
//!
//! This leaf adapter-settings folder narrows untrusted UTF-8 JSON byte documents and `serde_json::Value` configuration documents into a validated `WindowsDpapiSettings` configuration record before the composition-root DAG fold, enforcing pre-parse byte, depth, and node ceilings, duplicate-field and unknown-field refusal, declared operational bounds and fail-closed defaults, and secret-free configuration refusals with zero sibling-folder or process-boundary dependencies.
//! Production code in this folder derives zero `Default`, holds zero `Arc` or `Rc` handles, emits zero `tracing` calls (adapter instrumentation lives exclusively in `crate::adapter`), and forbids `unsafe` (`#![forbid(unsafe_code)]`).
//!
//! Requirements:
//! - `XA-01`
//! - `IW-04`
//! - `CR-07`
//!
//! Architectural surface and owned types:
//! - Non-configurable Windows DPAPI adapter constants (fixed by this adapter package rather than exposed as configuration keys, so neither cross-OS selection mismatches nor protocol-weakening overrides can be constructed):
//!   - `ADAPTER_IDENTIFIER: CredentialStoreIdentifier = CredentialStoreIdentifier::WindowsDpapi` from [`credential_store_port::declaration`].
//!   - `WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION: u32 = 1` (admitted settings-document schema version).
//!   - `WINDOWS_DPAPI_PROMPT_SUPPRESSED: bool = true` (headless daemon `CRYPTPROTECT_UI_FORBIDDEN` posture preventing interactive OS modal prompts).
//!   - `WINDOWS_DPAPI_CURRENT_USER_ONLY: bool = true` (user-scoped DPAPI protection excluding `CRYPTPROTECT_LOCAL_MACHINE` so non-holder local accounts cannot unprotect wrapping keys under `IW-04`).
//!   - `WINDOWS_DPAPI_ZEROIZE_PLAINTEXT_ON_DROP: bool = true` (mandatory zeroization of unprotected DPAPI wrapping-key buffers under `CR-07`).
//!   - `WINDOWS_DPAPI_ALLOW_MEMORY_ONLY_PERSISTENCE: bool = false` (prohibits persisting decrypted credentials or piece-group keys in DPAPI storage under `IW-04` and `CR-07`).
//! - Pre-parse JSON intake ceilings and fuzz-budget constants (`XA-01`):
//!   - `MAX_SETTINGS_JSON_BYTES: usize = 4_096` (maximum raw UTF-8 JSON byte length admitted prior to `serde_json` parsing and maximum encoded byte budget on `serde_json::Value` entry; fits all nine settings fields with bounded labels while preventing unbounded allocation).
//!   - `MAX_SETTINGS_JSON_DEPTH: usize = 4` (maximum JSON container nesting depth; bounds recursive traversal on untrusted documents).
//!   - `MAX_SETTINGS_JSON_NODES: usize = 64` (maximum JSON value nodes traversed across an input document; prevents wide-object or wide-array CPU exhaustion).
//!   - `MAX_FUZZ_INPUT_BYTES: usize = 8_192` (strictly greater than `MAX_SETTINGS_JSON_BYTES` so coverage-guided fuzzing exercises both in-bound documents and oversized pre-parse refusals).
//!   - `MAX_FUZZ_RUNS: u64 = 100_000` and `MAX_FUZZ_DURATION_SECS: u64 = 60` (bounded fuzz execution limits per run, whichever ceiling is reached earlier).
//! - Operational bounds and fail-closed defaults:
//!   - `keystore_namespace`: visible ASCII `0x21..=0x7E`, byte length within `MIN_KEYSTORE_NAMESPACE_LABEL_BYTES..=MAX_KEYSTORE_NAMESPACE_LABEL_BYTES` (`1..=128` from [`credential_store_port::declaration`]); `DEFAULT_KEYSTORE_NAMESPACE: &str = "chaintorrent.windows_dpapi.wrapping_keys"`.
//!   - `entropy_scope`: closed `DpapiEntropyScope`; `DEFAULT_ENTROPY_SCOPE: DpapiEntropyScope = DpapiEntropyScope::HolderNamespaceAndSlot`.
//!   - `entropy_label`: non-secret DPAPI `pOptionalEntropy` domain-separation label in visible ASCII `0x21..=0x7E`, byte length within `MIN_DPAPI_ENTROPY_LABEL_BYTES..=MAX_DPAPI_ENTROPY_LABEL_BYTES` (`1..=128`); `DEFAULT_ENTROPY_LABEL: &str = "chaintorrent.dpapi.entropy.v1"`.
//!   - `max_authorized_principals`: bounded principal allowlist ceiling within `MIN_HOLDER_SCOPE_PRINCIPALS..=MAX_HOLDER_SCOPE_PRINCIPALS` (`1..=64` from [`credential_store_port::declaration`]); `DEFAULT_MAX_AUTHORIZED_PRINCIPALS: usize = 1` (single-holder least-authority default under `IW-04`).
//!   - `call_deadline_millis`: per-call DPAPI operation timeout in milliseconds within `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS` (`100..=30_000`); `DEFAULT_CALL_DEADLINE_MILLIS: u64 = 5_000`.
//!   - `max_retry_attempts`: bounded retry count for transient DPAPI contention within `MIN_RETRY_ATTEMPTS..=MAX_RETRY_ATTEMPTS` (`0..=5`); `DEFAULT_MAX_RETRY_ATTEMPTS: u8 = 2`.
//!   - `retry_base_backoff_millis`: base exponential backoff delay in milliseconds within `MIN_RETRY_BASE_BACKOFF_MILLIS..=MAX_RETRY_BASE_BACKOFF_MILLIS` (`10..=2_000`); `DEFAULT_RETRY_BASE_BACKOFF_MILLIS: u64 = 50`.
//!   - `retry_max_backoff_millis`: maximum exponential backoff ceiling in milliseconds within `MIN_RETRY_MAX_BACKOFF_MILLIS..=MAX_RETRY_MAX_BACKOFF_MILLIS` (`50..=10_000`); `DEFAULT_RETRY_MAX_BACKOFF_MILLIS: u64 = 500`.
//!   - Cross-field timing invariants: `retry_base_backoff_millis <= retry_max_backoff_millis` and `retry_max_backoff_millis <= call_deadline_millis` so no backoff interval exceeds its ceiling or the overall call deadline.
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero `Default`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, distinct nonzero `const fn wire_code(self) -> u8` (`1_u8..=N_u8` so zeroed bytes never alias a valid discriminant), `try_from_name(&str)`, and `try_from_wire_code(u8)`:
//!   - `DpapiEntropyScope` (`HolderNamespaceAndSlot`, `HolderNamespaceSlotAndPrincipalProfile`; `ALL: [Self; 2]`; spellings `"holder_namespace_and_slot"`, `"holder_namespace_slot_and_principal_profile"`; wire codes `1_u8`, `2_u8`), with `DpapiEntropyScopeAdmissionReturn = Result<DpapiEntropyScope, WindowsDpapiSettingsError>`.
//!     Rationale: both variants bind DPAPI optional entropy to the admitted holder namespace and wrapping-key slot rather than permitting unauthenticated or zero-entropy DPAPI blobs (`IW-04`).
//!   - `WindowsDpapiSettingsField` (`SchemaVersion`, `KeystoreNamespace`, `EntropyScope`, `EntropyLabel`, `MaxAuthorizedPrincipals`, `CallDeadlineMillis`, `MaxRetryAttempts`, `RetryBaseBackoffMillis`, `RetryMaxBackoffMillis`; `ALL: [Self; 9]`; spellings `"schema_version"`, `"keystore_namespace"`, `"entropy_scope"`, `"entropy_label"`, `"max_authorized_principals"`, `"call_deadline_millis"`, `"max_retry_attempts"`, `"retry_base_backoff_millis"`, `"retry_max_backoff_millis"`; wire codes `1_u8..=9_u8`), with `WindowsDpapiSettingsFieldAdmissionReturn = Result<WindowsDpapiSettingsField, WindowsDpapiSettingsError>`.
//! - Admitted settings record and standalone four-slot validating signatures (`interface.rs`, `mod.rs`):
//!   - `WindowsDpapiSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero `Default`) holding private validated fields `schema_version`, `keystore_namespace`, `entropy_scope`, `entropy_label`, `max_authorized_principals`, `call_deadline_millis`, `max_retry_attempts`, `retry_base_backoff_millis`, and `retry_max_backoff_millis`.
//!   - Exposes explicit constructor `WindowsDpapiSettings::fail_closed_defaults() -> Self` and read-only accessors `adapter_identifier(&self) -> CredentialStoreIdentifier` (returning `ADAPTER_IDENTIFIER`), `schema_version(&self) -> u32`, `keystore_namespace(&self) -> &str`, `entropy_scope(&self) -> DpapiEntropyScope`, `entropy_label(&self) -> &str`, `max_authorized_principals(&self) -> usize`, `call_deadline_millis(&self) -> u64`, `max_retry_attempts(&self) -> u8`, `retry_base_backoff_millis(&self) -> u64`, and `retry_max_backoff_millis(&self) -> u64`.
//!   - Fieldless four-slot parameter structs `AdmitWindowsDpapiSettingsDeps` and `AdmitWindowsDpapiSettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; zero `Default`; `deps` holds zero handles because settings admission invokes no port and `params` is fieldless because all bounds and defaults are declared constants).
//!   - Return and function-pointer aliases: `AdmitWindowsDpapiSettingsSuccessReturn = WindowsDpapiSettings`, `AdmitWindowsDpapiSettingsErrorReturn = WindowsDpapiSettingsError`, `AdmitWindowsDpapiSettingsReturn = Result<AdmitWindowsDpapiSettingsSuccessReturn, AdmitWindowsDpapiSettingsErrorReturn>`, `AdmitWindowsDpapiSettingsFn = fn(&AdmitWindowsDpapiSettingsDeps, AdmitWindowsDpapiSettingsParams, serde_json::Value) -> AdmitWindowsDpapiSettingsReturn`, and `AdmitWindowsDpapiSettingsBytesFn = fn(&AdmitWindowsDpapiSettingsDeps, AdmitWindowsDpapiSettingsParams, &[u8]) -> AdmitWindowsDpapiSettingsReturn`.
//!   - Validating entry functions: `admit_windows_dpapi_settings(deps: &AdmitWindowsDpapiSettingsDeps, params: AdmitWindowsDpapiSettingsParams, payload: serde_json::Value) -> AdmitWindowsDpapiSettingsReturn` and `admit_windows_dpapi_settings_bytes(deps: &AdmitWindowsDpapiSettingsDeps, params: AdmitWindowsDpapiSettingsParams, payload: &[u8]) -> AdmitWindowsDpapiSettingsReturn`.
//! - Distinct pre-fold configuration refusal `WindowsDpapiSettingsError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; zero `Arc`/`Rc`, zero secret bytes, and zero echoed untrusted input strings under `CR-07`):
//!   - Pre-parse and structural variants: `InputBytesExceedMaximum { actual_byte_length: usize, max_byte_length: usize }`, `MalformedJsonDocument`, `DuplicateSettingsField { field: WindowsDpapiSettingsField }`, `JsonDepthExceedsMaximum { max_depth: usize }`, `JsonNodeCountExceedsMaximum { max_nodes: usize }`, `NonObjectSettingsDocument`, and `UnknownSettingsField`.
//!   - Closed-set admission variants: `UnknownEntropyScopeName`, `UnknownEntropyScopeWireCode { wire_code: u8 }`, `UnknownSettingsFieldName`, and `UnknownSettingsFieldWireCode { wire_code: u8 }`.
//!   - Schema, type, and label variants: `InvalidFieldType { field: WindowsDpapiSettingsField }`, `UnsupportedSchemaVersion { actual: u32, expected: u32 }`, `EmptyLabel { field: WindowsDpapiSettingsField }`, `LabelExceedsMaximum { field: WindowsDpapiSettingsField, actual_byte_length: usize, max_byte_length: usize }`, and `InvalidLabelByte { field: WindowsDpapiSettingsField, byte_offset: usize, offending_byte: u8 }`.
//!   - Numeric bound and cross-field variants: `PrincipalLimitOutOfBounds { actual: usize, min: usize, max: usize }`, `CallDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryAttemptsOutOfBounds { actual: u8, min: u8, max: u8 }`, `RetryBaseBackoffOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryMaxBackoffOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryBaseExceedsMaxBackoff { base_millis: u64, max_millis: u64 }`, and `RetryMaxBackoffExceedsCallDeadline { max_backoff_millis: u64, call_deadline_millis: u64 }`.
//! - Test-support builders and shrinking malformed-settings generators behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`):
//!   - `#[derive(Default)]` `WindowsDpapiSettingsOverrides` and `build_windows_dpapi_settings`, `build_admit_windows_dpapi_settings_deps`, `build_admit_windows_dpapi_settings_params`, `build_valid_windows_dpapi_settings_json`, and `build_valid_windows_dpapi_settings_bytes`.
//!   - Seeded `proptest` shrinking generators `malformed_windows_dpapi_settings_bytes_strategy` and `malformed_windows_dpapi_settings_value_strategy` covering every pre-parse, structural, unknown-field, duplicate-field, type, label, enum, bound, and cross-field refusal class.
//! - Coverage-guided fuzz target contract (`fuzz/fuzz_targets/settings.rs` and `fuzz/Cargo.toml`):
//!   - Maximum input length `MAX_FUZZ_INPUT_BYTES` (`8_192`, strictly above `MAX_SETTINGS_JSON_BYTES = 4_096`) and bounded execution budget `MAX_FUZZ_RUNS` (`100_000`) or `MAX_FUZZ_DURATION_SECS` (`60`), whichever limit is reached earlier.
//!   - Cadence: executed solely by `orchestrate`-dispatched `run-checks` on initial folder build completion, on any settings-contract revision, and during pre-release verification; never invoked inside routine unit tests or `implement`/`revise` runs.
//!   - Coverage: seeded from `malformed_windows_dpapi_settings_bytes_strategy` and `malformed_windows_dpapi_settings_value_strategy`, exercising `admit_windows_dpapi_settings_bytes`, `admit_windows_dpapi_settings`, `DpapiEntropyScope::try_from_name`, `DpapiEntropyScope::try_from_wire_code`, `WindowsDpapiSettingsField::try_from_name`, and `WindowsDpapiSettingsField::try_from_wire_code` with zero panics, zero secret or untrusted-text leakage in `Display`/`Debug`, and persisted minimized regression fixtures replayed deterministically by `test.rs`.
//!
//! Branches (closed-set canonical `Ord`, `ALL`, `name`, `wire_code`, `try_from_name`, and `try_from_wire_code`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` across `DpapiEntropyScope` and `WindowsDpapiSettingsField` is compared across adjacent pairs and `BTreeSet` insertion. Decision: derived `Ord` ranks every variant in strictly ascending `ALL` and `wire_code` order (`1_u8..=N_u8`). Dependency: `Ord::cmp` and each closed set's `wire_code`. Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero wire codes.
//! - `BRANCH-ENTROPY-SCOPE-SPELLING-AND-CODE`: Condition: any `DpapiEntropyScope` variant is queried via `name(self)` or `wire_code(self)`. Decision: exhaustive `match` maps `HolderNamespaceAndSlot` to `("holder_namespace_and_slot", 1_u8)` and `HolderNamespaceSlotAndPrincipalProfile` to `("holder_namespace_slot_and_principal_profile", 2_u8)`. Dependency: none. Outcome: returns the variant's distinct canonical spelling or nonzero `u8` wire code.
//! - `BRANCH-ENTROPY-SCOPE-TRY-FROM-NAME-VALID`: Condition: `raw_name` equals `"holder_namespace_and_slot"` or `"holder_namespace_slot_and_principal_profile"`. Decision: exact spelling match admits the corresponding `DpapiEntropyScope` variant. Dependency: none. Outcome: returns `Ok(DpapiEntropyScope)`.
//! - `BRANCH-ENTROPY-SCOPE-TRY-FROM-NAME-UNKNOWN`: Condition: `raw_name` matches no `DpapiEntropyScope` spelling. Decision: refuses unrecognized entropy-scope text without echoing untrusted input (`XA-01`, `CR-07`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::UnknownEntropyScopeName)`.
//! - `BRANCH-ENTROPY-SCOPE-TRY-FROM-WIRE-CODE-VALID`: Condition: `raw_code` equals `1_u8` or `2_u8`. Decision: exhaustive `match` admits `HolderNamespaceAndSlot` or `HolderNamespaceSlotAndPrincipalProfile`. Dependency: none. Outcome: returns `Ok(DpapiEntropyScope)`.
//! - `BRANCH-ENTROPY-SCOPE-TRY-FROM-WIRE-CODE-UNKNOWN`: Condition: `raw_code` is neither `1_u8` nor `2_u8` (including `0_u8`). Decision: refuses unrecognized wire code (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::UnknownEntropyScopeWireCode { wire_code: raw_code })`.
//! - `BRANCH-SETTINGS-FIELD-SPELLING-AND-CODE`: Condition: any `WindowsDpapiSettingsField` variant is queried via `name(self)` or `wire_code(self)`. Decision: exhaustive `match` maps each of the nine variants to its distinct lowercase snake-case `&'static str` spelling and nonzero `u8` wire code in `1_u8..=9_u8`. Dependency: none. Outcome: returns the variant's distinct canonical spelling or nonzero `u8` wire code.
//! - `BRANCH-SETTINGS-FIELD-TRY-FROM-NAME-VALID`: Condition: `raw_name` equals one of the nine canonical `WindowsDpapiSettingsField` spellings. Decision: exact spelling match admits the corresponding `WindowsDpapiSettingsField` variant. Dependency: none. Outcome: returns `Ok(WindowsDpapiSettingsField)`.
//! - `BRANCH-SETTINGS-FIELD-TRY-FROM-NAME-UNKNOWN`: Condition: `raw_name` matches no `WindowsDpapiSettingsField` spelling. Decision: refuses unrecognized field name without echoing untrusted text (`XA-01`, `CR-07`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::UnknownSettingsFieldName)`.
//! - `BRANCH-SETTINGS-FIELD-TRY-FROM-WIRE-CODE-VALID`: Condition: `raw_code` lies in `1_u8..=9_u8`. Decision: exhaustive `match` admits the corresponding `WindowsDpapiSettingsField` variant. Dependency: none. Outcome: returns `Ok(WindowsDpapiSettingsField)`.
//! - `BRANCH-SETTINGS-FIELD-TRY-FROM-WIRE-CODE-UNKNOWN`: Condition: `raw_code` lies outside `1_u8..=9_u8` (including `0_u8`). Decision: refuses unrecognized field wire code (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::UnknownSettingsFieldWireCode { wire_code: raw_code })`.
//!
//! Branches (`WindowsDpapiSettings::fail_closed_defaults`):
//! - `BRANCH-SETTINGS-FAIL-CLOSED-DEFAULTS`: Condition: `WindowsDpapiSettings::fail_closed_defaults()` is called. Decision: constructs `WindowsDpapiSettings` populated with `WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION`, `DEFAULT_KEYSTORE_NAMESPACE`, `DEFAULT_ENTROPY_SCOPE`, `DEFAULT_ENTROPY_LABEL`, `DEFAULT_MAX_AUTHORIZED_PRINCIPALS`, `DEFAULT_CALL_DEADLINE_MILLIS`, `DEFAULT_MAX_RETRY_ATTEMPTS`, `DEFAULT_RETRY_BASE_BACKOFF_MILLIS`, and `DEFAULT_RETRY_MAX_BACKOFF_MILLIS`. Dependency: none. Outcome: returns a valid fail-closed `WindowsDpapiSettings` whose `adapter_identifier()` equals `ADAPTER_IDENTIFIER`.
//!
//! Branches (`admit_windows_dpapi_settings_bytes`):
//! - `BRANCH-ADMIT-BYTES-OVERSIZED-REFUSED`: Condition: `payload.len() > MAX_SETTINGS_JSON_BYTES` (`4_096`). Decision: refuses oversized raw bytes prior to UTF-8 or JSON parsing (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::InputBytesExceedMaximum { actual_byte_length: payload.len(), max_byte_length: MAX_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-BYTES-MALFORMED-JSON`: Condition: `payload.len() <= MAX_SETTINGS_JSON_BYTES` and `payload` is invalid UTF-8, syntactically invalid JSON, or carries trailing non-whitespace bytes. Decision: streaming bounded JSON parser rejects malformed input (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::MalformedJsonDocument)`.
//! - `BRANCH-ADMIT-BYTES-DEPTH-EXCEEDED`: Condition: `payload.len() <= MAX_SETTINGS_JSON_BYTES` and streaming JSON container nesting exceeds `MAX_SETTINGS_JSON_DEPTH` (`4`). Decision: streaming bounded JSON parser aborts recursion before deep tree construction (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::JsonDepthExceedsMaximum { max_depth: MAX_SETTINGS_JSON_DEPTH })`.
//! - `BRANCH-ADMIT-BYTES-NODE-COUNT-EXCEEDED`: Condition: `payload.len() <= MAX_SETTINGS_JSON_BYTES`, nesting stays within `MAX_SETTINGS_JSON_DEPTH`, and total parsed JSON value nodes exceed `MAX_SETTINGS_JSON_NODES` (`64`). Decision: streaming bounded JSON parser aborts before allocating excess nodes (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::JsonNodeCountExceedsMaximum { max_nodes: MAX_SETTINGS_JSON_NODES })`.
//! - `BRANCH-ADMIT-BYTES-UNKNOWN-FIELD`: Condition: top-level JSON object within byte, depth, and node bounds contains a key rejected by `WindowsDpapiSettingsField::try_from_name`. Decision: refuses unknown configuration key without echoing untrusted key text (`XA-01`, `CR-07`). Dependency: `WindowsDpapiSettingsField::try_from_name`. Outcome: returns `Err(WindowsDpapiSettingsError::UnknownSettingsField)`.
//! - `BRANCH-ADMIT-BYTES-DUPLICATE-FIELD`: Condition: top-level JSON object within byte, depth, and node bounds contains a recognized `WindowsDpapiSettingsField` more than once. Decision: refuses duplicate key before `serde_json::Map` overwrite can mask conflicting configuration values (`XA-01`). Dependency: `WindowsDpapiSettingsField::try_from_name`. Outcome: returns `Err(WindowsDpapiSettingsError::DuplicateSettingsField { field })`.
//! - `BRANCH-ADMIT-BYTES-DELEGATE-VALUE`: Condition: `payload` satisfies pre-parse byte, syntax, depth, node-count, known-key, and unique-key checks and produces a `serde_json::Value`. Decision: delegates value validation and default population to `admit_windows_dpapi_settings(deps, params, value)`. Dependency: `admit_windows_dpapi_settings`. Outcome: returns the `AdmitWindowsDpapiSettingsReturn` produced by `admit_windows_dpapi_settings` unchanged.
//!
//! Branches (`admit_windows_dpapi_settings`):
//! - `BRANCH-ADMIT-VALUE-DEPTH-EXCEEDED`: Condition: `payload` container nesting depth exceeds `MAX_SETTINGS_JSON_DEPTH` (`4`). Decision: bounded structural scan rejects over-nested `serde_json::Value` before field extraction (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::JsonDepthExceedsMaximum { max_depth: MAX_SETTINGS_JSON_DEPTH })`.
//! - `BRANCH-ADMIT-VALUE-NODE-COUNT-EXCEEDED`: Condition: `payload` depth is within `MAX_SETTINGS_JSON_DEPTH` and total JSON value nodes exceed `MAX_SETTINGS_JSON_NODES` (`64`). Decision: bounded structural scan rejects wide `serde_json::Value` trees (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::JsonNodeCountExceedsMaximum { max_nodes: MAX_SETTINGS_JSON_NODES })`.
//! - `BRANCH-ADMIT-VALUE-SERIALIZED-BYTES-EXCEEDED`: Condition: `payload` satisfies depth and node bounds and its serialized UTF-8 JSON byte length exceeds `MAX_SETTINGS_JSON_BYTES` (`4_096`). Decision: bounded size measurement refuses oversized in-memory `serde_json::Value` documents (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::InputBytesExceedMaximum { actual_byte_length, max_byte_length: MAX_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-VALUE-NON-OBJECT`: Condition: `payload` passes depth, node, and byte ceilings and is not `serde_json::Value::Object`. Decision: rejects non-object configuration documents (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::NonObjectSettingsDocument)`.
//! - `BRANCH-ADMIT-VALUE-UNKNOWN-FIELD`: Condition: `payload` is a `serde_json::Value::Object` containing any key rejected by `WindowsDpapiSettingsField::try_from_name`. Decision: rejects unrecognized settings keys fail-closed without echoing untrusted text (`XA-01`, `CR-07`). Dependency: `WindowsDpapiSettingsField::try_from_name`. Outcome: returns `Err(WindowsDpapiSettingsError::UnknownSettingsField)`.
//! - `BRANCH-ADMIT-VALUE-INVALID-FIELD-TYPE`: Condition: a present recognized `WindowsDpapiSettingsField` holds a JSON value whose type or integer range does not match the field's declared Rust type (`u32`, `String`, `usize`, `u64`, or `u8`, including `null`, floats, booleans, arrays, objects, or negative/overflowing integers). Decision: rejects type-mismatched field value (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::InvalidFieldType { field })`.
//! - `BRANCH-ADMIT-VALUE-UNSUPPORTED-SCHEMA-VERSION`: Condition: `schema_version` is present as a valid `u32` unequal to `WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION` (`1`). Decision: rejects unsupported settings schema version fail-closed (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::UnsupportedSchemaVersion { actual, expected: WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION })`.
//! - `BRANCH-ADMIT-VALUE-EMPTY-LABEL`: Condition: `keystore_namespace` or `entropy_label` is present as an empty JSON string `""`. Decision: refuses empty namespace or entropy label (`XA-01`, `IW-04`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::EmptyLabel { field })`.
//! - `BRANCH-ADMIT-VALUE-LABEL-EXCEEDS-MAX`: Condition: `keystore_namespace` exceeds `MAX_KEYSTORE_NAMESPACE_LABEL_BYTES` (`128`) or `entropy_label` exceeds `MAX_DPAPI_ENTROPY_LABEL_BYTES` (`128`). Decision: refuses oversized label above its declared byte ceiling (`XA-01`, `IW-04`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::LabelExceedsMaximum { field, actual_byte_length, max_byte_length })`.
//! - `BRANCH-ADMIT-VALUE-INVALID-LABEL-BYTE`: Condition: `keystore_namespace` or `entropy_label` is within declared length bounds and contains any byte outside visible ASCII `0x21..=0x7E`. Decision: rejects whitespace, control, or non-ASCII bytes at the earliest offending byte offset (`XA-01`, `IW-04`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::InvalidLabelByte { field, byte_offset, offending_byte })`.
//! - `BRANCH-ADMIT-VALUE-UNKNOWN-ENTROPY-SCOPE`: Condition: `entropy_scope` is present as a JSON string rejected by `DpapiEntropyScope::try_from_name`. Decision: refuses unrecognized DPAPI entropy scope without echoing untrusted text (`XA-01`, `IW-04`, `CR-07`). Dependency: `DpapiEntropyScope::try_from_name`. Outcome: returns `Err(WindowsDpapiSettingsError::UnknownEntropyScopeName)`.
//! - `BRANCH-ADMIT-VALUE-PRINCIPAL-LIMIT-OUT-OF-BOUNDS`: Condition: `max_authorized_principals` is present as a `usize` outside `MIN_HOLDER_SCOPE_PRINCIPALS..=MAX_HOLDER_SCOPE_PRINCIPALS` (`1..=64`). Decision: refuses zero or excessive holder-principal allowlist ceiling (`XA-01`, `IW-04`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::PrincipalLimitOutOfBounds { actual, min: MIN_HOLDER_SCOPE_PRINCIPALS, max: MAX_HOLDER_SCOPE_PRINCIPALS })`.
//! - `BRANCH-ADMIT-VALUE-CALL-DEADLINE-OUT-OF-BOUNDS`: Condition: `call_deadline_millis` is present as a `u64` outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS` (`100..=30_000`). Decision: refuses call deadline below minimum or above maximum ceiling (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::CallDeadlineOutOfBounds { actual_millis, min_millis: MIN_CALL_DEADLINE_MILLIS, max_millis: MAX_CALL_DEADLINE_MILLIS })`.
//! - `BRANCH-ADMIT-VALUE-RETRY-ATTEMPTS-OUT-OF-BOUNDS`: Condition: `max_retry_attempts` is present as a `u8` outside `MIN_RETRY_ATTEMPTS..=MAX_RETRY_ATTEMPTS` (`0..=5`). Decision: refuses unbounded or excessive retry count (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::RetryAttemptsOutOfBounds { actual, min: MIN_RETRY_ATTEMPTS, max: MAX_RETRY_ATTEMPTS })`.
//! - `BRANCH-ADMIT-VALUE-RETRY-BASE-BACKOFF-OUT-OF-BOUNDS`: Condition: `retry_base_backoff_millis` is present as a `u64` outside `MIN_RETRY_BASE_BACKOFF_MILLIS..=MAX_RETRY_BASE_BACKOFF_MILLIS` (`10..=2_000`). Decision: refuses base retry backoff outside declared bounds (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::RetryBaseBackoffOutOfBounds { actual_millis, min_millis: MIN_RETRY_BASE_BACKOFF_MILLIS, max_millis: MAX_RETRY_BASE_BACKOFF_MILLIS })`.
//! - `BRANCH-ADMIT-VALUE-RETRY-MAX-BACKOFF-OUT-OF-BOUNDS`: Condition: `retry_max_backoff_millis` is present as a `u64` outside `MIN_RETRY_MAX_BACKOFF_MILLIS..=MAX_RETRY_MAX_BACKOFF_MILLIS` (`50..=10_000`). Decision: refuses maximum retry backoff outside declared bounds (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::RetryMaxBackoffOutOfBounds { actual_millis, min_millis: MIN_RETRY_MAX_BACKOFF_MILLIS, max_millis: MAX_RETRY_MAX_BACKOFF_MILLIS })`.
//! - `BRANCH-ADMIT-VALUE-RETRY-BASE-EXCEEDS-MAX`: Condition: resolved `retry_base_backoff_millis > retry_max_backoff_millis`. Decision: refuses inverted retry backoff bounds (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::RetryBaseExceedsMaxBackoff { base_millis, max_millis })`.
//! - `BRANCH-ADMIT-VALUE-RETRY-MAX-EXCEEDS-DEADLINE`: Condition: resolved `retry_base_backoff_millis <= retry_max_backoff_millis` and resolved `retry_max_backoff_millis > call_deadline_millis`. Decision: refuses retry backoff ceiling exceeding the per-call DPAPI deadline (`XA-01`). Dependency: none. Outcome: returns `Err(WindowsDpapiSettingsError::RetryMaxBackoffExceedsCallDeadline { max_backoff_millis, call_deadline_millis })`.
//! - `BRANCH-ADMIT-VALUE-VALID`: Condition: `payload` is a bounded JSON object whose present fields all satisfy schema, type, label, scope, numeric, and cross-field invariants (with omitted fields defaulting to `WindowsDpapiSettings::fail_closed_defaults()`). Decision: constructs validated `WindowsDpapiSettings` combining admitted overrides with fail-closed defaults (`XA-01`, `IW-04`, `CR-07`). Dependency: `WindowsDpapiSettingsField::try_from_name`, `DpapiEntropyScope::try_from_name`, and `WindowsDpapiSettings::fail_closed_defaults`. Outcome: returns `Ok(WindowsDpapiSettings)`.
//!
//! Branches (`WindowsDpapiSettingsError::fmt` for `std::fmt::Display`):
//! - `BRANCH-SETTINGS-ERROR-DISPLAY-SECRET-FREE`: Condition: any `WindowsDpapiSettingsError` variant is formatted via `std::fmt::Display`. Decision: exhaustive `match` formats a secret-free diagnostic message strictly from `WindowsDpapiSettingsField::name`, numeric bounds, byte offsets, wire codes, and fixed static text with zero echoed untrusted input (`CR-07`). Dependency: `WindowsDpapiSettingsField::name` and `std::fmt::Formatter::write_fmt`. Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.

mod display;
mod interface;
mod parser;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test;

#[cfg(test)]
mod test_admission;

#[cfg(test)]
mod test_errors;

use std::io;

use credential_store_port::declaration::{
    CredentialStoreIdentifier, MAX_HOLDER_SCOPE_PRINCIPALS, MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
    MIN_HOLDER_SCOPE_PRINCIPALS,
};
use serde_json::Value;

pub use interface::{
    ADAPTER_IDENTIFIER, AdmitWindowsDpapiSettingsBytesFn, AdmitWindowsDpapiSettingsDeps,
    AdmitWindowsDpapiSettingsErrorReturn, AdmitWindowsDpapiSettingsFn,
    AdmitWindowsDpapiSettingsParams, AdmitWindowsDpapiSettingsReturn,
    AdmitWindowsDpapiSettingsSuccessReturn, DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_ENTROPY_LABEL,
    DEFAULT_ENTROPY_SCOPE, DEFAULT_KEYSTORE_NAMESPACE, DEFAULT_MAX_AUTHORIZED_PRINCIPALS,
    DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_RETRY_BASE_BACKOFF_MILLIS,
    DEFAULT_RETRY_MAX_BACKOFF_MILLIS, DpapiEntropyScope, DpapiEntropyScopeAdmissionReturn,
    MAX_CALL_DEADLINE_MILLIS, MAX_DPAPI_ENTROPY_LABEL_BYTES, MAX_FUZZ_DURATION_SECS,
    MAX_FUZZ_INPUT_BYTES, MAX_FUZZ_RUNS, MAX_RETRY_ATTEMPTS, MAX_RETRY_BASE_BACKOFF_MILLIS,
    MAX_RETRY_MAX_BACKOFF_MILLIS, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_NODES, MIN_CALL_DEADLINE_MILLIS, MIN_DPAPI_ENTROPY_LABEL_BYTES,
    MIN_RETRY_ATTEMPTS, MIN_RETRY_BASE_BACKOFF_MILLIS, MIN_RETRY_MAX_BACKOFF_MILLIS,
    WINDOWS_DPAPI_ALLOW_MEMORY_ONLY_PERSISTENCE, WINDOWS_DPAPI_CURRENT_USER_ONLY,
    WINDOWS_DPAPI_PROMPT_SUPPRESSED, WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION,
    WINDOWS_DPAPI_ZEROIZE_PLAINTEXT_ON_DROP, WindowsDpapiSettings, WindowsDpapiSettingsError,
    WindowsDpapiSettingsField, WindowsDpapiSettingsFieldAdmissionReturn,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    WindowsDpapiSettingsOverrides, build_admit_windows_dpapi_settings_deps,
    build_admit_windows_dpapi_settings_params, build_valid_windows_dpapi_settings_bytes,
    build_valid_windows_dpapi_settings_json, build_windows_dpapi_settings,
    malformed_windows_dpapi_settings_bytes_strategy,
    malformed_windows_dpapi_settings_value_strategy,
    persisted_windows_dpapi_settings_regression_fixtures,
};

impl WindowsDpapiSettings {
    /// Constructs a valid fail-closed [`WindowsDpapiSettings`] populated with all declared defaults.
    #[must_use]
    pub fn fail_closed_defaults() -> Self {
        Self {
            schema_version: WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION,
            keystore_namespace: DEFAULT_KEYSTORE_NAMESPACE.to_owned(),
            entropy_scope: DEFAULT_ENTROPY_SCOPE,
            entropy_label: DEFAULT_ENTROPY_LABEL.to_owned(),
            max_authorized_principals: DEFAULT_MAX_AUTHORIZED_PRINCIPALS,
            call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
            max_retry_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
            retry_base_backoff_millis: DEFAULT_RETRY_BASE_BACKOFF_MILLIS,
            retry_max_backoff_millis: DEFAULT_RETRY_MAX_BACKOFF_MILLIS,
        }
    }

    /// Fixed credential-store adapter identifier ([`ADAPTER_IDENTIFIER`]).
    #[must_use]
    pub const fn adapter_identifier(&self) -> CredentialStoreIdentifier {
        ADAPTER_IDENTIFIER
    }

    /// Admitted settings document schema version.
    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Admitted visible-ASCII keystore namespace prefix.
    #[must_use]
    pub fn keystore_namespace(&self) -> &str {
        &self.keystore_namespace
    }

    /// Admitted DPAPI optional-entropy binding scope.
    #[must_use]
    pub const fn entropy_scope(&self) -> DpapiEntropyScope {
        self.entropy_scope
    }

    /// Admitted non-secret DPAPI optional-entropy domain-separation label.
    #[must_use]
    pub fn entropy_label(&self) -> &str {
        &self.entropy_label
    }

    /// Admitted maximum authorized holder principal allowlist ceiling.
    #[must_use]
    pub const fn max_authorized_principals(&self) -> usize {
        self.max_authorized_principals
    }

    /// Admitted per-call DPAPI operation deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Admitted maximum transient DPAPI retry attempts.
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }

    /// Admitted base exponential retry backoff delay in milliseconds.
    #[must_use]
    pub const fn retry_base_backoff_millis(&self) -> u64 {
        self.retry_base_backoff_millis
    }

    /// Admitted maximum exponential retry backoff ceiling in milliseconds.
    #[must_use]
    pub const fn retry_max_backoff_millis(&self) -> u64 {
        self.retry_max_backoff_millis
    }
}

struct ByteCountingWriter {
    count: usize,
}

impl io::Write for ByteCountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.count = self.count.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn scan_value_bounds(value: &Value) -> Result<(), WindowsDpapiSettingsError> {
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    let mut nodes: usize = 0;
    while let Some((current, depth)) = stack.pop() {
        let Some(next_nodes) = nodes.checked_add(1) else {
            return Err(WindowsDpapiSettingsError::JsonNodeCountExceedsMaximum {
                max_nodes: MAX_SETTINGS_JSON_NODES,
            });
        };
        if next_nodes > MAX_SETTINGS_JSON_NODES {
            return Err(WindowsDpapiSettingsError::JsonNodeCountExceedsMaximum {
                max_nodes: MAX_SETTINGS_JSON_NODES,
            });
        }
        nodes = next_nodes;
        match current {
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
            Value::Array(items) => {
                let Some(next_depth) = depth.checked_add(1) else {
                    return Err(WindowsDpapiSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    });
                };
                if next_depth > MAX_SETTINGS_JSON_DEPTH {
                    return Err(WindowsDpapiSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    });
                }
                for item in items {
                    stack.push((item, next_depth));
                }
            }
            Value::Object(map) => {
                let Some(next_depth) = depth.checked_add(1) else {
                    return Err(WindowsDpapiSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    });
                };
                if next_depth > MAX_SETTINGS_JSON_DEPTH {
                    return Err(WindowsDpapiSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    });
                }
                for child in map.values() {
                    stack.push((child, next_depth));
                }
            }
        }
    }
    Ok(())
}

fn validate_visible_ascii_label(
    field: WindowsDpapiSettingsField,
    raw: &str,
    max_byte_length: usize,
) -> Result<String, WindowsDpapiSettingsError> {
    if raw.is_empty() {
        return Err(WindowsDpapiSettingsError::EmptyLabel { field });
    }
    if raw.len() > max_byte_length {
        return Err(WindowsDpapiSettingsError::LabelExceedsMaximum {
            field,
            actual_byte_length: raw.len(),
            max_byte_length,
        });
    }
    for (byte_offset, &offending_byte) in raw.as_bytes().iter().enumerate() {
        if !(0x21_u8..=0x7E_u8).contains(&offending_byte) {
            return Err(WindowsDpapiSettingsError::InvalidLabelByte {
                field,
                byte_offset,
                offending_byte,
            });
        }
    }
    Ok(raw.to_owned())
}

/// Admits an untrusted `serde_json::Value` configuration document into a validated [`WindowsDpapiSettings`] record.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, IW-04, CR-07, BRANCH-ADMIT-VALUE-VALID
/// // Contract: admit_windows_dpapi_settings admits a bounded JSON object and fills omitted fields with fail-closed defaults.
/// // Arrange: fieldless deps/params and a JSON object setting call_deadline_millis to 2000.
/// // Act: invoke admit_windows_dpapi_settings.
/// // Assert: returns Ok with call_deadline_millis == 2000 and default single-holder max_authorized_principals == 1.
/// use adapter_credential_store_windows_dpapi::settings::{
///     AdmitWindowsDpapiSettingsDeps, AdmitWindowsDpapiSettingsParams,
///     DEFAULT_MAX_AUTHORIZED_PRINCIPALS, WindowsDpapiSettingsError, admit_windows_dpapi_settings,
/// };
///
/// // Arrange
/// let deps = AdmitWindowsDpapiSettingsDeps {};
/// let params = AdmitWindowsDpapiSettingsParams {};
/// let payload = serde_json::json!({ "call_deadline_millis": 2_000 });
///
/// // Act
/// let settings = admit_windows_dpapi_settings(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(settings.call_deadline_millis(), 2_000);
/// assert_eq!(settings.max_authorized_principals(), DEFAULT_MAX_AUTHORIZED_PRINCIPALS);
/// Ok::<(), WindowsDpapiSettingsError>(())
/// ```
pub fn admit_windows_dpapi_settings(
    _deps: &AdmitWindowsDpapiSettingsDeps,
    _params: AdmitWindowsDpapiSettingsParams,
    payload: Value,
) -> AdmitWindowsDpapiSettingsReturn {
    scan_value_bounds(&payload)?;
    let mut counter = ByteCountingWriter { count: 0 };
    if serde_json::to_writer(&mut counter, &payload).is_err() {
        return Err(WindowsDpapiSettingsError::MalformedJsonDocument);
    }
    if counter.count > MAX_SETTINGS_JSON_BYTES {
        return Err(WindowsDpapiSettingsError::InputBytesExceedMaximum {
            actual_byte_length: counter.count,
            max_byte_length: MAX_SETTINGS_JSON_BYTES,
        });
    }
    let Value::Object(map) = payload else {
        return Err(WindowsDpapiSettingsError::NonObjectSettingsDocument);
    };
    for key in map.keys() {
        if WindowsDpapiSettingsField::try_from_name(key).is_err() {
            return Err(WindowsDpapiSettingsError::UnknownSettingsField);
        }
    }

    let mut settings = WindowsDpapiSettings::fail_closed_defaults();
    for (key, value) in &map {
        let Ok(field) = WindowsDpapiSettingsField::try_from_name(key) else {
            return Err(WindowsDpapiSettingsError::UnknownSettingsField);
        };
        match field {
            WindowsDpapiSettingsField::SchemaVersion => {
                let Some(actual) = value.as_u64().and_then(|v| u32::try_from(v).ok()) else {
                    return Err(WindowsDpapiSettingsError::InvalidFieldType { field });
                };
                if actual != WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION {
                    return Err(WindowsDpapiSettingsError::UnsupportedSchemaVersion {
                        actual,
                        expected: WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION,
                    });
                }
                settings.schema_version = actual;
            }
            WindowsDpapiSettingsField::KeystoreNamespace => {
                let Some(raw) = value.as_str() else {
                    return Err(WindowsDpapiSettingsError::InvalidFieldType { field });
                };
                settings.keystore_namespace =
                    validate_visible_ascii_label(field, raw, MAX_KEYSTORE_NAMESPACE_LABEL_BYTES)?;
            }
            WindowsDpapiSettingsField::EntropyScope => {
                let Some(raw) = value.as_str() else {
                    return Err(WindowsDpapiSettingsError::InvalidFieldType { field });
                };
                settings.entropy_scope = DpapiEntropyScope::try_from_name(raw)?;
            }
            WindowsDpapiSettingsField::EntropyLabel => {
                let Some(raw) = value.as_str() else {
                    return Err(WindowsDpapiSettingsError::InvalidFieldType { field });
                };
                settings.entropy_label =
                    validate_visible_ascii_label(field, raw, MAX_DPAPI_ENTROPY_LABEL_BYTES)?;
            }
            WindowsDpapiSettingsField::MaxAuthorizedPrincipals => {
                let Some(actual) = value.as_u64().and_then(|v| usize::try_from(v).ok()) else {
                    return Err(WindowsDpapiSettingsError::InvalidFieldType { field });
                };
                if !(MIN_HOLDER_SCOPE_PRINCIPALS..=MAX_HOLDER_SCOPE_PRINCIPALS).contains(&actual) {
                    return Err(WindowsDpapiSettingsError::PrincipalLimitOutOfBounds {
                        actual,
                        min: MIN_HOLDER_SCOPE_PRINCIPALS,
                        max: MAX_HOLDER_SCOPE_PRINCIPALS,
                    });
                }
                settings.max_authorized_principals = actual;
            }
            WindowsDpapiSettingsField::CallDeadlineMillis => {
                let Some(actual_millis) = value.as_u64() else {
                    return Err(WindowsDpapiSettingsError::InvalidFieldType { field });
                };
                if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS).contains(&actual_millis) {
                    return Err(WindowsDpapiSettingsError::CallDeadlineOutOfBounds {
                        actual_millis,
                        min_millis: MIN_CALL_DEADLINE_MILLIS,
                        max_millis: MAX_CALL_DEADLINE_MILLIS,
                    });
                }
                settings.call_deadline_millis = actual_millis;
            }
            WindowsDpapiSettingsField::MaxRetryAttempts => {
                let Some(actual) = value.as_u64().and_then(|v| u8::try_from(v).ok()) else {
                    return Err(WindowsDpapiSettingsError::InvalidFieldType { field });
                };
                if !(MIN_RETRY_ATTEMPTS..=MAX_RETRY_ATTEMPTS).contains(&actual) {
                    return Err(WindowsDpapiSettingsError::RetryAttemptsOutOfBounds {
                        actual,
                        min: MIN_RETRY_ATTEMPTS,
                        max: MAX_RETRY_ATTEMPTS,
                    });
                }
                settings.max_retry_attempts = actual;
            }
            WindowsDpapiSettingsField::RetryBaseBackoffMillis => {
                let Some(actual_millis) = value.as_u64() else {
                    return Err(WindowsDpapiSettingsError::InvalidFieldType { field });
                };
                if !(MIN_RETRY_BASE_BACKOFF_MILLIS..=MAX_RETRY_BASE_BACKOFF_MILLIS)
                    .contains(&actual_millis)
                {
                    return Err(WindowsDpapiSettingsError::RetryBaseBackoffOutOfBounds {
                        actual_millis,
                        min_millis: MIN_RETRY_BASE_BACKOFF_MILLIS,
                        max_millis: MAX_RETRY_BASE_BACKOFF_MILLIS,
                    });
                }
                settings.retry_base_backoff_millis = actual_millis;
            }
            WindowsDpapiSettingsField::RetryMaxBackoffMillis => {
                let Some(actual_millis) = value.as_u64() else {
                    return Err(WindowsDpapiSettingsError::InvalidFieldType { field });
                };
                if !(MIN_RETRY_MAX_BACKOFF_MILLIS..=MAX_RETRY_MAX_BACKOFF_MILLIS)
                    .contains(&actual_millis)
                {
                    return Err(WindowsDpapiSettingsError::RetryMaxBackoffOutOfBounds {
                        actual_millis,
                        min_millis: MIN_RETRY_MAX_BACKOFF_MILLIS,
                        max_millis: MAX_RETRY_MAX_BACKOFF_MILLIS,
                    });
                }
                settings.retry_max_backoff_millis = actual_millis;
            }
        }
    }

    if settings.retry_base_backoff_millis > settings.retry_max_backoff_millis {
        return Err(WindowsDpapiSettingsError::RetryBaseExceedsMaxBackoff {
            base_millis: settings.retry_base_backoff_millis,
            max_millis: settings.retry_max_backoff_millis,
        });
    }
    if settings.retry_max_backoff_millis > settings.call_deadline_millis {
        return Err(
            WindowsDpapiSettingsError::RetryMaxBackoffExceedsCallDeadline {
                max_backoff_millis: settings.retry_max_backoff_millis,
                call_deadline_millis: settings.call_deadline_millis,
            },
        );
    }

    Ok(settings)
}

/// Admits raw untrusted UTF-8 JSON bytes into a validated [`WindowsDpapiSettings`] record, enforcing pre-parse byte, depth, node, unknown-key, and duplicate-key ceilings.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, IW-04, CR-07, BRANCH-ADMIT-BYTES-DELEGATE-VALUE, BRANCH-ADMIT-BYTES-DUPLICATE-FIELD
/// // Contract: admit_windows_dpapi_settings_bytes admits valid JSON bytes and refuses duplicate top-level keys.
/// // Arrange: valid UTF-8 JSON bytes and duplicate-key UTF-8 JSON bytes.
/// // Act: call admit_windows_dpapi_settings_bytes on both slices.
/// // Assert: valid bytes succeed and duplicate key fails with DuplicateSettingsField.
/// use adapter_credential_store_windows_dpapi::settings::{
///     AdmitWindowsDpapiSettingsDeps, AdmitWindowsDpapiSettingsParams,
///     WindowsDpapiSettingsError, WindowsDpapiSettingsField, admit_windows_dpapi_settings_bytes,
/// };
///
/// // Arrange
/// let deps = AdmitWindowsDpapiSettingsDeps {};
/// let params = AdmitWindowsDpapiSettingsParams {};
///
/// // Act
/// let ok = admit_windows_dpapi_settings_bytes(&deps, params, br#"{"schema_version":1}"#)?;
/// let dup = admit_windows_dpapi_settings_bytes(
///     &deps,
///     params,
///     br#"{"schema_version":1,"schema_version":1}"#,
/// );
///
/// // Assert
/// assert_eq!(ok.schema_version(), 1);
/// assert_eq!(
///     dup,
///     Err(WindowsDpapiSettingsError::DuplicateSettingsField {
///         field: WindowsDpapiSettingsField::SchemaVersion,
///     })
/// );
/// Ok::<(), WindowsDpapiSettingsError>(())
/// ```
pub fn admit_windows_dpapi_settings_bytes(
    deps: &AdmitWindowsDpapiSettingsDeps,
    params: AdmitWindowsDpapiSettingsParams,
    payload: &[u8],
) -> AdmitWindowsDpapiSettingsReturn {
    if payload.len() > MAX_SETTINGS_JSON_BYTES {
        return Err(WindowsDpapiSettingsError::InputBytesExceedMaximum {
            actual_byte_length: payload.len(),
            max_byte_length: MAX_SETTINGS_JSON_BYTES,
        });
    }
    let value = parser::parse_bounded_settings_json_bytes(payload)?;
    admit_windows_dpapi_settings(deps, params, value)
}
