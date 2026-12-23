//! Strict zero-setting configuration admission refusing extra configuration keys for Stage-1 `Base` EVM chain forms over [`chain_forms_port::declaration`].
//!
//! This leaf concrete folder narrows untrusted pre-fold `serde_json::Value` configuration documents for `ChainFormsIdentifier::Evm` (`EvmWords256` layout, `20`-byte `EvmBytes20` principal addressing, `eip155:<chain_id>` explicit-`IntentNonce` intents, and EVM delivery/PoP transcripts) from [`chain_forms_port::declaration`].
//! Pure in-process Stage-1 `Base` EVM chain-forms transforms expose zero operational settings, so only an empty JSON object (`{}`) targeted at `ChainFormsIdentifier::Evm` is admitted; any non-`Evm` member routing, non-object JSON value (including `null`, preventing hidden production defaults), or JSON object carrying one or more keys fails closed with a distinct pre-fold configuration refusal separate from family runtime errors, composition refusals, and service-declaration refusals.
//!
//! Requirements:
//! - `CR-09`
//! - `LC-13`
//!
//! Architectural surface and owned types:
//! - Refusal diagnostic bounds constants: `MAX_REPORTED_UNEXPECTED_KEYS: usize` (`16`) and `MAX_REPORTED_KEY_BYTES: usize` (`128`), bounding unexpected-key collection to `O(1)` memory regardless of adversarial JSON key counts or key lengths while never recursing into or retaining JSON property values (preventing stack exhaustion on deeply nested untrusted payloads and preventing accidental secrets placed in extraneous keys from entering errors or telemetry).
//! - Closed classification enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order and exhaustive total `const fn name(self) -> &'static str` with distinct lowercase snake-case spellings and zero shared prefix or suffix across variants:
//!   - `NonObjectJsonKind`: `Null`, `Bool`, `Number`, `String`, `Array` (`ALL` of length `5`; spellings `"null"`, `"bool"`, `"number"`, `"string"`, `"array"`), excluding JSON objects so a `NonObjectDocument` refusal can never represent an object.
//!   - `EvmChainFormsSettingsRefusalKind`: `MemberMismatch`, `NonObjectDocument`, `UnexpectedKeys` (`ALL` of length `3`; spellings `"member_mismatch"`, `"non_object_document"`, `"unexpected_keys"`), classifying pre-fold configuration refusals for structured `tracing` events without relying on `Debug` or `Display` text.
//! - Owned admitted zero-setting value `EvmChainFormsSettings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) with private fields fixing `ChainFormsIdentifier::Evm` and `ChainWordLayout::EvmWords256` from [`chain_forms_port::declaration`] and holding zero operational knobs, zero hidden defaults, and zero concrete I/O or vendor types:
//!   - Infallible constructor `EvmChainFormsSettings::new(params: EvmChainFormsSettingsConstructorParams) -> Self` taking fieldless typed `EvmChainFormsSettingsConstructorParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), constructing the single admitted Stage-1 `Base` EVM zero-setting inhabitant with zero runtime checks, `unwrap`, `expect`, or `panic!`.
//!   - Pure projections `const fn member_identifier(self) -> ChainFormsIdentifier` (`ChainFormsIdentifier::Evm`) and `const fn word_layout(self) -> ChainWordLayout` (`ChainWordLayout::EvmWords256`).
//! - Distinct pre-fold configuration refusal `EvmChainFormsSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` handles and zero raw secret bytes, carrying zero dependency on `chain-forms-port/error` because pre-fold configuration refusals are separate from family runtime errors):
//!   - `MemberMismatch { actual: ChainFormsIdentifier }` (carrying the routed non-`Evm` identifier while `expected_member(&self)` returns `ChainFormsIdentifier::Evm`, making a non-`Evm` expected identifier unrepresentable).
//!   - `NonObjectDocument { actual_kind: NonObjectJsonKind }` (making an object discriminant unrepresentable).
//!   - `UnexpectedKeys { reported_keys: BTreeSet<String>, total_key_count: NonZeroUsize, truncated_key_names: bool }` (making zero unexpected keys unrepresentable via `NonZeroUsize`, storing up to `MAX_REPORTED_UNEXPECTED_KEYS` lexicographically smallest distinct top-level key names truncated at `MAX_REPORTED_KEY_BYTES` on a valid UTF-8 character boundary so key selection stays deterministic even under `serde_json/preserve_order` feature unification, and never storing JSON property values).
//!   - Accessors `const fn kind(&self) -> EvmChainFormsSettingsRefusalKind` and `const fn expected_member(&self) -> ChainFormsIdentifier` (`ChainFormsIdentifier::Evm`).
//! - Validating standalone four-slot settings admission entrypoint:
//!   - `EvmChainFormsSettingsDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) — fieldless dependency struct supplying the four-slot `deps` slot while holding zero collaborators because pure in-process zero-setting admission invokes no port or inner family call.
//!   - `EvmChainFormsSettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) carrying `expected_member: ChainFormsIdentifier` from [`chain_forms_port::declaration`] to fail closed at the routing boundary if a composition root routes a non-`Evm` member into Stage-1 `Base` EVM settings admission.
//!   - Named two-arm return alias `EvmChainFormsSettingsReturn = Result<EvmChainFormsSettings, EvmChainFormsSettingsError>` and named function type `AdmitEvmChainFormsSettingsFn = fn(&EvmChainFormsSettingsDeps, EvmChainFormsSettingsParams, serde_json::Value) -> EvmChainFormsSettingsReturn`.
//!   - Standalone function `admit_evm_chain_forms_settings(deps: &EvmChainFormsSettingsDeps, params: EvmChainFormsSettingsParams, payload: serde_json::Value) -> EvmChainFormsSettingsReturn`, emitting secret-free direct `tracing` span and outcome events naming `ChainFormsIdentifier::name` and `EvmChainFormsSettingsRefusalKind::name`.
//! - Test-support and fuzzing surface behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `Option`-override builders (`EvmChainFormsSettingsDepsOverrides`, `build_evm_chain_forms_settings_deps`, `EvmChainFormsSettingsParamsOverrides`, `build_evm_chain_forms_settings_params`, `EvmChainFormsSettingsConstructorParamsOverrides`, `build_evm_chain_forms_settings_constructor_params`, `build_evm_chain_forms_settings`, and `build_valid_evm_chain_forms_settings_document`).
//!   - `proptest` deterministic seeded malformed-settings generator `malformed_evm_chain_forms_settings_strategy` covering all `5` `NonObjectJsonKind` variants and non-empty JSON objects across `1..=MAX_REPORTED_UNEXPECTED_KEYS + 8` keys (including empty keys, multi-byte UTF-8 keys exceeding `MAX_REPORTED_KEY_BYTES`, and nested JSON values), with automatic shrinking and persisted regression fixtures replayed before seeded cases.
//!   - Four-slot conformance runner `run_evm_chain_forms_settings_conformance` and coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` (`fuzz/Cargo.toml`) seeded from `malformed_evm_chain_forms_settings_strategy` with declared maximum input length and run cadence.
//!
//! Branches (`NonObjectJsonKind::name` and `EvmChainFormsSettingsRefusalKind::name`):
//! - `BRANCH-SETTINGS-CLOSED-KIND-NAME`:
//!   Condition: any closed variant of `NonObjectJsonKind` (`Null`, `Bool`, `Number`, `String`, `Array`) or `EvmChainFormsSettingsRefusalKind` (`MemberMismatch`, `NonObjectDocument`, `UnexpectedKeys`) is queried via `name(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"null"`, `"bool"`, `"number"`, `"string"`, `"array"` and `"member_mismatch"`, `"non_object_document"`, `"unexpected_keys"`).
//!   Dependency: none.
//!   Outcome: returns the variant's exact `&'static str` spelling.
//!
//! Branches (`EvmChainFormsSettings::new`, `EvmChainFormsSettings::member_identifier`, and `EvmChainFormsSettings::word_layout`):
//! - `BRANCH-EVM-SETTINGS-CONSTRUCT-AND-PROJECT`:
//!   Condition: `EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {})` is called, or an admitted `EvmChainFormsSettings` value is queried via `member_identifier(self)` or `word_layout(self)`.
//!   Decision: constructs the unique zero-setting Stage-1 `Base` EVM settings value with zero runtime checks, `unwrap`, `expect`, or `panic!`, and projects its fixed `ChainFormsIdentifier::Evm` and `ChainWordLayout::EvmWords256` properties.
//!   Dependency: `ChainFormsIdentifier` and `ChainWordLayout` from [`chain_forms_port::declaration`].
//!   Outcome: returns the admitted `EvmChainFormsSettings` value, `ChainFormsIdentifier::Evm`, or `ChainWordLayout::EvmWords256`.
//!
//! Branches (`EvmChainFormsSettingsError::kind`, `EvmChainFormsSettingsError::expected_member`, and `Display`):
//! - `BRANCH-EVM-SETTINGS-ERROR-CLASSIFY-AND-RENDER`:
//!   Condition: any variant of `EvmChainFormsSettingsError` (`MemberMismatch`, `NonObjectDocument`, `UnexpectedKeys`) is queried via `kind(&self)`, `expected_member(&self)`, or formatted via `Display`.
//!   Decision: exhaustive `match` maps each refusal variant to its matching `EvmChainFormsSettingsRefusalKind`, reports `ChainFormsIdentifier::Evm` as `expected_member`, and renders secret-free diagnostic text carrying only typed spellings (`ChainFormsIdentifier::name`, `NonObjectJsonKind::name`, `EvmChainFormsSettingsRefusalKind::name`), `total_key_count`, and bounded `reported_keys` (never JSON property values).
//!   Dependency: `ChainFormsIdentifier::name` from [`chain_forms_port::declaration`], `NonObjectJsonKind::name`, and `EvmChainFormsSettingsRefusalKind::name`.
//!   Outcome: returns the matching `EvmChainFormsSettingsRefusalKind`, `ChainFormsIdentifier::Evm`, or secret-free `fmt::Result`.
//!
//! Branches (`admit_evm_chain_forms_settings`):
//! - `BRANCH-ADMIT-SETTINGS-REFUSE-NON-EVM-MEMBER`:
//!   Condition: `params.expected_member` is not `ChainFormsIdentifier::Evm` (`ChainFormsIdentifier::Pq`, matched exhaustively over `ChainFormsIdentifier`).
//!   Decision: exhaustive `match` on `params.expected_member` refuses the mismatched member identifier ahead of inspecting `payload`, emits a secret-free direct `tracing` outcome event naming `ChainFormsIdentifier::Evm.name()`, `params.expected_member.name()`, and `EvmChainFormsSettingsRefusalKind::MemberMismatch.name()`, and fails closed (`CR-09`, `LC-13`).
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`] and direct `tracing` span/event emission.
//!   Outcome: returns `Err(EvmChainFormsSettingsError::MemberMismatch { actual: params.expected_member })`.
//! - `BRANCH-ADMIT-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT`:
//!   Condition: `params.expected_member == ChainFormsIdentifier::Evm` and `payload` is a non-object `serde_json::Value` (`Null`, `Bool`, `Number`, `String`, or `Array`).
//!   Decision: exhaustive `match` on `payload` narrows the top-level JSON discriminant to its `NonObjectJsonKind` variant without recursing into nested values and without silently defaulting `Null` to `{}` (`CR-09`, `LC-13`), emits a secret-free direct `tracing` outcome event naming `ChainFormsIdentifier::Evm.name()`, `EvmChainFormsSettingsRefusalKind::NonObjectDocument.name()`, and `actual_kind.name()`, and fails closed.
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`], `NonObjectJsonKind::name`, and direct `tracing` span/event emission.
//!   Outcome: returns `Err(EvmChainFormsSettingsError::NonObjectDocument { actual_kind })`.
//! - `BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS`:
//!   Condition: `params.expected_member == ChainFormsIdentifier::Evm` and `payload` is `serde_json::Value::Object(map)` with `1 <= map.len() <= MAX_REPORTED_UNEXPECTED_KEYS` and every top-level key having `key.len() <= MAX_REPORTED_KEY_BYTES`.
//!   Decision: converts `map.len()` via `NonZeroUsize::new`, collects every top-level key name into a deterministic lexicographic `BTreeSet<String>` without inspecting or retaining JSON property values, sets `truncated_key_names = false`, emits a secret-free direct `tracing` outcome event naming `ChainFormsIdentifier::Evm.name()`, `EvmChainFormsSettingsRefusalKind::UnexpectedKeys.name()`, and `total_key_count`, and fails closed (`CR-09`, `LC-13`).
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`] and direct `tracing` span/event emission.
//!   Outcome: returns `Err(EvmChainFormsSettingsError::UnexpectedKeys { reported_keys, total_key_count, truncated_key_names: false })`.
//! - `BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS-BOUNDED`:
//!   Condition: `params.expected_member == ChainFormsIdentifier::Evm` and `payload` is `serde_json::Value::Object(map)` with `map.len() > MAX_REPORTED_UNEXPECTED_KEYS` or at least one top-level key having `key.len() > MAX_REPORTED_KEY_BYTES`.
//!   Decision: converts `map.len()` via `NonZeroUsize::new`, scans top-level keys without inspecting JSON property values while maintaining a bounded `BTreeSet<String>` of at most `MAX_REPORTED_UNEXPECTED_KEYS` lexicographically smallest distinct keys (truncating each key exceeding `MAX_REPORTED_KEY_BYTES` at a valid UTF-8 character boundary and setting `truncated_key_names = true` whenever any reported key was truncated, keeping selection deterministic even under `serde_json/preserve_order`), emits a secret-free direct `tracing` outcome event naming `ChainFormsIdentifier::Evm.name()`, `EvmChainFormsSettingsRefusalKind::UnexpectedKeys.name()`, and `total_key_count`, and fails closed (`CR-09`, `LC-13`).
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`] and direct `tracing` span/event emission.
//!   Outcome: returns `Err(EvmChainFormsSettingsError::UnexpectedKeys { reported_keys, total_key_count, truncated_key_names })`.
//! - `BRANCH-ADMIT-SETTINGS-ACCEPT-EMPTY-OBJECT`:
//!   Condition: `params.expected_member == ChainFormsIdentifier::Evm` and `payload` is `serde_json::Value::Object(map)` with `map.is_empty()`.
//!   Decision: verifies zero unexpected configuration keys are present, constructs `EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {})`, and emits a secret-free direct `tracing` admission event naming `ChainFormsIdentifier::Evm.name()` (`CR-09`, `LC-13`).
//!   Dependency: `EvmChainFormsSettings::new`, `ChainFormsIdentifier` from [`chain_forms_port::declaration`], and direct `tracing` span/event emission.
//!   Outcome: returns `Ok(EvmChainFormsSettings)` bound to `ChainFormsIdentifier::Evm` and `ChainWordLayout::EvmWords256`.
