//! Strict zero-setting configuration admission refusing extra configuration keys for `AES-256-CTR` payload-cipher concrete over [`cipher_port::declaration`].
//!
//! This leaf folder of `concrete-cipher-aes-256-ctr` enforces fail-closed pre-fold configuration intake for `CipherIdentifier::Aes256Ctr` from [`cipher_port::declaration`] with zero sibling-folder, vendor-cipher, or process-boundary dependencies.
//! Because `AES-256-CTR` key length (`32` bytes), block size (`16` bytes), disjoint `64/64` counter layout (`CounterLayout::SixtyFourIvSixtyFour`, refusing `96/32`), and `2^68` addressable-byte bounds are fixed by `CR-01` and [`cipher_port::declaration`], this concrete declares zero operational settings; admitting only an empty JSON object (`{}`) and refusing every non-object value or extra key prevents silently ignored operator overrides from masking configuration errors.
//!
//! Requirements:
//! - `CR-01`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed-set untrusted JSON value classifier `UnexpectedJsonValueKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), declaring variants `Null`, `Boolean`, `Number`, `Text`, and `Array` in strictly ascending derived `Ord` order, exposing `ALL: [Self; 5]` in that order and total lowercase snake-case `const fn name(self) -> &'static str` (`"null"`, `"boolean"`, `"number"`, `"text"`, `"array"`), so non-object configuration refusals carry a typed closed-set identifier rather than text or raw untrusted JSON values.
//! - Four-slot validating standalone settings-admission signature and owned types (`interface.rs`):
//!   - `AdmitSettingsDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): fieldless collaborator struct because zero-setting admission is a pure synchronous in-memory check calling no ports or inner families.
//!   - `AdmitSettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): fieldless params struct; this folder binds `CipherIdentifier::Aes256Ctr` directly rather than branching on a caller-supplied `CipherIdentifier`, so adding further cipher concrete packages requires zero edits to this package.
//!   - `AdmitSettingsPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): narrowed boundary payload target representing an admitted empty JSON object (`{}`), implementing `TryFrom<serde_json::Value>` (`type Error = Aes256CtrSettingsRefusal`) as the single source of truth for untrusted JSON shape narrowing.
//!   - `Aes256CtrSettings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): admitted zero-setting value object holding private `member: CipherIdentifier` fixed to `CipherIdentifier::Aes256Ctr` with zero `Default` implementation and zero public constructors outside `admit_settings`, exposing `const fn member(&self) -> CipherIdentifier`, so downstream `declaration` and `concrete` folders receive settings exclusively through pre-fold admission.
//!   - `AdmitSettingsSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): named success arm `{ pub settings: Aes256CtrSettings }`.
//!   - `AdmitSettingsErrorReturn`: named alias `Aes256CtrSettingsRefusal`.
//!   - `AdmitSettingsReturn`: named two-arm outcome `Result<AdmitSettingsSuccessReturn, AdmitSettingsErrorReturn>`.
//!   - `AdmitSettingsFn`: named validating function alias `fn(&AdmitSettingsDeps, AdmitSettingsParams, serde_json::Value) -> AdmitSettingsReturn`.
//!   - Primary exported function `admit_settings(deps: &AdmitSettingsDeps, params: AdmitSettingsParams, payload: serde_json::Value) -> AdmitSettingsReturn`: narrows `payload` via `AdmitSettingsPayload::try_from` on entry and returns either `Ok(AdmitSettingsSuccessReturn { settings })` or the distinct pre-fold configuration refusal intact.
//! - Distinct pre-fold configuration refusal error `Aes256CtrSettingsRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` handles, separate from both the family error `CipherError` and the runtime concrete member error `Aes256CtrError` because settings admission runs before the DAG fold and member construction):
//!   - `NonObjectDocument { member: CipherIdentifier, actual_kind: UnexpectedJsonValueKind }`: untrusted configuration value is not a JSON object; carries only the member identifier and closed-set `UnexpectedJsonValueKind` and discards the raw JSON value so secret material cannot enter errors or diagnostics.
//!   - `UnexpectedKeys { member: CipherIdentifier, unexpected_keys: BTreeSet<String> }`: untrusted configuration JSON object carries one or more extra keys even though `CipherIdentifier::Aes256Ctr` declares zero configurable settings; retains only key names in deterministic ascending `BTreeSet<String>` order (independent of `serde_json` map-ordering features) and discards every JSON value so raw secret material cannot enter errors or diagnostics.
//!   - Exposes `const fn member(&self) -> CipherIdentifier` returning the bound `CipherIdentifier` across every variant via exhaustive `match`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `*Overrides` (`#[derive(Default)]`) and `build_*` builders for every owned struct: `AdmitSettingsDepsOverrides` / `build_admit_settings_deps`, `AdmitSettingsParamsOverrides` / `build_admit_settings_params`, `AdmitSettingsPayloadOverrides` / `build_admit_settings_payload`, `Aes256CtrSettingsOverrides` / `build_aes_256_ctr_settings` (producing a valid `Aes256CtrSettings` through `admit_settings` over `{}`), and `AdmitSettingsSuccessReturnOverrides` / `build_admit_settings_success_return`.
//!   - Untrusted boundary payload invalidator `AdmitSettingsPayloadCorruptions` (`#[derive(Default)]`, `{ pub replacement_document: Option<serde_json::Value>, pub extra_entries: Option<BTreeMap<String, serde_json::Value>> }`) and `invalidate_admit_settings_payload(corruptions: AdmitSettingsPayloadCorruptions) -> serde_json::Value`, plus empty-object document helper `build_empty_settings_document() -> serde_json::Value`.
//!   - Function mock `mock_admit_settings` implementing `AdmitSettingsFn` with identical signature and zero extra parameters, returning `Ok(build_admit_settings_success_return(Default::default()))`.
//!   - Shrinking malformed-settings `proptest` generator `arb_malformed_settings_document() -> MalformedSettingsDocumentStrategy` (naming `pub type MalformedSettingsDocumentStrategy = proptest::strategy::BoxedStrategy<serde_json::Value>;` in `interface.rs` behind `#[cfg(any(test, feature = "test-support"))]`) generating every non-object `UnexpectedJsonValueKind` (`Null`, `Boolean`, `Number`, `Text`, `Array`) and non-empty JSON objects with one or more extra keys (empty key, cipher-parameter-like keys, Unicode keys, multi-key objects, and nested secret-like values), with `FileFailurePersistence::SourceParallel("proptest-regressions")` and persisted `SettingsRegressionCase` fixtures replayed before seeded samples.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/concrete-cipher-aes-256-ctr/fuzz` (`fuzz/Cargo.toml`) configuring bounded maximum input length and run count/duration, exercising only the public and `test-support` surface (`admit_settings` and `AdmitSettingsPayload::try_from` over parsed `serde_json::Value` documents seeded from `arb_malformed_settings_document`), with every reduced failing input persisted as a `SettingsRegressionCase` fixture replayed by `src/settings/test.rs` (`CR-01`).
//!
//! Branches (`UnexpectedJsonValueKind::name`):
//! - `BRANCH-JSON-VALUE-KIND-NAME`: Condition: any closed variant of `UnexpectedJsonValueKind` (`Null`, `Boolean`, `Number`, `Text`, `Array`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling (`"null"`, `"boolean"`, `"number"`, `"text"`, `"array"`) with zero wildcard arms.
//!   Dependency: none.
//!   Outcome: returns the exact `&'static str` spelling.
//!
//! Branches (`Aes256CtrSettings::member`, `Aes256CtrSettingsRefusal::member`):
//! - `BRANCH-SETTINGS-MEMBER-ACCESSOR`: Condition: an admitted `Aes256CtrSettings` value or an `Aes256CtrSettingsRefusal` (`NonObjectDocument` or `UnexpectedKeys`) is queried via `member(&self)`.
//!   Decision: returns the private `member` field of `Aes256CtrSettings` or exhaustively matches both variants of `Aes256CtrSettingsRefusal` to return their bound `member: CipherIdentifier`.
//!   Dependency: none.
//!   Outcome: returns `CipherIdentifier::Aes256Ctr` as a typed closed-set identifier.
//!
//! Branches (`AdmitSettingsPayload::try_from`):
//! - `BRANCH-PAYLOAD-ADMIT-EMPTY-OBJECT`: Condition: untrusted `serde_json::Value` is `serde_json::Value::Object(entries)` with `entries.is_empty()`.
//!   Decision: boundary narrowing guard verifies the JSON value is an object containing zero keys and narrows it to `AdmitSettingsPayload`.
//!   Dependency: none.
//!   Outcome: returns `Ok(AdmitSettingsPayload {})`.
//! - `BRANCH-PAYLOAD-REFUSE-NON-OBJECT`: Condition: untrusted `serde_json::Value` is `Null`, `Bool(_)`, `Number(_)`, `String(_)`, or `Array(_)`.
//!   Decision: exhaustive `match` over `serde_json::Value` classifies the non-object JSON value into `UnexpectedJsonValueKind` (`Null`, `Boolean`, `Number`, `Text`, `Array`), discards the untrusted JSON value so raw payload or secret bytes never enter diagnostics, and fails closed.
//!   Dependency: none.
//!   Outcome: returns `Err(Aes256CtrSettingsRefusal::NonObjectDocument { member: CipherIdentifier::Aes256Ctr, actual_kind })`.
//! - `BRANCH-PAYLOAD-REFUSE-EXTRA-KEYS`: Condition: untrusted `serde_json::Value` is `serde_json::Value::Object(entries)` with `!entries.is_empty()`.
//!   Decision: boundary narrowing guard refuses extra configuration keys because `CipherIdentifier::Aes256Ctr` declares zero configurable settings, collects all present key names into a deterministic ascending `BTreeSet<String>` (independent of `serde_json` map-ordering features), and drops every JSON value so raw secret material cannot enter the refusal.
//!   Dependency: none.
//!   Outcome: returns `Err(Aes256CtrSettingsRefusal::UnexpectedKeys { member: CipherIdentifier::Aes256Ctr, unexpected_keys })`.
//!
//! Branches (`admit_settings`):
//! - `BRANCH-ADMIT-EMPTY-SETTINGS`: Condition: `AdmitSettingsPayload::try_from(payload)` returns `Ok(AdmitSettingsPayload {})` for an empty JSON object `{}` with `deps: &AdmitSettingsDeps` and `params: AdmitSettingsParams`.
//!   Decision: entry boundary guard succeeds; `admit_settings` constructs the private-field `Aes256CtrSettings` bound to `CipherIdentifier::Aes256Ctr` with zero hidden defaults and zero external collaborator calls.
//!   Dependency: `AdmitSettingsPayload::try_from`.
//!   Outcome: returns `Ok(AdmitSettingsSuccessReturn { settings })` where `settings.member() == CipherIdentifier::Aes256Ctr`.
//! - `BRANCH-REFUSE-NON-OBJECT-SETTINGS`: Condition: `AdmitSettingsPayload::try_from(payload)` returns `Err(Aes256CtrSettingsRefusal::NonObjectDocument { member, actual_kind })` for any non-object JSON value (`null`, boolean, number, string, or array).
//!   Decision: entry boundary guard fails closed and `admit_settings` propagates the distinct pre-fold configuration refusal unchanged without constructing `Aes256CtrSettings`.
//!   Dependency: `AdmitSettingsPayload::try_from`.
//!   Outcome: returns `Err(Aes256CtrSettingsRefusal::NonObjectDocument { member: CipherIdentifier::Aes256Ctr, actual_kind })`.
//! - `BRANCH-REFUSE-EXTRA-KEYS-SETTINGS`: Condition: `AdmitSettingsPayload::try_from(payload)` returns `Err(Aes256CtrSettingsRefusal::UnexpectedKeys { member, unexpected_keys })` for any JSON object carrying one or more extra configuration keys.
//!   Decision: entry boundary guard fails closed and `admit_settings` propagates the distinct pre-fold configuration refusal unchanged with deterministic sorted `unexpected_keys` and zero JSON values.
//!   Dependency: `AdmitSettingsPayload::try_from`.
//!   Outcome: returns `Err(Aes256CtrSettingsRefusal::UnexpectedKeys { member: CipherIdentifier::Aes256Ctr, unexpected_keys })`.
