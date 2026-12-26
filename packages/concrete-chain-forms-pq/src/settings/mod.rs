//! Zero-setting pre-fold configuration admission for `concrete-chain-forms-pq` refusing extra configuration keys over [`chain_forms_port::declaration`].
//!
//! This leaf concrete folder admits operational configuration documents for the Stage-2 `Chain_PQ` `IChainFormsPort` concrete (`ChainFormsIdentifier::Pq`, `64`-byte `bytes64` native principals `LC04`, `512`-bit `QRVM` `PqWords512` word layout, `chainpq:<chain_id>` `ML-DSA-87` explicit-`IntentNonce` signed intents `LC-13`, and `UnchainedLnp22`/`AlternativeDConjunctive` delivery-proof transcripts `CR-09`).
//! Because `concrete-chain-forms-pq` is a pure in-process cryptographic chain-forms concrete with zero operational knobs, it declares zero settings, emits zero telemetry or tracing spans, carries zero process-boundary dependencies, and refuses every non-object document or extra configuration key as a distinct pre-fold configuration refusal before DAG fold admission.
//!
//! Requirements:
//! - `CR-09`
//! - `LC-13`
//! - `LC04`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across closed-enum variants):
//! - Diagnostic bound constant:
//!   - `MAX_REPORTED_UNEXPECTED_KEYS: usize` (`16`), bounding the number of unexpected top-level key names copied into an error diagnostic while still recording exact `total_unexpected_keys: usize` so adversarial documents with many keys never cause unbounded error formatting.
//! - Closed JSON kind classifier (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `SettingsJsonValueKind` (`Null`, `Boolean`, `Number`, `Text`, `Array`, `Object`), exposing `ALL` in strictly ascending `Ord` order and total lowercase `const fn name(self) -> &'static str` (`"null"`, `"boolean"`, `"number"`, `"text"`, `"array"`, `"object"`).
//! - Admitted zero-setting witness (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `PqChainFormsSettings`, keeping `member_identifier: ChainFormsIdentifier` private so values can be obtained exclusively through `admit_pq_chain_forms_settings` (guaranteeing pre-fold admission by construction) and exposing `pub const fn member_identifier(self) -> ChainFormsIdentifier`.
//! - Standalone four-slot validating function and slot types:
//!   - `AdmitPqChainFormsSettingsDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), fieldless because pure zero-setting admission invokes zero collaborators.
//!   - `AdmitPqChainFormsSettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), carrying `member_identifier: ChainFormsIdentifier` from [`chain_forms_port::declaration`].
//!   - `AdmitPqChainFormsSettingsSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), carrying `settings: PqChainFormsSettings`.
//!   - `AdmitPqChainFormsSettingsReturn = Result<AdmitPqChainFormsSettingsSuccessReturn, PqChainFormsSettingsConfigurationRefusal>`.
//!   - `AdmitPqChainFormsSettingsFn = fn(&AdmitPqChainFormsSettingsDeps, AdmitPqChainFormsSettingsParams, serde_json::Value) -> AdmitPqChainFormsSettingsReturn`.
//!   - `pub fn admit_pq_chain_forms_settings(deps: &AdmitPqChainFormsSettingsDeps, params: AdmitPqChainFormsSettingsParams, payload: serde_json::Value) -> AdmitPqChainFormsSettingsReturn`.
//! - Distinct pre-fold configuration refusal (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` handles and zero raw secret bytes, separate from `ChainFormsError` and runtime value refusals):
//!   - `PqChainFormsSettingsConfigurationRefusal`:
//!     - `UnexpectedMemberIdentifier { expected_member: ChainFormsIdentifier, actual_member: ChainFormsIdentifier }`
//!     - `NonObjectDocument { actual_kind: SettingsJsonValueKind }`
//!     - `UnexpectedConfigurationKeys { member_identifier: ChainFormsIdentifier, unexpected_keys: Vec<String>, total_unexpected_keys: usize }`
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, `Option`-override builders (`*Overrides`, `build_*`) for `AdmitPqChainFormsSettingsDeps`, `AdmitPqChainFormsSettingsParams`, `AdmitPqChainFormsSettingsSuccessReturn`, and `PqChainFormsSettings`, function mock `mock_admit_pq_chain_forms_settings`, shrinking `proptest` malformed-settings generator `arb_malformed_pq_chain_forms_settings_document` (covering all non-object JSON kinds and non-empty objects including documents exceeding `MAX_REPORTED_UNEXPECTED_KEYS` keys), persisted unit-test regression fixtures, and coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` (`fuzz/Cargo.toml`).
//!
//! Branches (`admit_pq_chain_forms_settings`):
//! - `BRANCH-SETTINGS-REFUSE-WRONG-MEMBER-IDENTIFIER`:
//!   Condition: `params.member_identifier != ChainFormsIdentifier::Pq`.
//!   Decision: refuses admission before inspecting `payload` so settings intended for another chain-forms member (`ChainFormsIdentifier::Evm`) never initialize `concrete-chain-forms-pq`.
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`].
//!   Outcome: returns `Err(PqChainFormsSettingsConfigurationRefusal::UnexpectedMemberIdentifier { expected_member: ChainFormsIdentifier::Pq, actual_member: params.member_identifier })`.
//! - `BRANCH-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT`:
//!   Condition: `params.member_identifier == ChainFormsIdentifier::Pq` and `payload` is not `serde_json::Value::Object(_)` (`Null`, `Bool`, `Number`, `String`, or `Array`).
//!   Decision: narrows untrusted `serde_json::Value` on entry, classifies the top-level JSON variant into `SettingsJsonValueKind`, and fails closed with a distinct pre-fold configuration refusal.
//!   Dependency: `SettingsJsonValueKind`.
//!   Outcome: returns `Err(PqChainFormsSettingsConfigurationRefusal::NonObjectDocument { actual_kind })`.
//! - `BRANCH-SETTINGS-REFUSE-EXTRA-KEYS`:
//!   Condition: `params.member_identifier == ChainFormsIdentifier::Pq` and `payload` is `serde_json::Value::Object(map)` with `!map.is_empty()`.
//!   Decision: enforces strict zero-setting admission by collecting top-level keys in deterministic ascending lexicographic order, taking at most `MAX_REPORTED_UNEXPECTED_KEYS` keys alongside exact `total_unexpected_keys = map.len()`, and refusing the document as a distinct pre-fold configuration refusal.
//!   Dependency: none.
//!   Outcome: returns `Err(PqChainFormsSettingsConfigurationRefusal::UnexpectedConfigurationKeys { member_identifier: ChainFormsIdentifier::Pq, unexpected_keys, total_unexpected_keys })`.
//! - `BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT`:
//!   Condition: `params.member_identifier == ChainFormsIdentifier::Pq` and `payload` is an empty JSON object (`serde_json::Value::Object(map)` with `map.is_empty()`).
//!   Decision: admits the zero-setting configuration document and constructs `PqChainFormsSettings` bound to `ChainFormsIdentifier::Pq` with zero side effects.
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`].
//!   Outcome: returns `Ok(AdmitPqChainFormsSettingsSuccessReturn { settings })` where `settings.member_identifier() == ChainFormsIdentifier::Pq`.
//!
//! Branches (`PqChainFormsSettings::member_identifier`):
//! - `BRANCH-SETTINGS-MEMBER-IDENTIFIER-READ`:
//!   Condition: `PqChainFormsSettings::member_identifier(self)` is called on an admitted `PqChainFormsSettings`.
//!   Decision: returns the privately bound `ChainFormsIdentifier::Pq`.
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`].
//!   Outcome: returns `ChainFormsIdentifier::Pq`.
//!
//! Branches (`SettingsJsonValueKind::name` and canonical closed-set ordering):
//! - `BRANCH-SETTINGS-JSON-KIND-NAME-AND-ORDER`:
//!   Condition: any `SettingsJsonValueKind` variant is queried via `name(self)`, compared via `PartialOrd`/`Ord`, or collected into `BTreeSet`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its canonical lowercase spelling (`"null"`, `"boolean"`, `"number"`, `"text"`, `"array"`, `"object"`), and derived `Ord` matches `SettingsJsonValueKind::ALL` in strictly ascending order.
//!   Dependency: none.
//!   Outcome: returns the exact `&'static str` spelling and preserves strictly ascending `ALL` order.
//!
//! Branches (`Display` and `std::error::Error::source` on `PqChainFormsSettingsConfigurationRefusal`):
//! - `BRANCH-SETTINGS-REFUSAL-DISPLAY-AND-SOURCE`:
//!   Condition: any `PqChainFormsSettingsConfigurationRefusal` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free diagnostic details using `ChainFormsIdentifier::name`, `SettingsJsonValueKind::name`, and bounded sorted unexpected key names, and returns `None` from `Error::source`.
//!   Dependency: `ChainFormsIdentifier::name` from [`chain_forms_port::declaration`], `SettingsJsonValueKind::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message (`std::fmt::Result`) or returns `None`.
