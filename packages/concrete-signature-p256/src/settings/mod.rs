//! Zero-setting configuration admission refusing non-object documents and extra configuration keys (`fuzz/fuzz_targets/settings.rs`) for deterministic `RFC 6979` `ECDSA P-256` (`SignatureIdentifier::P256`, `LC08`) over [`signature_port::declaration`].
//!
//! Deterministic `RFC 6979` `ECDSA P-256` is a pure in-process cryptographic concrete implementing `ISignaturePort` for `LC08` upstream ingest attestations, Stage-1 `Base` accounts and intents, and claim-voucher attestations with zero `entropy-port` dependency (`SignatureCollaboratorSet::None`), zero process-boundary I/O, and zero operational tuning knobs (`CR-03`, `LC08`).
//! This leaf settings folder owns strict pre-fold zero-setting configuration admission narrowing untrusted `serde_json::Value` documents on entry, accepting exclusively an empty JSON object (`{}`), and refusing every non-object value (including `null`) and every object carrying one or more extra keys as a distinct pre-fold configuration refusal separate from family errors, composition refusals, service-declaration refusals, and runtime value refusals.
//! Failing closed on `null`, non-object payloads, and unknown keys prevents silent misconfiguration and cross-member setting leakage before the composition fold executes.
//!
//! Requirements:
//! - `CR-03`
//! - `LC08`
//!
//! Architectural surface and owned types:
//! - Standalone four-slot validating function and signature aliases:
//!   - `AdmitP256SettingsDeps` (fieldless struct deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; empty because pre-fold settings admission is pure in-process validation calling zero external ports or inner families while still supplying every standalone four-slot parameter).
//!   - `AdmitP256SettingsParams` (fieldless struct deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; empty because deterministic `ECDSA P-256` declares zero operational defaults or tunable bounds and binds unconditionally to `SignatureIdentifier::P256`).
//!   - `AdmitP256SettingsPayload` (fieldless struct deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), representing the narrowed empty-object configuration document produced at entry from untrusted `serde_json::Value`.
//!   - `P256Settings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private zero-sized field and zero `Default` impl so downstream `declaration` and `concrete` callers cannot forge admitted settings without passing boundary admission), exposing `pub const fn member_identifier(self) -> SignatureIdentifier` returning `SignatureIdentifier::P256` from [`signature_port::declaration`] (projecting the fixed identifier rather than storing an arbitrary `SignatureIdentifier` field so another member's identifier is unrepresentable).
//!   - `pub type AdmitP256SettingsSuccessReturn = P256Settings;`
//!   - `pub type AdmitP256SettingsErrorReturn = P256SettingsError;`
//!   - `pub type AdmitP256SettingsReturn = Result<AdmitP256SettingsSuccessReturn, AdmitP256SettingsErrorReturn>;`
//!   - `pub type AdmitP256SettingsFn = fn(&AdmitP256SettingsDeps, AdmitP256SettingsParams, serde_json::Value) -> AdmitP256SettingsReturn;`
//!   - `pub fn admit_p256_settings(deps: &AdmitP256SettingsDeps, params: AdmitP256SettingsParams, payload: serde_json::Value) -> AdmitP256SettingsReturn`
//! - Closed non-object JSON value-kind classification and distinct pre-fold configuration refusal:
//!   - `P256NonObjectJsonKind` (closed enum deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; variants `Null`, `Bool`, `Number`, `String`, `Array`, omitting `Object` so an invalid `ExpectedEmptyObject` error is unrepresentable by construction), exposing `pub const ALL: [Self; 5]` in strictly ascending `Ord` order and total `pub const fn name(self) -> &'static str` mapping to `"null"`, `"bool"`, `"number"`, `"string"`, and `"array"`.
//!   - `P256SettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` handles, secret-free, and returning `None` from `std::error::Error::source`), exposing `pub const fn member_identifier(&self) -> SignatureIdentifier` returning `SignatureIdentifier::P256`:
//!     - `ExpectedEmptyObject { actual_kind: P256NonObjectJsonKind }` — raised on any non-object JSON value, discarding the raw JSON value immediately so untrusted or accidentally supplied secret strings, numbers, or arrays never enter errors, `Debug`, `Display`, or telemetry.
//!     - `UnexpectedConfigurationKeys { unexpected_keys: BTreeSet<String> }` — raised on any non-empty JSON object, moving unrecognized boundary key names into a deterministic ascending `BTreeSet<String>` (immune to workspace-level `serde_json` `preserve_order` feature unification) and discarding every associated JSON value immediately so accidentally supplied secret values never enter errors, `Debug`, `Display`, or telemetry.
//!     - `Display` renders `SignatureIdentifier::P256.name()` together with `actual_kind.name()` or the ascending `unexpected_keys` names and never renders JSON values.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object overrides and valid-object builders (omitting invalidators because the owned structs are fieldless): `AdmitP256SettingsDepsOverrides` / `build_admit_p256_settings_deps`, `AdmitP256SettingsParamsOverrides` / `build_admit_p256_settings_params`, `AdmitP256SettingsPayloadOverrides` / `build_admit_p256_settings_payload`, `P256SettingsOverrides` / `build_p256_settings` (producing admitted `P256Settings` through `admit_p256_settings` over `{}`), and `P256SettingsFuzzRegressionCaseOverrides` / `build_p256_settings_fuzz_regression_case`.
//!   - Standalone function mock `mock_admit_p256_settings` matching `AdmitP256SettingsFn` with identical signature and zero extra parameters, returning `Ok(build_p256_settings(Default::default()))`.
//!   - Named `proptest` strategy return alias `P256MalformedSettingsStrategy` and shrinking malformed-settings generator `arb_malformed_p256_settings() -> P256MalformedSettingsStrategy` covering every closed `P256NonObjectJsonKind` variant (`Null`, `Bool`, `Number`, `String`, `Array`) and non-empty JSON objects with one or more extra keys (empty key, ASCII and Unicode keys, misdirected operational keys, multi-key sets, and nested values).
//!   - Persisted regression fixture type `P256SettingsFuzzRegressionCase` and static persisted regression corpus replayed by unit tests ahead of newly generated seeded `proptest` samples.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/concrete-signature-p256/fuzz` (`fuzz/Cargo.toml`) exercising only the public and `test-support` surface over bounded untrusted JSON inputs routed to `admit_p256_settings`, seeded from `arb_malformed_p256_settings`, declaring bounded maximum input length and run count or duration, and persisting reduced failing inputs as `P256SettingsFuzzRegressionCase` fixtures replayed by the unit tests (`CR-03`, `LC08`).
//!
//! Branches (`admit_p256_settings`):
//! - `BRANCH-ADMIT-EMPTY-OBJECT`: Condition: untrusted `payload` is `serde_json::Value::Object(map)` with `map.is_empty()`.
//!   Decision: entry narrowing validates `payload` into `AdmitP256SettingsPayload` and constructs admitted `P256Settings` bound to `SignatureIdentifier::P256` from [`signature_port::declaration`]. Dependency: none.
//!   Outcome: returns `Ok(P256Settings)`.
//! - `BRANCH-REFUSE-NON-OBJECT`: Condition: untrusted `payload` is `serde_json::Value::Null`, `Bool`, `Number`, `String`, or `Array`.
//!   Decision: exhaustive `match` maps `payload` to its closed `P256NonObjectJsonKind` variant and discards the raw JSON value immediately. Dependency: none.
//!   Outcome: returns `Err(P256SettingsError::ExpectedEmptyObject { actual_kind })`.
//! - `BRANCH-REFUSE-EXTRA-KEYS`: Condition: untrusted `payload` is `serde_json::Value::Object(map)` with `!map.is_empty()`.
//!   Decision: non-empty map check rejects extra configuration keys, collects owned key names into an ascending `BTreeSet<String>`, and discards all associated JSON values immediately. Dependency: none.
//!   Outcome: returns `Err(P256SettingsError::UnexpectedConfigurationKeys { unexpected_keys })`.
//!
//! Branches (`P256NonObjectJsonKind::name`):
//! - `BRANCH-NON-OBJECT-JSON-KIND-NAME`: Condition: any closed `P256NonObjectJsonKind` variant (`Null`, `Bool`, `Number`, `String`, `Array`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct static lowercase spelling (`"null"`, `"bool"`, `"number"`, `"string"`, `"array"`). Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str`.
//!
//! Branches (`P256Settings::member_identifier`, `P256SettingsError::member_identifier`):
//! - `BRANCH-MEMBER-IDENTIFIER-P256`: Condition: `P256Settings::member_identifier(self)` or `P256SettingsError::member_identifier(&self)` is called.
//!   Decision: constant projection binds admitted settings and configuration refusals unconditionally to `SignatureIdentifier::P256` from [`signature_port::declaration`]. Dependency: none.
//!   Outcome: returns `SignatureIdentifier::P256`.
