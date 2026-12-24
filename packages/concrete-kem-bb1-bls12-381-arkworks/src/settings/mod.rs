//! Strict zero-setting configuration admission refusing extra configuration keys for the `BLS12-381` `arkworks` Boneh–Boyen credential KEM concrete over [`kem_port::declaration`].
//!
//! This leaf folder of `concrete-kem-bb1-bls12-381-arkworks` carries zero sibling-folder, process-boundary, or algebraic-capability dependencies, narrows untrusted `serde_json::Value` configuration documents on entry, admits only an empty JSON object bound to `KemIdentifier::Bb1Bls12_381Arkworks` from [`kem_port::declaration`] with zero operational settings, raises a distinct pre-fold configuration refusal for non-object documents or unexpected configuration keys, and pairs with the external coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` (`fuzz/Cargo.toml`).
//!
//! Requirements:
//! - `CR-08`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed-set non-object JSON value kind `NonObjectJsonValueKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), declaring `ALL: [Self; 5]` in declared ascending `Ord` order (`Null`, `Bool`, `Number`, `String`, `Array`) and total lowercase snake-case `const fn name(self) -> &'static str` (`"null"`, `"bool"`, `"number"`, `"string"`, `"array"`).
//!   Omitting `Object` makes an admitted JSON object unrepresentable inside non-object configuration refusals while keeping refusal diagnostics typed rather than carrying closed-set kind names as text.
//! - Admitted zero-setting value object `Bb1Bls12_381ArkworksSettings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) and fieldless constructor params `Bb1Bls12_381ArkworksZeroSettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Holds a private `member_identifier: KemIdentifier` field fixed to `KemIdentifier::Bb1Bls12_381Arkworks` from [`kem_port::declaration`] and zero operational setting fields, keeping fields private so external callers cannot fabricate an unadmitted settings value via struct-literal construction or bind another `KemIdentifier`.
//!   - Exposes total infallible constructor `const fn new(params: Bb1Bls12_381ArkworksZeroSettingsParams) -> Self` (zero runtime checks, zero defaults or fallbacks, always binding `KemIdentifier::Bb1Bls12_381Arkworks`) and `const fn member_identifier(self) -> KemIdentifier`.
//! - Secret-free, uniquely owned pre-fold configuration refusal `Bb1Bls12_381ArkworksSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero untrusted JSON values), distinct from `kem-port` family errors, composition refusals, service-declaration refusals, and runtime value refusals:
//!   - `NonObjectDocument { member: KemIdentifier, actual_kind: NonObjectJsonValueKind }` — refuses any untrusted configuration document that is not a JSON object.
//!   - `UnexpectedKeys { member: KemIdentifier, unexpected_keys: BTreeSet<String> }` — refuses any JSON object carrying one or more unexpected configuration keys, storing only the distinct unrecognized key names in deterministic lexicographic `BTreeSet` order and discarding all associated JSON values without formatting or retaining them so misconfigured secret values never enter error state or diagnostics.
//!   - Exposes `const fn member(&self) -> KemIdentifier`.
//! - Validating four-slot standalone configuration-admission surface:
//!   - Fieldless `Bb1Bls12_381ArkworksSettingsAdmissionDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero collaborator handles because pure in-process zero-setting admission invokes no port or sibling folder) and fieldless `Bb1Bls12_381ArkworksSettingsAdmissionParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - Named two-arm return alias `Bb1Bls12_381ArkworksSettingsAdmissionReturn = Result<Bb1Bls12_381ArkworksSettings, Bb1Bls12_381ArkworksSettingsError>` and named function type `Bb1Bls12_381ArkworksSettingsAdmissionFn = fn(&Bb1Bls12_381ArkworksSettingsAdmissionDeps, Bb1Bls12_381ArkworksSettingsAdmissionParams, serde_json::Value) -> Bb1Bls12_381ArkworksSettingsAdmissionReturn`.
//!   - Primary exported validating function `admit_bb1_bls12_381_arkworks_settings(deps: &Bb1Bls12_381ArkworksSettingsAdmissionDeps, params: Bb1Bls12_381ArkworksSettingsAdmissionParams, payload: serde_json::Value) -> Bb1Bls12_381ArkworksSettingsAdmissionReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object builders (`build_bb1_bls12_381_arkworks_zero_settings_params`, `build_bb1_bls12_381_arkworks_settings`, `build_bb1_bls12_381_arkworks_settings_admission_deps`, `build_bb1_bls12_381_arkworks_settings_admission_params`), valid empty-object document builder (`build_valid_bb1_bls12_381_arkworks_settings_document`), and deterministic seeded malformed-settings generators (`malformed_bb1_bls12_381_arkworks_settings_corpus` and `malformed_bb1_bls12_381_arkworks_settings_strategy` covering all five `NonObjectJsonValueKind` variants plus single-key, multi-key, empty-key, Unicode-key, and nested-value JSON objects) seeding the external `fuzz/fuzz_targets/settings.rs` target (`fuzz/Cargo.toml`) with bounded input length, shrinking, and persisted unit-test regression replay.
//!
//! Branches (`NonObjectJsonValueKind::name`):
//! - `BRANCH-NON-OBJECT-JSON-VALUE-KIND-NAME`:
//!   Condition: any closed variant of `NonObjectJsonValueKind` (`Null`, `Bool`, `Number`, `String`, or `Array`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"null"`, `"bool"`, `"number"`, `"string"`, `"array"`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//!
//! Branches (`Bb1Bls12_381ArkworksSettings::new`, `Bb1Bls12_381ArkworksSettings::member_identifier`):
//! - `BRANCH-ZERO-SETTINGS-CONSTRUCT`:
//!   Condition: caller constructs admitted zero settings via `Bb1Bls12_381ArkworksSettings::new(Bb1Bls12_381ArkworksZeroSettingsParams {})` and queries `member_identifier(self)`.
//!   Decision: total infallible construction binds the private member identifier to `KemIdentifier::Bb1Bls12_381Arkworks` with zero operational settings, zero runtime checks, and zero defaults.
//!   Dependency: none.
//!   Outcome: returns `Bb1Bls12_381ArkworksSettings` whose `member_identifier(self)` returns `KemIdentifier::Bb1Bls12_381Arkworks`.
//!
//! Branches (`Bb1Bls12_381ArkworksSettingsError::member`):
//! - `BRANCH-SETTINGS-ERROR-MEMBER`:
//!   Condition: any variant of `Bb1Bls12_381ArkworksSettingsError` (`NonObjectDocument` or `UnexpectedKeys`) is queried via `member(&self)`.
//!   Decision: exhaustive `match` projects the `KemIdentifier` stored in the refusal variant.
//!   Dependency: none.
//!   Outcome: returns the variant's bound `KemIdentifier` (`KemIdentifier::Bb1Bls12_381Arkworks` on every refusal returned by `admit_bb1_bls12_381_arkworks_settings`).
//!
//! Branches (`admit_bb1_bls12_381_arkworks_settings`):
//! - `BRANCH-ADMIT-EMPTY-OBJECT`:
//!   Condition: untrusted `payload` is `serde_json::Value::Object(entries)` with `entries.is_empty()`.
//!   Decision: exhaustive `match` on `payload` admits the JSON object variant, confirms zero keys are present, and constructs the admitted zero-setting value bound to `KemIdentifier::Bb1Bls12_381Arkworks`.
//!   Dependency: `Bb1Bls12_381ArkworksSettings::new`.
//!   Outcome: returns `Ok(Bb1Bls12_381ArkworksSettings)` with `member_identifier() == KemIdentifier::Bb1Bls12_381Arkworks`.
//! - `BRANCH-REFUSE-EXTRA-KEYS`:
//!   Condition: untrusted `payload` is `serde_json::Value::Object(entries)` with `!entries.is_empty()` (one or more unexpected configuration keys).
//!   Decision: exhaustive `match` on `payload` detects a non-empty JSON object under strict zero-setting admission, collects only the distinct unrecognized key names into a sorted `BTreeSet<String>`, and discards all associated JSON values without formatting or retaining them.
//!   Dependency: none.
//!   Outcome: returns `Err(Bb1Bls12_381ArkworksSettingsError::UnexpectedKeys { member: KemIdentifier::Bb1Bls12_381Arkworks, unexpected_keys })` as a distinct pre-fold configuration refusal.
//! - `BRANCH-REFUSE-NON-OBJECT-DOCUMENT`:
//!   Condition: untrusted `payload` is `serde_json::Value::Null`, `serde_json::Value::Bool(_)`, `serde_json::Value::Number(_)`, `serde_json::Value::String(_)`, or `serde_json::Value::Array(_)`.
//!   Decision: exhaustive `match` on `payload` maps each non-object JSON variant to its closed-set `NonObjectJsonValueKind` (`Null`, `Bool`, `Number`, `String`, or `Array`) without wildcard arms and discards the raw JSON value.
//!   Dependency: none.
//!   Outcome: returns `Err(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument { member: KemIdentifier::Bb1Bls12_381Arkworks, actual_kind })` as a distinct pre-fold configuration refusal.
