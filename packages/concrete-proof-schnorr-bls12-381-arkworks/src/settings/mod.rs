//! Zero-setting configuration admission refusing extra configuration keys for the `BLS12-381` `arkworks` `E_o`-chained Schnorr delivery-proof concrete over [`proof_port::declaration`].
//!
//! This leaf configuration-intake folder sits at the entry of `concrete-proof-schnorr-bls12-381-arkworks` with zero sibling-folder or process-boundary dependencies and zero leaked concrete, vendor, or algebraic-capability types.
//! Composition roots invoke it before the declaration DAG fold for `DeliveryProofIdentifier::SchnorrBls12_381Arkworks` (`name() == "schnorr_bls12_381_arkworks"`, `CR-09`).
//! Because this pure in-process cryptographic concrete declares zero operational settings, admission narrows untrusted `serde_json::Value` documents strictly to an empty JSON object `{}` and fails closed with a distinct pre-fold configuration refusal on every non-object JSON value or object containing any extra key.
//!
//! Requirements:
//! - `CR-09`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Standalone four-slot validating function and named aliases:
//!   - `AdmitSchnorrBls12_381ArkworksSettingsDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless dependency struct.
//!     - Rationale: retains the standard four-slot standalone function signature while holding zero collaborator handles because pure in-process zero-setting boundary validation performs no I/O and makes no inner family calls.
//!   - `AdmitSchnorrBls12_381ArkworksSettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless parameter struct.
//!     - Rationale: fixes member identity to `DeliveryProofIdentifier::SchnorrBls12_381Arkworks` inside this concrete package so no caller can supply a mismatched member identifier or operational knob.
//!   - `AdmitSchnorrBls12_381ArkworksSettingsReturn`: `Result<SchnorrBls12_381ArkworksSettings, SchnorrBls12_381ArkworksSettingsError>`.
//!   - `AdmitSchnorrBls12_381ArkworksSettingsFn`: `fn(&AdmitSchnorrBls12_381ArkworksSettingsDeps, AdmitSchnorrBls12_381ArkworksSettingsParams, serde_json::Value) -> AdmitSchnorrBls12_381ArkworksSettingsReturn`.
//!   - `admit_schnorr_bls12_381_arkworks_settings(deps: &AdmitSchnorrBls12_381ArkworksSettingsDeps, params: AdmitSchnorrBls12_381ArkworksSettingsParams, payload: serde_json::Value) -> AdmitSchnorrBls12_381ArkworksSettingsReturn`: narrows the untrusted `serde_json::Value` payload on entry via `SchnorrBls12_381ArkworksSettingsPayload::try_new` and constructs the admitted `SchnorrBls12_381ArkworksSettings` via `SchnorrBls12_381ArkworksSettings::from_payload`.
//! - Narrowed payload witness and admitted zero-setting value (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private fields, zero secret material):
//!   - `SchnorrBls12_381ArkworksSettingsPayload` (`SchnorrBls12_381ArkworksSettingsPayloadReturn` = `Result<SchnorrBls12_381ArkworksSettingsPayload, SchnorrBls12_381ArkworksSettingsError>`): constructed exclusively via `SchnorrBls12_381ArkworksSettingsPayload::try_new(raw_document: serde_json::Value) -> SchnorrBls12_381ArkworksSettingsPayloadReturn`, admitting strictly `serde_json::Value::Object(map)` with `map.is_empty()` and refusing every non-object value or non-empty object.
//!   - `SchnorrBls12_381ArkworksSettings`: constructed exclusively from a proven `SchnorrBls12_381ArkworksSettingsPayload` via infallible `SchnorrBls12_381ArkworksSettings::from_payload(payload: SchnorrBls12_381ArkworksSettingsPayload) -> Self`, exposing `const fn member_identifier(self) -> DeliveryProofIdentifier` returning `DeliveryProofIdentifier::SchnorrBls12_381Arkworks`.
//! - Closed non-object JSON value kind identifier (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `NonObjectJsonKind`: variants `Null`, `Bool`, `Number`, `String`, `Array`, exposing `ALL: [Self; 5]` in strictly ascending `Ord` order and total `const fn name(self) -> &'static str` mapping exhaustively to `"null"`, `"bool"`, `"number"`, `"string"`, and `"array"`.
//!     - Rationale: excludes `Object` so `ExpectedJsonObject` cannot represent an illegal `"object"` actual kind, types the refused JSON kind without carrying closed-set names as raw text, and omits `try_from_name` and wire codes because values are classified directly from `serde_json::Value` discriminants and never admitted from text or transmitted on a wire protocol.
//! - Uniquely owned secret-free thread-safe pre-fold configuration refusal error (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles, zero raw secret or untrusted JSON values):
//!   - `SchnorrBls12_381ArkworksSettingsError`:
//!     - `ExpectedJsonObject { member_identifier: DeliveryProofIdentifier, actual_kind: NonObjectJsonKind }`
//!     - `UnexpectedKeys { member_identifier: DeliveryProofIdentifier, unexpected_keys: BTreeSet<String> }` (guaranteed non-empty)
//!     - Rationale: forms a distinct pre-fold configuration refusal error class separate from `DeliveryProofError`, service-declaration refusals, composition refusals, and runtime value refusals; collects rejected key names into a sorted `BTreeSet<String>` for deterministic equality and diagnostic rendering while discarding all untrusted JSON values so secrets passed under unrecognized keys never enter errors or logs.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` structs and builders `build_admit_schnorr_bls12_381_arkworks_settings_deps`, `build_admit_schnorr_bls12_381_arkworks_settings_params`, `build_schnorr_bls12_381_arkworks_settings_payload`, `build_schnorr_bls12_381_arkworks_settings`, and `build_valid_schnorr_bls12_381_arkworks_settings_document`.
//!   - Per-failure-class invalidators and deterministic seeded `proptest` malformed-settings generators (`MalformedSettingsDocumentStrategy`, `arb_malformed_schnorr_bls12_381_arkworks_settings_document`) covering every `NonObjectJsonKind` variant (`Null`, `Bool`, `Number`, `String`, `Array`) and non-empty JSON objects carrying single, multiple, nested, or secret-shaped extra keys, with automatic shrinking and persisted regression replay in `test.rs` ahead of fresh seeded cases.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` (`fuzz/Cargo.toml`):
//!   - Feeds untrusted JSON byte documents through `admit_schnorr_bls12_381_arkworks_settings` with bounded maximum input length and run budget, seeded from the `test-support` malformed-settings generators, proving panic-free total refusal on every non-empty-object input and strict admission of `{}` bound to `DeliveryProofIdentifier::SchnorrBls12_381Arkworks`, persisting reduced failing inputs as unit-test regression fixtures.
//!
//! Branches (`admit_schnorr_bls12_381_arkworks_settings`, `SchnorrBls12_381ArkworksSettingsPayload::try_new`, `SchnorrBls12_381ArkworksSettings::from_payload`, and `SchnorrBls12_381ArkworksSettings::member_identifier`):
//! - `BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT`:
//!   Condition: `payload` is `serde_json::Value::Object(map)` with `map.is_empty()`.
//!   Decision: `SchnorrBls12_381ArkworksSettingsPayload::try_new` narrows the untrusted empty JSON object into a proven `SchnorrBls12_381ArkworksSettingsPayload` without applying any hidden default, and `SchnorrBls12_381ArkworksSettings::from_payload` constructs the zero-setting configuration value fixed to `DeliveryProofIdentifier::SchnorrBls12_381Arkworks` (`CR-09`).
//!   Dependency: `SchnorrBls12_381ArkworksSettingsPayload::try_new` and `SchnorrBls12_381ArkworksSettings::from_payload` (no external port or inner family call).
//!   Outcome: returns `Ok(SchnorrBls12_381ArkworksSettings)` whose `member_identifier()` equals `DeliveryProofIdentifier::SchnorrBls12_381Arkworks`.
//! - `BRANCH-SETTINGS-REFUSE-NON-OBJECT-JSON`:
//!   Condition: `payload` is any non-object `serde_json::Value` variant (`Value::Null`, `Value::Bool(_)`, `Value::Number(_)`, `Value::String(_)`, or `Value::Array(_)`).
//!   Decision: `SchnorrBls12_381ArkworksSettingsPayload::try_new` exhaustively classifies the untrusted JSON discriminant into `NonObjectJsonKind::{Null, Bool, Number, String, Array}`, drops the untrusted payload value, and fails closed as a pre-fold configuration refusal (`CR-09`).
//!   Dependency: `SchnorrBls12_381ArkworksSettingsPayload::try_new` (no external port or inner family call).
//!   Outcome: returns `Err(SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject { member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks, actual_kind })`.
//! - `BRANCH-SETTINGS-REFUSE-EXTRA-KEYS`:
//!   Condition: `payload` is `serde_json::Value::Object(map)` with `!map.is_empty()`.
//!   Decision: `SchnorrBls12_381ArkworksSettingsPayload::try_new` collects every rejected key name into a non-empty sorted `BTreeSet<String>`, discards all associated JSON values so untrusted or secret values never enter error diagnostics, and fails closed under strict zero-setting admission before the declaration fold (`CR-09`).
//!   Dependency: `SchnorrBls12_381ArkworksSettingsPayload::try_new` (no external port or inner family call).
//!   Outcome: returns `Err(SchnorrBls12_381ArkworksSettingsError::UnexpectedKeys { member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks, unexpected_keys })`.
//! - `BRANCH-SETTINGS-MEMBER-IDENTIFIER`:
//!   Condition: `member_identifier(self)` is queried on any admitted `SchnorrBls12_381ArkworksSettings`.
//!   Decision: total `const` projection returns the concrete package's fixed `DeliveryProofIdentifier::SchnorrBls12_381Arkworks` without text comparison (`CR-09`).
//!   Dependency: none.
//!   Outcome: returns `DeliveryProofIdentifier::SchnorrBls12_381Arkworks`.
//!
//! Branches (`NonObjectJsonKind::name` and closed-set ordering across `NonObjectJsonKind`, `AdmitSchnorrBls12_381ArkworksSettingsDeps`, `AdmitSchnorrBls12_381ArkworksSettingsParams`, `SchnorrBls12_381ArkworksSettingsPayload`, and `SchnorrBls12_381ArkworksSettings`):
//! - `BRANCH-NON-OBJECT-JSON-KIND-SPELLING-AND-ORDER`:
//!   Condition: any closed `NonObjectJsonKind` variant (`Null`, `Bool`, `Number`, `String`, `Array`) is queried via `name(self)`, or closed-set values in `settings` are compared via `PartialOrd` / `Ord` or inserted into a `BTreeSet`.
//!   Decision: exhaustive `match` maps each `NonObjectJsonKind` variant to its distinct lowercase spelling (`"null"`, `"bool"`, `"number"`, `"string"`, `"array"`), and derived `Ord` orders `NonObjectJsonKind::ALL` strictly ascending in declaration order (`CR-09`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling or `std::cmp::Ordering` matching `NonObjectJsonKind::ALL`.
//!
//! Branches (`SchnorrBls12_381ArkworksSettingsError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE`:
//!   Condition: any `SchnorrBls12_381ArkworksSettingsError` variant (`ExpectedJsonObject` or `UnexpectedKeys`) is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic message using `DeliveryProofIdentifier::name` from [`proof_port::declaration`] (`"schnorr_bls12_381_arkworks"`), `NonObjectJsonKind::name` on `ExpectedJsonObject`, or the sorted `BTreeSet` key list on `UnexpectedKeys` (omitting all untrusted JSON values), and returns `None` from `Error::source` across both leaf pre-fold refusal variants (`CR-09`).
//!   Dependency: `DeliveryProofIdentifier::name` from [`proof_port::declaration`], `NonObjectJsonKind::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the secret-free diagnostic message returning `std::fmt::Result`, or returns `None` from `Error::source`.
