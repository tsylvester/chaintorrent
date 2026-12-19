//! Zero-setting configuration admission refusing extra configuration keys for the `NIST SP 800-185` `KMAC256` member over [`kdf_port::declaration`].
//!
//! This leaf concrete-package folder owns pre-fold operational settings admission for the selectable `KdfIdentifier::Kmac256` member in `concrete-kdf-kmac256`, carrying zero algebraic-capability, vendor, or process-boundary dependencies.
//! Rationale: `NIST SP 800-185` `KMAC256` is a pure deterministic in-memory sponge transform whose operation mode, domain profile, customization policy, context form, output width, and target output form are fixed exclusively by fold-admitted `KdfPlanParams` and `KdfMemberDeclaration` in [`kdf_port::declaration`]; declaring zero operational settings and refusing every configuration key prevents hidden cryptographic defaults, unvalidated domain-label overrides, and raw secret material in member configuration documents, surfacing violations as a distinct pre-run configuration refusal separate from composition refusals, service-declaration refusals, and runtime family errors.
//!
//! Requirements:
//! - `CR-05`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Member identity and zero-setting constants:
//!   - `KMAC256_MEMBER_IDENTIFIER` (`KdfIdentifier::Kmac256` from [`kdf_port::declaration`]) and `KMAC256_DECLARED_SETTING_COUNT` (`0_usize`).
//! - Closed unit-variant JSON document-kind identifier `Kmac256SettingsJsonKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), paired with `Kmac256SettingsJsonKindAdmissionReturn` (`Result<Kmac256SettingsJsonKind, Kmac256SettingsConfigurationRefusal>`):
//!   - Variants `Null`, `Bool`, `Number`, `String`, `Array`, and `Object` (`ALL: [Self; 6]` in strictly ascending `Ord` and `wire_code` order; total lowercase `const fn name(self) -> &'static str` spellings `"null"`, `"bool"`, `"number"`, `"string"`, `"array"`, and `"object"`; distinct nonzero `const fn wire_code(self) -> u8` across `1_u8..=6_u8` with `0_u8` reserved outside `ALL` so zeroed memory never aliases a valid variant; `const fn from_json_value(value: &serde_json::Value) -> Self` via exhaustive six-arm `match`; `try_from_name(name: &str)` delegated by `TryFrom<&str>`; and `try_from_wire_code(wire_code: u8)` delegated by `TryFrom<u8>`).
//! - Narrowed payload and admitted zero-setting value objects (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private fields, zero production `Default` implementations):
//!   - `AdmitKmac256SettingsPayload` (constructed at the untrusted JSON boundary via `AdmitKmac256SettingsPayload::try_new(params: AdmitKmac256SettingsPayloadConstructorParams) -> AdmitKmac256SettingsPayloadTryNewReturn` over `AdmitKmac256SettingsPayloadConstructorParams { pub document: serde_json::Value }`, and from typed state via infallible `AdmitKmac256SettingsPayload::from_empty_object(params: AdmitKmac256SettingsEmptyObjectParams) -> Self` over `AdmitKmac256SettingsEmptyObjectParams {}`).
//!   - `Kmac256Settings` (exposing `MEMBER: KdfIdentifier = KMAC256_MEMBER_IDENTIFIER`, `DECLARED_SETTING_COUNT: usize = KMAC256_DECLARED_SETTING_COUNT`, `const fn member(self) -> KdfIdentifier`, and `const fn declared_setting_count(self) -> usize`; constructed from validated payload state via infallible `Kmac256Settings::from_admitted_payload(params: Kmac256SettingsAdmittedParams) -> Self` over `Kmac256SettingsAdmittedParams { pub payload: AdmitKmac256SettingsPayload }`, and at an untrusted JSON boundary via `Kmac256Settings::try_new(params: Kmac256SettingsConstructorParams) -> Kmac256SettingsTryNewReturn` over `Kmac256SettingsConstructorParams { pub document: serde_json::Value }`).
//! - Standalone validating settings-admission signature and slot types:
//!   - `AdmitKmac256SettingsDeps {}` (fieldless `deps` struct holding zero unused handles), `AdmitKmac256SettingsParams { pub member: KdfIdentifier }`, `AdmitKmac256SettingsSuccessReturn { pub settings: Kmac256Settings }`, `AdmitKmac256SettingsErrorReturn` (`Kmac256SettingsConfigurationRefusal`), `AdmitKmac256SettingsReturn` (`Result<AdmitKmac256SettingsSuccessReturn, AdmitKmac256SettingsErrorReturn>`), `AdmitKmac256SettingsFn` (`fn(&AdmitKmac256SettingsDeps, AdmitKmac256SettingsParams, serde_json::Value) -> AdmitKmac256SettingsReturn`), and `admit_kmac256_settings(deps: &AdmitKmac256SettingsDeps, params: AdmitKmac256SettingsParams, payload: serde_json::Value) -> AdmitKmac256SettingsReturn`.
//! - Uniquely owned secret-free thread-safe pre-run configuration refusal `Kmac256SettingsConfigurationRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero untrusted JSON setting values or secrets):
//!   - Variants `UnrecognizedJsonKindName { unrecognized_name: String }`, `InvalidJsonKindWireCode { wire_code: u8 }`, `NonObjectDocument { member: KdfIdentifier, actual_kind: Kmac256SettingsJsonKind }`, `UnexpectedKeys { member: KdfIdentifier, unexpected_keys: BTreeSet<String> }`, and `MemberMismatch { expected_member: KdfIdentifier, actual_member: KdfIdentifier }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` and coverage-guided fuzzing:
//!   - Owned-object `*Overrides` and `build_*` builders (`AdmitKmac256SettingsDepsOverrides`, `build_admit_kmac256_settings_deps`, `AdmitKmac256SettingsParamsOverrides`, `build_admit_kmac256_settings_params`, `AdmitKmac256SettingsEmptyObjectParamsOverrides`, `build_admit_kmac256_settings_empty_object_params`, `AdmitKmac256SettingsPayloadConstructorParamsOverrides`, `build_admit_kmac256_settings_payload_constructor_params`, `build_admit_kmac256_settings_payload`, `Kmac256SettingsAdmittedParamsOverrides`, `build_kmac256_settings_admitted_params`, `Kmac256SettingsConstructorParamsOverrides`, `build_kmac256_settings_constructor_params`, `build_kmac256_settings`, `AdmitKmac256SettingsSuccessReturnOverrides`, and `build_admit_kmac256_settings_success_return`) and standalone function mock `mock_admit_kmac256_settings` (`AdmitKmac256SettingsFn`).
//!   - Untrusted settings-document `*Corruptions` and `invalidate_*` invalidators (`AdmitKmac256SettingsPayloadConstructorParamsCorruptions`, `invalidate_admit_kmac256_settings_payload_constructor_params`, `Kmac256SettingsConstructorParamsCorruptions`, and `invalidate_kmac256_settings_constructor_params`).
//!   - Shrinking `proptest` malformed-input generators (`arb_malformed_kmac256_settings_json`, `arb_malformed_json_kind_name`, and `arb_malformed_json_kind_wire_code`) and persisted regression fixtures (`malformed_kmac256_settings_json_regression_fixtures`, `malformed_json_kind_name_regression_fixtures`, and `malformed_json_kind_wire_code_regression_fixtures`) replayed ahead of seeded cases in unit tests and seeding `fuzz/fuzz_targets/settings.rs`.
//!
//! Branches (`Kmac256SettingsJsonKind::name`, `wire_code`, `from_json_value`, `try_from_name`, and `try_from_wire_code`):
//! - `BRANCH-JSON-KIND-SPELLING`: Condition: any closed `Kmac256SettingsJsonKind` variant (`Null`, `Bool`, `Number`, `String`, `Array`, or `Object`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase `&'static str` spelling (`"null"`, `"bool"`, `"number"`, `"string"`, `"array"`, or `"object"`). Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-JSON-KIND-WIRE-CODE`: Condition: any closed `Kmac256SettingsJsonKind` variant is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct nonzero `u8` wire code across `1_u8..=6_u8` (`0_u8` reserved outside `ALL`). Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-JSON-KIND-FROM-VALUE`: Condition: any `serde_json::Value` reference (`Null`, `Bool`, `Number`, `String`, `Array`, or `Object`) is classified via `from_json_value(value)`.
//!   Decision: exhaustive six-arm `match` over `serde_json::Value` classifies the structural JSON kind without copying or retaining untrusted scalar, array, or map values. Dependency: none.
//!   Outcome: returns the matching `Kmac256SettingsJsonKind` variant.
//! - `BRANCH-JSON-KIND-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in `Kmac256SettingsJsonKind::ALL`.
//!   Decision: total spelling scan across `Kmac256SettingsJsonKind::ALL` matches the unique variant owning `name`. Dependency: `Kmac256SettingsJsonKind::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-JSON-KIND-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in `Kmac256SettingsJsonKind::ALL`.
//!   Decision: spelling scan exhausts `Kmac256SettingsJsonKind::ALL` without match and fails closed at the boundary. Dependency: `Kmac256SettingsJsonKind::name`.
//!   Outcome: returns `Err(Kmac256SettingsConfigurationRefusal::UnrecognizedJsonKindName { unrecognized_name: name.to_owned() })`.
//! - `BRANCH-JSON-KIND-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code (`1_u8..=6_u8`) of a variant in `Kmac256SettingsJsonKind::ALL`.
//!   Decision: total wire-code scan across `Kmac256SettingsJsonKind::ALL` matches the unique variant owning `wire_code`. Dependency: `Kmac256SettingsJsonKind::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-JSON-KIND-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in `Kmac256SettingsJsonKind::ALL` (including reserved `0_u8` and codes above `6_u8`).
//!   Decision: wire-code scan exhausts `Kmac256SettingsJsonKind::ALL` without match and refuses zero or unrecognized codes. Dependency: `Kmac256SettingsJsonKind::wire_code`.
//!   Outcome: returns `Err(Kmac256SettingsConfigurationRefusal::InvalidJsonKindWireCode { wire_code })`.
//!
//! Branches (`AdmitKmac256SettingsPayload::try_new`, `AdmitKmac256SettingsPayload::from_empty_object`, `Kmac256Settings::try_new`, `Kmac256Settings::from_admitted_payload`, and settings accessors):
//! - `BRANCH-PAYLOAD-NON-OBJECT-DOCUMENT`: Condition: `params.document` in `AdmitKmac256SettingsPayload::try_new` or `Kmac256Settings::try_new` is `serde_json::Value::Null`, `Bool(_)`, `Number(_)`, `String(_)`, or `Array(_)`.
//!   Decision: exhaustive six-arm `match` over `serde_json::Value` classifies the non-object document via `Kmac256SettingsJsonKind::from_json_value` and refuses healing non-object JSON values into an empty settings map. Dependency: `Kmac256SettingsJsonKind::from_json_value`.
//!   Outcome: returns `Err(Kmac256SettingsConfigurationRefusal::NonObjectDocument { member: KdfIdentifier::Kmac256, actual_kind })`.
//! - `BRANCH-PAYLOAD-UNEXPECTED-KEYS`: Condition: `params.document` in `AdmitKmac256SettingsPayload::try_new` or `Kmac256Settings::try_new` is `serde_json::Value::Object(map)` with `!map.is_empty()`.
//!   Decision: zero-setting check extracts only the unexpected key names into a canonically ordered `BTreeSet<String>` and drops all untrusted JSON values without copying or formatting them so misconfigured secret values cannot enter refusal state. Dependency: none.
//!   Outcome: returns `Err(Kmac256SettingsConfigurationRefusal::UnexpectedKeys { member: KdfIdentifier::Kmac256, unexpected_keys })`.
//! - `BRANCH-PAYLOAD-EMPTY-OBJECT-ADMITTED`: Condition: `params.document` in `AdmitKmac256SettingsPayload::try_new` or `Kmac256Settings::try_new` is `serde_json::Value::Object(map)` with `map.is_empty()`, or typed `AdmitKmac256SettingsEmptyObjectParams` / `Kmac256SettingsAdmittedParams` is supplied to the infallible constructors.
//!   Decision: constructs `AdmitKmac256SettingsPayload` and `Kmac256Settings` holding zero operational setting overrides and binding `KMAC256_MEMBER_IDENTIFIER` (`KdfIdentifier::Kmac256`) and `KMAC256_DECLARED_SETTING_COUNT` (`0`). Dependency: `AdmitKmac256SettingsPayload::from_empty_object` and `Kmac256Settings::from_admitted_payload`.
//!   Outcome: returns `Ok(AdmitKmac256SettingsPayload)` from `AdmitKmac256SettingsPayload::try_new`, `Ok(Kmac256Settings)` from `Kmac256Settings::try_new`, and deterministic `member() == KdfIdentifier::Kmac256` and `declared_setting_count() == 0` projections.
//!
//! Branches (`admit_kmac256_settings`):
//! - `BRANCH-ADMIT-SETTINGS-NON-OBJECT`: Condition: untrusted `payload` is a non-object `serde_json::Value` (`Null`, `Bool`, `Number`, `String`, or `Array`).
//!   Decision: entry boundary narrowing via `AdmitKmac256SettingsPayload::try_new` refuses the non-object JSON payload before downstream typed member handling, emitting a secret-free `tracing` refusal event carrying `params.member.name()` and `actual_kind.name()`.
//!   Dependency: `AdmitKmac256SettingsPayload::try_new`, `KdfIdentifier::name` from [`kdf_port::declaration`], and `Kmac256SettingsJsonKind::name`.
//!   Outcome: returns `Err(Kmac256SettingsConfigurationRefusal::NonObjectDocument { member: KdfIdentifier::Kmac256, actual_kind })`.
//! - `BRANCH-ADMIT-SETTINGS-EXTRA-KEYS`: Condition: untrusted `payload` is `serde_json::Value::Object(map)` containing at least one configuration key (`!map.is_empty()`).
//!   Decision: entry boundary narrowing via `AdmitKmac256SettingsPayload::try_new` refuses all extra configuration keys on the zero-setting `KMAC256` member, emitting a secret-free `tracing` refusal event carrying `params.member.name()` and `unexpected_keys.len()` without logging raw JSON values.
//!   Dependency: `AdmitKmac256SettingsPayload::try_new` and `KdfIdentifier::name` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Kmac256SettingsConfigurationRefusal::UnexpectedKeys { member: KdfIdentifier::Kmac256, unexpected_keys })`.
//! - `BRANCH-ADMIT-SETTINGS-MEMBER-MISMATCH`: Condition: untrusted `payload` narrows to `AdmitKmac256SettingsPayload` (`{}`) and `params.member` is `KdfIdentifier::Blake3Keyed` (`params.member != KdfIdentifier::Kmac256`).
//!   Decision: exhaustive `match` over `KdfIdentifier` refuses admitting `concrete-kdf-kmac256` settings for a non-`Kmac256` family member selection, emitting a secret-free `tracing` refusal event carrying `expected_member.name()` and `actual_member.name()`.
//!   Dependency: `AdmitKmac256SettingsPayload::try_new` and `KdfIdentifier::name` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Kmac256SettingsConfigurationRefusal::MemberMismatch { expected_member: KdfIdentifier::Kmac256, actual_member: KdfIdentifier::Blake3Keyed })`.
//! - `BRANCH-ADMIT-SETTINGS-EMPTY-OBJECT`: Condition: untrusted `payload` narrows to `AdmitKmac256SettingsPayload` (`{}`) and `params.member` is `KdfIdentifier::Kmac256`.
//!   Decision: exhaustive `match` over `KdfIdentifier` confirms `KdfIdentifier::Kmac256`, constructs `Kmac256Settings` infallibly from `AdmitKmac256SettingsPayload`, and emits a secret-free `tracing` admission event carrying `KdfIdentifier::Kmac256.name()` and `declared_setting_count = 0`.
//!   Dependency: `AdmitKmac256SettingsPayload::try_new`, `Kmac256Settings::from_admitted_payload`, and `KdfIdentifier::name` from [`kdf_port::declaration`].
//!   Outcome: returns `Ok(AdmitKmac256SettingsSuccessReturn { settings })`.
//!
//! Branches (`Kmac256SettingsConfigurationRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-SETTINGS-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any `Kmac256SettingsConfigurationRefusal` variant (`UnrecognizedJsonKindName`, `InvalidJsonKindWireCode`, `NonObjectDocument`, `UnexpectedKeys`, or `MemberMismatch`) is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive five-arm `match` formats a deterministic secret-free pre-run configuration refusal message from canonical `KdfIdentifier::name()` and `Kmac256SettingsJsonKind::name()` spellings, wire codes, and canonically ordered `BTreeSet<String>` key names alone (never formatting untrusted JSON values or `Debug` identifier text), with zero wrapped inner error source.
//!   Dependency: `KdfIdentifier::name` from [`kdf_port::declaration`], `Kmac256SettingsJsonKind::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the secret-free diagnostic message (`std::fmt::Result`) and returns `None` from `std::error::Error::source`.
//!
//! Branches (canonical closed-set ordering across `Kmac256SettingsJsonKind`, `AdmitKmac256SettingsDeps`, `AdmitKmac256SettingsParams`, `AdmitKmac256SettingsEmptyObjectParams`, `AdmitKmac256SettingsPayload`, `Kmac256SettingsAdmittedParams`, `Kmac256Settings`, `AdmitKmac256SettingsSuccessReturn`, and `Kmac256SettingsConfigurationRefusal`):
//! - `BRANCH-SETTINGS-CLOSED-SET-ORDER`: Condition: closed-set and ordered values in `settings` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders `Kmac256SettingsJsonKind` strictly in declaration and ascending `wire_code` order matching `Kmac256SettingsJsonKind::ALL`, and orders every owned settings struct and refusal variant deterministically by declared variant and field order.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with `Kmac256SettingsJsonKind::ALL` strictly ascending.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Display, Formatter};

use kdf_port::declaration::KdfIdentifier;

mod interface;

pub use interface::{
    AdmitKmac256SettingsDeps, AdmitKmac256SettingsEmptyObjectParams,
    AdmitKmac256SettingsErrorReturn, AdmitKmac256SettingsFn, AdmitKmac256SettingsParams,
    AdmitKmac256SettingsPayload, AdmitKmac256SettingsPayloadConstructorParams,
    AdmitKmac256SettingsPayloadTryNewReturn, AdmitKmac256SettingsReturn,
    AdmitKmac256SettingsSuccessReturn, KMAC256_DECLARED_SETTING_COUNT, KMAC256_MEMBER_IDENTIFIER,
    Kmac256Settings, Kmac256SettingsAdmittedParams, Kmac256SettingsConfigurationRefusal,
    Kmac256SettingsConstructorParams, Kmac256SettingsJsonKind,
    Kmac256SettingsJsonKindAdmissionReturn, Kmac256SettingsTryNewReturn,
};

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    AdmitKmac256SettingsDepsOverrides, AdmitKmac256SettingsEmptyObjectParamsOverrides,
    AdmitKmac256SettingsParamsOverrides, AdmitKmac256SettingsPayloadConstructorParamsCorruptions,
    AdmitKmac256SettingsPayloadConstructorParamsOverrides,
    AdmitKmac256SettingsSuccessReturnOverrides, Kmac256SettingsAdmittedParamsOverrides,
    Kmac256SettingsConstructorParamsCorruptions, Kmac256SettingsConstructorParamsOverrides,
    arb_malformed_json_kind_name, arb_malformed_json_kind_wire_code,
    arb_malformed_kmac256_settings_json, build_admit_kmac256_settings_deps,
    build_admit_kmac256_settings_empty_object_params, build_admit_kmac256_settings_params,
    build_admit_kmac256_settings_payload, build_admit_kmac256_settings_payload_constructor_params,
    build_admit_kmac256_settings_success_return, build_kmac256_settings,
    build_kmac256_settings_admitted_params, build_kmac256_settings_constructor_params,
    invalidate_admit_kmac256_settings_payload_constructor_params,
    invalidate_kmac256_settings_constructor_params, malformed_json_kind_name_regression_fixtures,
    malformed_json_kind_wire_code_regression_fixtures,
    malformed_kmac256_settings_json_regression_fixtures, mock_admit_kmac256_settings,
};

impl Kmac256SettingsJsonKind {
    /// Complete ordered array of all six closed [`Kmac256SettingsJsonKind`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::Null,
        Self::Bool,
        Self::Number,
        Self::String,
        Self::Array,
        Self::Object,
    ];

    /// Total canonical lowercase spelling for this structural JSON document kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool => "bool",
            Self::Number => "number",
            Self::String => "string",
            Self::Array => "array",
            Self::Object => "object",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`, reserving `0_u8` outside [`Self::ALL`]).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Null => 1_u8,
            Self::Bool => 2_u8,
            Self::Number => 3_u8,
            Self::String => 4_u8,
            Self::Array => 5_u8,
            Self::Object => 6_u8,
        }
    }

    /// Classifies the structural JSON kind of `value` via exhaustive six-arm `match` without copying or retaining untrusted values.
    #[must_use]
    pub const fn from_json_value(value: &serde_json::Value) -> Self {
        match value {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(_) => Self::Bool,
            serde_json::Value::Number(_) => Self::Number,
            serde_json::Value::String(_) => Self::String,
            serde_json::Value::Array(_) => Self::Array,
            serde_json::Value::Object(_) => Self::Object,
        }
    }

    /// Admits boundary text into its owning [`Kmac256SettingsJsonKind`] variant by scanning [`Self::ALL`].
    pub fn try_from_name(name: &str) -> Kmac256SettingsJsonKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(
            Kmac256SettingsConfigurationRefusal::UnrecognizedJsonKindName {
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Admits a boundary nonzero `u8` wire code into its owning [`Kmac256SettingsJsonKind`] variant by scanning [`Self::ALL`].
    pub fn try_from_wire_code(wire_code: u8) -> Kmac256SettingsJsonKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(Kmac256SettingsConfigurationRefusal::InvalidJsonKindWireCode { wire_code })
    }
}

impl TryFrom<&str> for Kmac256SettingsJsonKind {
    type Error = Kmac256SettingsConfigurationRefusal;

    fn try_from(value: &str) -> Kmac256SettingsJsonKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for Kmac256SettingsJsonKind {
    type Error = Kmac256SettingsConfigurationRefusal;

    fn try_from(value: u8) -> Kmac256SettingsJsonKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl AdmitKmac256SettingsPayload {
    /// Constructs a narrowed zero-setting payload proof from typed empty-object state.
    #[must_use]
    pub const fn from_empty_object(params: AdmitKmac256SettingsEmptyObjectParams) -> Self {
        let AdmitKmac256SettingsEmptyObjectParams {} = params;
        Self {
            admitted_empty_object: (),
        }
    }

    /// Validates an untrusted JSON configuration document at the intake boundary, admitting only `{}` and dropping untrusted JSON values on extra-key refusals.
    pub fn try_new(
        params: AdmitKmac256SettingsPayloadConstructorParams,
    ) -> AdmitKmac256SettingsPayloadTryNewReturn {
        let actual_kind = Kmac256SettingsJsonKind::from_json_value(&params.document);
        match params.document {
            serde_json::Value::Null
            | serde_json::Value::Bool(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::String(_)
            | serde_json::Value::Array(_) => {
                Err(Kmac256SettingsConfigurationRefusal::NonObjectDocument {
                    member: KMAC256_MEMBER_IDENTIFIER,
                    actual_kind,
                })
            }
            serde_json::Value::Object(map) => {
                if map.is_empty() {
                    Ok(Self::from_empty_object(
                        AdmitKmac256SettingsEmptyObjectParams {},
                    ))
                } else {
                    let unexpected_keys: BTreeSet<String> =
                        map.into_iter().map(|(key, _value)| key).collect();
                    Err(Kmac256SettingsConfigurationRefusal::UnexpectedKeys {
                        member: KMAC256_MEMBER_IDENTIFIER,
                        unexpected_keys,
                    })
                }
            }
        }
    }
}

impl Kmac256Settings {
    /// Canonical `kdf-port` member identifier bound to [`Kmac256Settings`] ([`KdfIdentifier::Kmac256`]).
    pub const MEMBER: KdfIdentifier = KMAC256_MEMBER_IDENTIFIER;

    /// Number of operational configuration settings declared by [`Kmac256Settings`] (`0_usize`).
    pub const DECLARED_SETTING_COUNT: usize = KMAC256_DECLARED_SETTING_COUNT;

    /// Returns [`Self::MEMBER`] ([`KdfIdentifier::Kmac256`]).
    #[must_use]
    pub const fn member(self) -> KdfIdentifier {
        let _ = self.payload;
        Self::MEMBER
    }

    /// Returns [`Self::DECLARED_SETTING_COUNT`] (`0_usize`).
    #[must_use]
    pub const fn declared_setting_count(self) -> usize {
        let _ = self.payload;
        Self::DECLARED_SETTING_COUNT
    }

    /// Constructs [`Kmac256Settings`] infallibly from an already-narrowed [`AdmitKmac256SettingsPayload`].
    #[must_use]
    pub const fn from_admitted_payload(params: Kmac256SettingsAdmittedParams) -> Self {
        Self {
            payload: params.payload,
        }
    }

    /// Validates an untrusted JSON configuration document at the intake boundary, admitting only `{}` into [`Kmac256Settings`].
    pub fn try_new(params: Kmac256SettingsConstructorParams) -> Kmac256SettingsTryNewReturn {
        let payload =
            AdmitKmac256SettingsPayload::try_new(AdmitKmac256SettingsPayloadConstructorParams {
                document: params.document,
            })?;
        Ok(Self::from_admitted_payload(Kmac256SettingsAdmittedParams {
            payload,
        }))
    }
}

/// Admits zero-setting pre-fold operational configuration for the selectable [`KdfIdentifier::Kmac256`] member, refusing non-object JSON documents, extra configuration keys, and non-`Kmac256` member selections (`CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-ADMIT-SETTINGS-NON-OBJECT, BRANCH-ADMIT-SETTINGS-EXTRA-KEYS, BRANCH-ADMIT-SETTINGS-MEMBER-MISMATCH, BRANCH-ADMIT-SETTINGS-EMPTY-OBJECT
/// // Contract: admit_kmac256_settings admits only an empty JSON object ({}) for KdfIdentifier::Kmac256 and refuses non-object JSON, extra keys, and Blake3Keyed selections with typed configuration refusals.
/// // Arrange: fieldless AdmitKmac256SettingsDeps, KdfIdentifier::Kmac256 and KdfIdentifier::Blake3Keyed params, an empty JSON object, a JSON null literal, and a non-empty JSON object.
/// // Act: invoke admit_kmac256_settings across all four intake conditions.
/// // Assert: empty object for Kmac256 returns Ok with zero declared settings, while non-object, extra-key, and Blake3Keyed calls fail closed with their exact refusal variants.
/// use std::collections::BTreeSet;
///
/// use concrete_kdf_kmac256::settings::{
///     AdmitKmac256SettingsDeps, AdmitKmac256SettingsParams, Kmac256SettingsConfigurationRefusal,
///     Kmac256SettingsJsonKind, admit_kmac256_settings,
/// };
/// use kdf_port::declaration::KdfIdentifier;
///
/// // Arrange
/// let deps = AdmitKmac256SettingsDeps {};
/// let kmac_params = AdmitKmac256SettingsParams {
///     member: KdfIdentifier::Kmac256,
/// };
/// let blake3_params = AdmitKmac256SettingsParams {
///     member: KdfIdentifier::Blake3Keyed,
/// };
/// let mut extra_map = serde_json::Map::new();
/// extra_map.insert(
///     "extra".to_owned(),
///     serde_json::Value::Number(serde_json::Number::from(1_u64)),
/// );
///
/// // Act
/// let ok_outcome = admit_kmac256_settings(
///     &deps,
///     kmac_params,
///     serde_json::Value::Object(serde_json::Map::new()),
/// );
/// let non_object_outcome = admit_kmac256_settings(&deps, kmac_params, serde_json::Value::Null);
/// let extra_keys_outcome =
///     admit_kmac256_settings(&deps, kmac_params, serde_json::Value::Object(extra_map));
/// let mismatch_outcome = admit_kmac256_settings(
///     &deps,
///     blake3_params,
///     serde_json::Value::Object(serde_json::Map::new()),
/// );
///
/// // Assert
/// let admitted = ok_outcome.unwrap();
/// assert_eq!(admitted.settings.member(), KdfIdentifier::Kmac256);
/// assert_eq!(admitted.settings.declared_setting_count(), 0_usize);
/// assert_eq!(
///     non_object_outcome,
///     Err(Kmac256SettingsConfigurationRefusal::NonObjectDocument {
///         member: KdfIdentifier::Kmac256,
///         actual_kind: Kmac256SettingsJsonKind::Null,
///     })
/// );
/// assert_eq!(
///     extra_keys_outcome,
///     Err(Kmac256SettingsConfigurationRefusal::UnexpectedKeys {
///         member: KdfIdentifier::Kmac256,
///         unexpected_keys: BTreeSet::from(["extra".to_owned()]),
///     })
/// );
/// assert_eq!(
///     mismatch_outcome,
///     Err(Kmac256SettingsConfigurationRefusal::MemberMismatch {
///         expected_member: KdfIdentifier::Kmac256,
///         actual_member: KdfIdentifier::Blake3Keyed,
///     })
/// );
/// ```
pub fn admit_kmac256_settings(
    deps: &AdmitKmac256SettingsDeps,
    params: AdmitKmac256SettingsParams,
    payload: serde_json::Value,
) -> AdmitKmac256SettingsReturn {
    let AdmitKmac256SettingsDeps {} = *deps;
    let _span = tracing::debug_span!(
        "admit_kmac256_settings",
        stage = "settings_admission",
        member = params.member.name()
    )
    .entered();

    let admitted_payload =
        match AdmitKmac256SettingsPayload::try_new(AdmitKmac256SettingsPayloadConstructorParams {
            document: payload,
        }) {
            Ok(narrowed) => narrowed,
            Err(refusal) => {
                return match refusal {
                    Kmac256SettingsConfigurationRefusal::NonObjectDocument {
                        member,
                        actual_kind,
                    } => {
                        tracing::warn!(
                            requested_member = params.member.name(),
                            member = member.name(),
                            actual_kind = actual_kind.name(),
                            disposition = "configuration_refusal",
                            "refused non-object kmac256 settings configuration document"
                        );
                        Err(Kmac256SettingsConfigurationRefusal::NonObjectDocument {
                            member,
                            actual_kind,
                        })
                    }
                    Kmac256SettingsConfigurationRefusal::UnexpectedKeys {
                        member,
                        unexpected_keys,
                    } => {
                        tracing::warn!(
                            requested_member = params.member.name(),
                            member = member.name(),
                            unexpected_key_count = unexpected_keys.len(),
                            disposition = "configuration_refusal",
                            "refused unexpected configuration keys on zero-setting kmac256 member"
                        );
                        Err(Kmac256SettingsConfigurationRefusal::UnexpectedKeys {
                            member,
                            unexpected_keys,
                        })
                    }
                    Kmac256SettingsConfigurationRefusal::UnrecognizedJsonKindName {
                        unrecognized_name,
                    } => Err(
                        Kmac256SettingsConfigurationRefusal::UnrecognizedJsonKindName {
                            unrecognized_name,
                        },
                    ),
                    Kmac256SettingsConfigurationRefusal::InvalidJsonKindWireCode { wire_code } => {
                        Err(
                            Kmac256SettingsConfigurationRefusal::InvalidJsonKindWireCode {
                                wire_code,
                            },
                        )
                    }
                    Kmac256SettingsConfigurationRefusal::MemberMismatch {
                        expected_member,
                        actual_member,
                    } => Err(Kmac256SettingsConfigurationRefusal::MemberMismatch {
                        expected_member,
                        actual_member,
                    }),
                };
            }
        };

    match params.member {
        KdfIdentifier::Blake3Keyed => {
            let expected_member = KMAC256_MEMBER_IDENTIFIER;
            let actual_member = KdfIdentifier::Blake3Keyed;
            tracing::warn!(
                expected_member = expected_member.name(),
                actual_member = actual_member.name(),
                disposition = "configuration_refusal",
                "refused kmac256 settings admission for mismatched kdf member"
            );
            Err(Kmac256SettingsConfigurationRefusal::MemberMismatch {
                expected_member,
                actual_member,
            })
        }
        KdfIdentifier::Kmac256 => {
            let settings = Kmac256Settings::from_admitted_payload(Kmac256SettingsAdmittedParams {
                payload: admitted_payload,
            });
            tracing::debug!(
                member = settings.member().name(),
                declared_setting_count = settings.declared_setting_count(),
                "admitted zero-setting kmac256 configuration document"
            );
            Ok(AdmitKmac256SettingsSuccessReturn { settings })
        }
    }
}

impl Display for Kmac256SettingsConfigurationRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedJsonKindName { unrecognized_name } => write!(
                f,
                "unrecognized kmac256 settings JSON document-kind spelling ({} bytes)",
                unrecognized_name.len()
            ),
            Self::InvalidJsonKindWireCode { wire_code } => write!(
                f,
                "unrecognized kmac256 settings JSON document-kind wire code {wire_code}"
            ),
            Self::NonObjectDocument {
                member,
                actual_kind,
            } => write!(
                f,
                "zero-setting {} member requires an empty JSON object settings document (actual {})",
                member.name(),
                actual_kind.name()
            ),
            Self::UnexpectedKeys {
                member,
                unexpected_keys,
            } => {
                let ordered_keys: Vec<&str> = unexpected_keys.iter().map(String::as_str).collect();
                write!(
                    f,
                    "zero-setting {} member refuses unexpected configuration keys [{}]",
                    member.name(),
                    ordered_keys.join(", ")
                )
            }
            Self::MemberMismatch {
                expected_member,
                actual_member,
            } => write!(
                f,
                "kmac256 settings admission requires member {} (actual {})",
                expected_member.name(),
                actual_member.name()
            ),
        }
    }
}

impl Error for Kmac256SettingsConfigurationRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_ordering_and_fuzz;
