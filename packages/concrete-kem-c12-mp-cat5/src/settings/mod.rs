//! Zero-setting configuration admission refusing extra configuration keys for the Category 5 `[MP12]` `Module-LWE` `C12-MP` member over [`kem_port::declaration`].
//!
//! This leaf folder of `concrete-kem-c12-mp-cat5` carries zero process-boundary, algebraic-capability, or sibling-folder dependencies and cross-references solely [`kem_port::declaration`].
//! All algebraic, geometric, scope, and collaborator properties of `KemIdentifier::C12MpCat5` — cyclotomic ring `R_p = Z_p[X]/(X^{256}+1)` (`p ≡ 5 mod 8`), discrete Gaussian widths, `[MP12]` gadget-trapdoor parameters, `IdentityScope::Asset`, supply-independent `O(1)` capsule geometry, unbounded-hop `reissue`, and fixed inner `entropy-port`, `hashing-port`, and `kdf-port` selections — are fixed by the member's cryptographic specification and static declaration (`CR-08`), and the member performs zero process-boundary calls requiring deadlines or retry bounds.
//! Exposing zero runtime-tunable settings prevents configuration documents from weakening lattice security margins, while refusing non-object documents and unexpected keys fails closed during pre-fold configuration intake with a distinct configuration-refusal error separate from composition refusals, service-declaration refusals, and runtime family or member errors.
//!
//! Requirements:
//! - `CR-08`
//!
//! Architectural surface and owned symbols (with zero production `Default` derives and zero shared prefix or suffix across every enum's variants):
//! - Member-binding and diagnostic-bound constants:
//!   - `C12_MP_CAT5_MEMBER_IDENTIFIER: KemIdentifier = KemIdentifier::C12MpCat5` over [`kem_port::declaration`];
//!   - `C12_MP_CAT5_DECLARED_SETTING_COUNT: usize = 0`;
//!   - `MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS: usize = 16`, bounding the diagnostic `BTreeSet<String>` of unexpected key names retained on `C12MpCat5SettingsConfigurationError::UnexpectedConfigurationKeys` when an untrusted JSON object carries arbitrarily many keys while `unexpected_key_count` preserves the exact total count.
//! - Closed domain and JSON value-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in declared and strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved outside `ALL` and refused so zero-initialized bytes never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`):
//!   - `C12MpCat5SettingsDomain` (`C12MpCat5SettingsDomainAdmissionReturn = Result<C12MpCat5SettingsDomain, C12MpCat5SettingsConfigurationError>`; `Domain`, `JsonValueKind`, spellings `"domain"`, `"json_value_kind"`, wire codes `1_u8..=2_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text.
//!   - `C12MpCat5SettingsJsonValueKind` (`C12MpCat5SettingsJsonValueKindAdmissionReturn = Result<C12MpCat5SettingsJsonValueKind, C12MpCat5SettingsConfigurationError>`; `Null`, `Bool`, `Number`, `Text`, `Array`, `Object`, spellings `"null"`, `"bool"`, `"number"`, `"text"`, `"array"`, `"object"`, wire codes `1_u8..=6_u8`), also exposing total classifier `const fn from_json_value(value: &serde_json::Value) -> Self`.
//! - Validated zero-setting configuration value and boundary constructor:
//!   - `C12MpCat5SettingsConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub expected_member: KemIdentifier, pub raw_document: serde_json::Value }`) over `KemIdentifier` from [`kem_port::declaration`].
//!   - `C12MpCat5Settings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), keeping its validated `member: KemIdentifier` field (`KemIdentifier::C12MpCat5`) private behind sole boundary constructor `C12MpCat5Settings::try_new(params: C12MpCat5SettingsConstructorParams) -> C12MpCat5SettingsConstructReturn` (`Result<C12MpCat5Settings, C12MpCat5SettingsConfigurationError>`) so no production caller can construct `C12MpCat5Settings` without passing an untrusted settings document through zero-setting admission, and exposing `const fn member_identifier(&self) -> KemIdentifier`, `const fn declared_setting_count(&self) -> usize`, and `fn to_canonical_json_object(&self) -> serde_json::Value`.
//! - Standalone validating settings-admission signature and entrypoint:
//!   - `AdmitC12MpCat5SettingsDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{}` holding zero collaborator handles because zero-setting admission runs purely in-process).
//!   - `AdmitC12MpCat5SettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub expected_member: KemIdentifier }`) over `KemIdentifier` from [`kem_port::declaration`].
//!   - `AdmitC12MpCat5SettingsSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub settings: C12MpCat5Settings }`), `AdmitC12MpCat5SettingsErrorReturn` (`C12MpCat5SettingsConfigurationError`), `AdmitC12MpCat5SettingsReturn` (`Result<AdmitC12MpCat5SettingsSuccessReturn, AdmitC12MpCat5SettingsErrorReturn>`), `AdmitC12MpCat5SettingsFn` (`fn(&AdmitC12MpCat5SettingsDeps, AdmitC12MpCat5SettingsParams, serde_json::Value) -> AdmitC12MpCat5SettingsReturn`), and `admit_c12_mp_cat5_settings(deps: &AdmitC12MpCat5SettingsDeps, params: AdmitC12MpCat5SettingsParams, payload: serde_json::Value) -> AdmitC12MpCat5SettingsReturn`.
//! - Secret-free distinct pre-fold configuration-refusal error `C12MpCat5SettingsConfigurationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero untrusted JSON field values):
//!   - `UnknownIdentifierName { domain: C12MpCat5SettingsDomain, unrecognized_name: String }`;
//!   - `UnknownWireCode { domain: C12MpCat5SettingsDomain, wire_code: u8 }`;
//!   - `MemberIdentifierMismatch { expected: KemIdentifier, actual: KemIdentifier }`;
//!   - `NonObjectDocument { member: KemIdentifier, expected_kind: C12MpCat5SettingsJsonValueKind, actual_kind: C12MpCat5SettingsJsonValueKind }`;
//!   - `UnexpectedConfigurationKeys { member: KemIdentifier, unexpected_key_count: usize, reported_keys: BTreeSet<String> }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `Overrides` and `build_*` builders (`C12MpCat5SettingsConstructorParamsOverrides`, `build_c12_mp_cat5_settings_constructor_params`, `build_c12_mp_cat5_settings` taking `C12MpCat5SettingsConstructorParamsOverrides`, `AdmitC12MpCat5SettingsDepsOverrides`, `build_admit_c12_mp_cat5_settings_deps`, `AdmitC12MpCat5SettingsParamsOverrides`, `build_admit_c12_mp_cat5_settings_params`, `AdmitC12MpCat5SettingsSuccessReturnOverrides`, `build_admit_c12_mp_cat5_settings_success_return`), untrusted-document constructor-params invalidator (`C12MpCat5SettingsConstructorParamsCorruptions`, `invalidate_c12_mp_cat5_settings_constructor_params`), seeded `proptest` malformed settings-document generator (`malformed_c12_mp_cat5_settings_document_strategy` seeding `fuzz/fuzz_targets/settings.rs`), and standalone function mock (`mock_admit_c12_mp_cat5_settings`).
//!
//! Branches (`C12MpCat5SettingsDomain::name`, `C12MpCat5SettingsJsonValueKind::name`):
//! - `BRANCH-SETTINGS-IDENTIFIER-SPELLING`:
//!   Condition: any closed variant of `C12MpCat5SettingsDomain` (`Domain`, `JsonValueKind`) or `C12MpCat5SettingsJsonValueKind` (`Null`, `Bool`, `Number`, `Text`, `Array`, `Object`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"domain"`, `"json_value_kind"`; `"null"`, `"bool"`, `"number"`, `"text"`, `"array"`, `"object"`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//!
//! Branches (`C12MpCat5SettingsDomain::try_from_name`, `C12MpCat5SettingsJsonValueKind::try_from_name`, and `TryFrom<&str>`):
//! - `BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling scan over `ALL` locates the unique identifier variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and refuses the unrecognized boundary text under the target enum's `C12MpCat5SettingsDomain`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`C12MpCat5SettingsDomain::wire_code`, `C12MpCat5SettingsJsonValueKind::wire_code`):
//! - `BRANCH-SETTINGS-IDENTIFIER-WIRE-CODE`:
//!   Condition: any closed variant of `C12MpCat5SettingsDomain` or `C12MpCat5SettingsJsonValueKind` is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct nonzero `u8` wire code (`1_u8..=2_u8` on `C12MpCat5SettingsDomain`, `1_u8..=6_u8` on `C12MpCat5SettingsJsonValueKind`, reserving `0_u8` outside `ALL`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//!
//! Branches (`C12MpCat5SettingsDomain::try_from_wire_code`, `C12MpCat5SettingsJsonValueKind::try_from_wire_code`, and `TryFrom<u8>`):
//! - `BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code comparison over `ALL` selects the owning identifier variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: boundary wire-code admission fails closed under the target enum's `C12MpCat5SettingsDomain`.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`C12MpCat5SettingsJsonValueKind::from_json_value`):
//! - `BRANCH-JSON-VALUE-KIND-CLASSIFY`:
//!   Condition: any `&serde_json::Value` (`Null`, `Bool`, `Number`, `String`, `Array`, or `Object`) is inspected via `from_json_value(value)`.
//!   Decision: exhaustive `match` over all `serde_json::Value` variants maps `Value::Null` onto `Null`, `Value::Bool(_)` onto `Bool`, `Value::Number(_)` onto `Number`, `Value::String(_)` onto `Text`, `Value::Array(_)` onto `Array`, and `Value::Object(_)` onto `Object` without inspecting or copying untrusted payload values.
//!   Dependency: none.
//!   Outcome: returns the matching `C12MpCat5SettingsJsonValueKind`.
//!
//! Branches (`C12MpCat5Settings::try_new`):
//! - `BRANCH-TRY-NEW-REFUSE-MEMBER-IDENTIFIER-MISMATCH`:
//!   Condition: `params.expected_member != KemIdentifier::C12MpCat5` (such as `C12MpCat3`, `DualC12Bls12_381`, or any `Bb1*` variant from [`kem_port::declaration`]).
//!   Decision: refuses construction ahead of inspecting `params.raw_document` so a foreign KEM member's configuration sub-document is never admitted under `KemIdentifier::C12MpCat5`.
//!   Dependency: closed `KemIdentifier` equality from [`kem_port::declaration`].
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::MemberIdentifierMismatch { expected: KemIdentifier::C12MpCat5, actual: params.expected_member })`.
//! - `BRANCH-TRY-NEW-REFUSE-NON-OBJECT-DOCUMENT`:
//!   Condition: `params.expected_member == KemIdentifier::C12MpCat5` and `params.raw_document` is `serde_json::Value::Null`, `Value::Bool(_)`, `Value::Number(_)`, `Value::String(_)`, or `Value::Array(_)`.
//!   Decision: classifies `actual_kind` via `C12MpCat5SettingsJsonValueKind::from_json_value` and refuses the non-object document closed without healing or defaulting `null`, arrays, or scalars to `{}`.
//!   Dependency: `C12MpCat5SettingsJsonValueKind::from_json_value`.
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::NonObjectDocument { member: KemIdentifier::C12MpCat5, expected_kind: C12MpCat5SettingsJsonValueKind::Object, actual_kind })`.
//! - `BRANCH-TRY-NEW-REFUSE-UNEXPECTED-KEYS`:
//!   Condition: `params.expected_member == KemIdentifier::C12MpCat5` and `params.raw_document` is `serde_json::Value::Object(entries)` with `!entries.is_empty()`.
//!   Decision: records `unexpected_key_count = entries.len()`, retains at most the lexicographically smallest `MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS` (`16`) key names in `reported_keys: BTreeSet<String>` without cloning excess keys or retaining untrusted JSON field values, and refuses the extra configuration keys closed (`CR-08`).
//!   Dependency: none.
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::UnexpectedConfigurationKeys { member: KemIdentifier::C12MpCat5, unexpected_key_count, reported_keys })`.
//! - `BRANCH-TRY-NEW-ADMIT-EMPTY-OBJECT`:
//!   Condition: `params.expected_member == KemIdentifier::C12MpCat5` and `params.raw_document` is `serde_json::Value::Object(entries)` with `entries.is_empty()`.
//!   Decision: constructs `C12MpCat5Settings` keeping its validated `member: KemIdentifier` field (`KemIdentifier::C12MpCat5`) private so every live `C12MpCat5Settings` instance is proven to originate from an admitted zero-key JSON object (`CR-08`).
//!   Dependency: none.
//!   Outcome: returns `Ok(C12MpCat5Settings)`.
//!
//! Branches (`C12MpCat5Settings::member_identifier`, `C12MpCat5Settings::declared_setting_count`, `C12MpCat5Settings::to_canonical_json_object`):
//! - `BRANCH-SETTINGS-ACCESSORS-AND-CANONICAL-JSON`:
//!   Condition: a constructed `C12MpCat5Settings` is queried via `member_identifier(&self)`, `declared_setting_count(&self)`, or `to_canonical_json_object(&self)`.
//!   Decision: `member_identifier` returns the private `KemIdentifier::C12MpCat5` field, `declared_setting_count` returns `C12_MP_CAT5_DECLARED_SETTING_COUNT` (`0`), and `to_canonical_json_object` constructs an empty `serde_json::Value::Object(serde_json::Map::new())`.
//!   Dependency: none.
//!   Outcome: returns `KemIdentifier::C12MpCat5`, `0_usize`, or an empty `serde_json::Value::Object`.
//!
//! Branches (`admit_c12_mp_cat5_settings`):
//! - `BRANCH-ADMIT-REFUSE-MEMBER-IDENTIFIER-MISMATCH`:
//!   Condition: `admit_c12_mp_cat5_settings(deps, params, payload)` is invoked with `params.expected_member != KemIdentifier::C12MpCat5`.
//!   Decision: delegates `C12MpCat5SettingsConstructorParams { expected_member: params.expected_member, raw_document: payload }` to `C12MpCat5Settings::try_new`, which refuses the mismatched member selection as a distinct pre-fold configuration refusal ahead of inspecting `payload`.
//!   Dependency: `C12MpCat5Settings::try_new` over [`kem_port::declaration`].
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::MemberIdentifierMismatch { expected: KemIdentifier::C12MpCat5, actual: params.expected_member })`.
//! - `BRANCH-ADMIT-REFUSE-NON-OBJECT-PAYLOAD`:
//!   Condition: `admit_c12_mp_cat5_settings(deps, params, payload)` is invoked with `params.expected_member == KemIdentifier::C12MpCat5` and `payload` matching `Value::Null`, `Value::Bool(_)`, `Value::Number(_)`, `Value::String(_)`, or `Value::Array(_)`.
//!   Decision: delegates boundary narrowing to `C12MpCat5Settings::try_new`, which classifies `payload` via `C12MpCat5SettingsJsonValueKind::from_json_value` and refuses non-object configuration payloads without default healing.
//!   Dependency: `C12MpCat5Settings::try_new` and `C12MpCat5SettingsJsonValueKind::from_json_value`.
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::NonObjectDocument { member: KemIdentifier::C12MpCat5, expected_kind: C12MpCat5SettingsJsonValueKind::Object, actual_kind })`.
//! - `BRANCH-ADMIT-REFUSE-EXTRA-KEYS`:
//!   Condition: `admit_c12_mp_cat5_settings(deps, params, payload)` is invoked with `params.expected_member == KemIdentifier::C12MpCat5` and `payload` matching a non-empty `Value::Object(entries)`.
//!   Decision: delegates zero-setting key admission to `C12MpCat5Settings::try_new`, which refuses every extra configuration key with bounded lexicographical key diagnostics and zero echoed JSON field values (`CR-08`).
//!   Dependency: `C12MpCat5Settings::try_new`.
//!   Outcome: returns `Err(C12MpCat5SettingsConfigurationError::UnexpectedConfigurationKeys { member: KemIdentifier::C12MpCat5, unexpected_key_count, reported_keys })`.
//! - `BRANCH-ADMIT-EMPTY-OBJECT`:
//!   Condition: `admit_c12_mp_cat5_settings(deps, params, payload)` is invoked with `params.expected_member == KemIdentifier::C12MpCat5` and `payload` matching an empty `Value::Object(entries)` (`{}`).
//!   Decision: `C12MpCat5Settings::try_new` admits the zero-key settings object and wraps the proven `C12MpCat5Settings` value inside `AdmitC12MpCat5SettingsSuccessReturn` (`CR-08`).
//!   Dependency: `C12MpCat5Settings::try_new`.
//!   Outcome: returns `Ok(AdmitC12MpCat5SettingsSuccessReturn { settings })`.
//!
//! Branches (`C12MpCat5SettingsConfigurationError::fmt` for `std::fmt::Display` and `C12MpCat5SettingsConfigurationError::source` for `std::error::Error`):
//! - `BRANCH-CONFIGURATION-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: any `C12MpCat5SettingsConfigurationError` variant is formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` formats a secret-free human-readable diagnostic from canonical identifier spellings (`KemIdentifier::name`, `C12MpCat5SettingsDomain::name`, `C12MpCat5SettingsJsonValueKind::name`), wire codes, key counts, and bounded key names alone, omitting all untrusted JSON field values and `Debug` identifier text.
//!   Dependency: `KemIdentifier::name` from [`kem_port::declaration`], `C12MpCat5SettingsDomain::name`, `C12MpCat5SettingsJsonValueKind::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-CONFIGURATION-ERROR-SOURCE-NONE`:
//!   Condition: any `C12MpCat5SettingsConfigurationError` variant is inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` confirms every configuration refusal originates directly in `concrete-kem-c12-mp-cat5/settings` with zero wrapped inner cause.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering across `C12MpCat5SettingsDomain`, `C12MpCat5SettingsJsonValueKind`, `C12MpCat5Settings`, `AdmitC12MpCat5SettingsDeps`, `AdmitC12MpCat5SettingsParams`, and `AdmitC12MpCat5SettingsSuccessReturn`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set and ordered values in `settings` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed-set enum strictly in declaration and ascending `wire_code` order matching its `ALL` slice, and orders `C12MpCat5Settings`, `AdmitC12MpCat5SettingsDeps`, `AdmitC12MpCat5SettingsParams`, and `AdmitC12MpCat5SettingsSuccessReturn` deterministically by their declared fields.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.

use std::collections::BTreeSet;

use kem_port::declaration::KemIdentifier;

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admission_and_errors;

pub use self::interface::{
    AdmitC12MpCat5SettingsDeps, AdmitC12MpCat5SettingsErrorReturn, AdmitC12MpCat5SettingsFn,
    AdmitC12MpCat5SettingsParams, AdmitC12MpCat5SettingsReturn,
    AdmitC12MpCat5SettingsSuccessReturn, C12_MP_CAT5_DECLARED_SETTING_COUNT,
    C12_MP_CAT5_MEMBER_IDENTIFIER, C12MpCat5Settings, C12MpCat5SettingsConfigurationError,
    C12MpCat5SettingsConstructReturn, C12MpCat5SettingsConstructorParams, C12MpCat5SettingsDomain,
    C12MpCat5SettingsDomainAdmissionReturn, C12MpCat5SettingsJsonValueKind,
    C12MpCat5SettingsJsonValueKindAdmissionReturn, MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitC12MpCat5SettingsDepsOverrides, AdmitC12MpCat5SettingsParamsOverrides,
    AdmitC12MpCat5SettingsSuccessReturnOverrides, C12MpCat5SettingsConstructorParamsCorruptions,
    C12MpCat5SettingsConstructorParamsOverrides, build_admit_c12_mp_cat5_settings_deps,
    build_admit_c12_mp_cat5_settings_params, build_admit_c12_mp_cat5_settings_success_return,
    build_c12_mp_cat5_settings, build_c12_mp_cat5_settings_constructor_params,
    invalidate_c12_mp_cat5_settings_constructor_params,
    malformed_c12_mp_cat5_settings_document_strategy, mock_admit_c12_mp_cat5_settings,
};

impl C12MpCat5SettingsDomain {
    /// Complete ordered array of all closed [`C12MpCat5SettingsDomain`] variants.
    pub const ALL: [Self; 2] = [Self::Domain, Self::JsonValueKind];

    /// Total canonical lowercase snake-case spelling for this settings domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::JsonValueKind => "json_value_kind",
        }
    }

    /// Admits boundary text into its owning closed [`C12MpCat5SettingsDomain`] variant.
    pub fn try_from_name(name: &str) -> C12MpCat5SettingsDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(C12MpCat5SettingsConfigurationError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`, `0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::JsonValueKind => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning closed [`C12MpCat5SettingsDomain`] variant (`0_u8` refused).
    pub fn try_from_wire_code(wire_code: u8) -> C12MpCat5SettingsDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(C12MpCat5SettingsConfigurationError::UnknownWireCode {
            domain: Self::Domain,
            wire_code,
        })
    }
}

impl TryFrom<&str> for C12MpCat5SettingsDomain {
    type Error = C12MpCat5SettingsConfigurationError;

    fn try_from(value: &str) -> C12MpCat5SettingsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for C12MpCat5SettingsDomain {
    type Error = C12MpCat5SettingsConfigurationError;

    fn try_from(value: u8) -> C12MpCat5SettingsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl C12MpCat5SettingsJsonValueKind {
    /// Complete ordered array of all six closed [`C12MpCat5SettingsJsonValueKind`] variants.
    pub const ALL: [Self; 6] = [
        Self::Null,
        Self::Bool,
        Self::Number,
        Self::Text,
        Self::Array,
        Self::Object,
    ];

    /// Total canonical lowercase snake-case spelling for this JSON value kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool => "bool",
            Self::Number => "number",
            Self::Text => "text",
            Self::Array => "array",
            Self::Object => "object",
        }
    }

    /// Admits boundary text into its owning closed [`C12MpCat5SettingsJsonValueKind`] variant.
    pub fn try_from_name(name: &str) -> C12MpCat5SettingsJsonValueKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(C12MpCat5SettingsConfigurationError::UnknownIdentifierName {
            domain: C12MpCat5SettingsDomain::JsonValueKind,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`, `0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Null => 1_u8,
            Self::Bool => 2_u8,
            Self::Number => 3_u8,
            Self::Text => 4_u8,
            Self::Array => 5_u8,
            Self::Object => 6_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning closed [`C12MpCat5SettingsJsonValueKind`] variant (`0_u8` refused).
    pub fn try_from_wire_code(wire_code: u8) -> C12MpCat5SettingsJsonValueKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(C12MpCat5SettingsConfigurationError::UnknownWireCode {
            domain: C12MpCat5SettingsDomain::JsonValueKind,
            wire_code,
        })
    }

    /// Classifies any `&serde_json::Value` onto its matching [`C12MpCat5SettingsJsonValueKind`] without inspecting or copying untrusted payload values.
    #[must_use]
    pub const fn from_json_value(value: &serde_json::Value) -> Self {
        match value {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(_) => Self::Bool,
            serde_json::Value::Number(_) => Self::Number,
            serde_json::Value::String(_) => Self::Text,
            serde_json::Value::Array(_) => Self::Array,
            serde_json::Value::Object(_) => Self::Object,
        }
    }
}

impl TryFrom<&str> for C12MpCat5SettingsJsonValueKind {
    type Error = C12MpCat5SettingsConfigurationError;

    fn try_from(value: &str) -> C12MpCat5SettingsJsonValueKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for C12MpCat5SettingsJsonValueKind {
    type Error = C12MpCat5SettingsConfigurationError;

    fn try_from(value: u8) -> C12MpCat5SettingsJsonValueKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl C12MpCat5Settings {
    /// Validates `expected_member == KemIdentifier::C12MpCat5` and admits solely an empty JSON object (`{}`), refusing non-object documents and extra configuration keys closed (`CR-08`).
    pub fn try_new(params: C12MpCat5SettingsConstructorParams) -> C12MpCat5SettingsConstructReturn {
        if params.expected_member != C12_MP_CAT5_MEMBER_IDENTIFIER {
            return Err(
                C12MpCat5SettingsConfigurationError::MemberIdentifierMismatch {
                    expected: C12_MP_CAT5_MEMBER_IDENTIFIER,
                    actual: params.expected_member,
                },
            );
        }

        match params.raw_document {
            serde_json::Value::Null
            | serde_json::Value::Bool(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::String(_)
            | serde_json::Value::Array(_) => {
                let actual_kind =
                    C12MpCat5SettingsJsonValueKind::from_json_value(&params.raw_document);
                Err(C12MpCat5SettingsConfigurationError::NonObjectDocument {
                    member: C12_MP_CAT5_MEMBER_IDENTIFIER,
                    expected_kind: C12MpCat5SettingsJsonValueKind::Object,
                    actual_kind,
                })
            }
            serde_json::Value::Object(entries) => {
                if entries.is_empty() {
                    return Ok(Self {
                        member: C12_MP_CAT5_MEMBER_IDENTIFIER,
                    });
                }

                let unexpected_key_count = entries.len();
                let mut reported_keys = BTreeSet::new();
                for (key, _ignored_value) in entries {
                    if reported_keys.len() < MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS {
                        reported_keys.insert(key);
                    } else {
                        let replace_largest = match reported_keys.last() {
                            Some(largest_retained) => key.as_str() < largest_retained.as_str(),
                            None => false,
                        };
                        if replace_largest {
                            reported_keys.pop_last();
                            reported_keys.insert(key);
                        }
                    }
                }

                Err(
                    C12MpCat5SettingsConfigurationError::UnexpectedConfigurationKeys {
                        member: C12_MP_CAT5_MEMBER_IDENTIFIER,
                        unexpected_key_count,
                        reported_keys,
                    },
                )
            }
        }
    }

    /// Returns the validated private [`KemIdentifier::C12MpCat5`] member identifier.
    #[must_use]
    pub const fn member_identifier(&self) -> KemIdentifier {
        self.member
    }

    /// Returns the fixed count of runtime-tunable settings declared by this member (`0`).
    #[must_use]
    pub const fn declared_setting_count(&self) -> usize {
        let _ = self.member;
        C12_MP_CAT5_DECLARED_SETTING_COUNT
    }

    /// Materializes the canonical zero-setting JSON object (`{}`).
    #[must_use]
    pub fn to_canonical_json_object(&self) -> serde_json::Value {
        let _ = self.member;
        serde_json::Value::Object(serde_json::Map::new())
    }
}

/// Validates and admits the zero-setting configuration JSON sub-document for `KemIdentifier::C12MpCat5` (`CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-ADMIT-EMPTY-OBJECT, BRANCH-ADMIT-REFUSE-EXTRA-KEYS
/// // Contract: admit_c12_mp_cat5_settings admits an empty JSON object for KemIdentifier::C12MpCat5 and refuses any unexpected configuration key closed.
/// // Arrange: AdmitC12MpCat5SettingsDeps, AdmitC12MpCat5SettingsParams for C12MpCat5, an empty JSON object {}, and an object carrying an unexpected "ring_modulus" key.
/// // Act: call admit_c12_mp_cat5_settings on both payloads.
/// // Assert: {} returns Ok with declared_setting_count 0, and {"ring_modulus": 12289} returns Err(UnexpectedConfigurationKeys).
/// use std::collections::BTreeSet;
///
/// use concrete_kem_c12_mp_cat5::settings::{
///     AdmitC12MpCat5SettingsDeps, AdmitC12MpCat5SettingsParams,
///     C12MpCat5SettingsConfigurationError, admit_c12_mp_cat5_settings,
/// };
/// use kem_port::declaration::KemIdentifier;
///
/// // Arrange
/// let deps = AdmitC12MpCat5SettingsDeps {};
/// let params = AdmitC12MpCat5SettingsParams {
///     expected_member: KemIdentifier::C12MpCat5,
/// };
///
/// // Act
/// let ok_outcome = admit_c12_mp_cat5_settings(&deps, params, serde_json::json!({}))?;
/// let err_outcome = admit_c12_mp_cat5_settings(
///     &deps,
///     params,
///     serde_json::json!({ "ring_modulus": 12289 }),
/// );
///
/// // Assert
/// assert_eq!(ok_outcome.settings.declared_setting_count(), 0);
/// assert_eq!(
///     err_outcome,
///     Err(C12MpCat5SettingsConfigurationError::UnexpectedConfigurationKeys {
///         member: KemIdentifier::C12MpCat5,
///         unexpected_key_count: 1,
///         reported_keys: BTreeSet::from([String::from("ring_modulus")]),
///     })
/// );
/// # Ok::<(), C12MpCat5SettingsConfigurationError>(())
/// ```
pub fn admit_c12_mp_cat5_settings(
    deps: &AdmitC12MpCat5SettingsDeps,
    params: AdmitC12MpCat5SettingsParams,
    payload: serde_json::Value,
) -> AdmitC12MpCat5SettingsReturn {
    let _ = deps;
    let settings = C12MpCat5Settings::try_new(C12MpCat5SettingsConstructorParams {
        expected_member: params.expected_member,
        raw_document: payload,
    })?;
    Ok(AdmitC12MpCat5SettingsSuccessReturn { settings })
}

impl std::fmt::Display for C12MpCat5SettingsConfigurationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                formatter,
                "unrecognized {} identifier spelling '{unrecognized_name}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                formatter,
                "unrecognized {} wire code {wire_code}",
                domain.name()
            ),
            Self::MemberIdentifierMismatch { expected, actual } => write!(
                formatter,
                "settings member identifier mismatch: expected '{}', received '{}'",
                expected.name(),
                actual.name()
            ),
            Self::NonObjectDocument {
                member,
                expected_kind,
                actual_kind,
            } => write!(
                formatter,
                "non-object settings document for member '{}': expected JSON {}, received JSON {}",
                member.name(),
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::UnexpectedConfigurationKeys {
                member,
                unexpected_key_count,
                reported_keys,
            } => {
                write!(
                    formatter,
                    "unexpected configuration keys for zero-setting member '{}' (count: {unexpected_key_count}, reported: [",
                    member.name()
                )?;
                for (index, key) in reported_keys.iter().enumerate() {
                    if index > 0 {
                        write!(formatter, ", ")?;
                    }
                    write!(formatter, "{key}")?;
                }
                write!(formatter, "])")
            }
        }
    }
}

impl std::error::Error for C12MpCat5SettingsConfigurationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::MemberIdentifierMismatch { .. }
            | Self::NonObjectDocument { .. }
            | Self::UnexpectedConfigurationKeys { .. } => None,
        }
    }
}
