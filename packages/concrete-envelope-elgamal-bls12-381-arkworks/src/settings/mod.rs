//! Strict zero-setting configuration admission refusing extra configuration keys for the `BLS12-381` `arkworks` recipient ElGamal and Schnorr proof-of-possession envelope concrete over [`envelope_port::declaration`].
//!
//! This leaf concrete folder sits at the base of `concrete-envelope-elgamal-bls12-381-arkworks` with zero sibling-folder dependencies, zero process-boundary collaborators, and zero operational settings or production defaults.
//! Composition roots invoke `admit_settings` ahead of the DAG fold to narrow an untrusted `serde_json::Value` configuration document into an empty settings proof bound to `EnvelopeIdentifier::ElgamalBls12_381Arkworks` from [`envelope_port::declaration`], failing closed with a distinct pre-fold configuration refusal whenever the document is not a JSON object or carries any extra key.
//!
//! Requirements:
//! - `CR-04`
//!
//! Architectural surface and owned types (zero shared prefix or suffix across every closed enum's variants):
//! - Four-slot standalone validating function surface (`admit_settings` and `AdmitSettingsFn = fn(&AdmitSettingsDeps, AdmitSettingsParams, serde_json::Value) -> AdmitSettingsReturn`, with `AdmitSettingsReturn = Result<AdmitSettingsSuccessReturn, AdmitSettingsErrorReturn>` and `AdmitSettingsErrorReturn = ElgamalBls12_381ArkworksConfigurationRefusal`):
//!   - `AdmitSettingsDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless struct holding zero collaborators because zero-setting admission is pure in-process validation with no port or inner-family calls; retained as a named struct so `admit_settings` preserves the four-slot standalone signature.
//!   - `AdmitSettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless struct carrying zero operational parameters; member identity is fixed to `EnvelopeIdentifier::ElgamalBls12_381Arkworks` rather than passed as a parameter so wrong-member settings requests are unrepresentable by construction.
//!   - `AdmitSettingsPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): private-field validated marker representing a verified empty JSON object `{}` with zero keys, constructed exclusively through `AdmitSettingsPayload::try_from_value(value: serde_json::Value) -> AdmitSettingsPayloadReturn` (`AdmitSettingsPayloadReturn = Result<AdmitSettingsPayload, ElgamalBls12_381ArkworksConfigurationRefusal>`, delegated by `TryFrom<serde_json::Value>`) so untrusted input is narrowed once at the boundary.
//!   - `ElgamalBls12_381ArkworksSettings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): private-field validated zero-setting value object constructed exclusively by `admit_settings` from a narrowed `AdmitSettingsPayload` so unadmitted settings cannot be forged, exposing `const fn member_identifier(&self) -> EnvelopeIdentifier` returning `EnvelopeIdentifier::ElgamalBls12_381Arkworks` from [`envelope_port::declaration`].
//!   - `AdmitSettingsSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub settings: ElgamalBls12_381ArkworksSettings }`.
//! - Closed non-object JSON value kind identifier and distinct pre-fold configuration refusal:
//!   - `NonObjectJsonKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): closed set `{ Null, Boolean, Number, Text, Array }` exposing `ALL` in strictly ascending derived `Ord` order and total `const fn name(self) -> &'static str` mapping to `"null"`, `"boolean"`, `"number"`, `"string"`, and `"array"`. Excludes `Object` so a `NonObjectDocument` refusal can never represent a JSON object, and refuses `Null` rather than coercing `null` into `{}` so intake stays fail-closed with zero hidden defaults.
//!   - `ElgamalBls12_381ArkworksConfigurationRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` handles and zero raw setting or secret values): distinct pre-fold configuration refusal separate from `EnvelopeError`, composition refusals, service-declaration refusals, and runtime value refusals, with variants `NonObjectDocument { member: EnvelopeIdentifier, actual_kind: NonObjectJsonKind }` and `UnexpectedKeys { member: EnvelopeIdentifier, unexpected_keys: BTreeSet<String> }` (non-empty sorted key set dropping all key values so diagnostics are deterministic and untrusted values never enter errors or logs), exposing `const fn member_identifier(&self) -> EnvelopeIdentifier`.
//! - Test support and coverage-guided fuzz target:
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `*Overrides` (`#[derive(Default)]`) and `build_*` builders for `AdmitSettingsDeps`, `AdmitSettingsParams`, `AdmitSettingsPayload`, `ElgamalBls12_381ArkworksSettings`, and `AdmitSettingsSuccessReturn`; standalone function mock `mock_admit_settings` (`AdmitSettingsFn`, returning `Ok(build_admit_settings_success_return(Default::default()))`); valid empty-object JSON builder `build_valid_settings_document() -> serde_json::Value`; closed-set fault kind `MalformedSettingsKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, `name`; variants `NullLiteral`, `BoolFlag`, `NumberScalar`, `TextPayload`, `ArrayItems`, `SingleProperty`, `ManyEntries`, `NestedMap`, `BlankKey`); deterministic seeded malformed-settings generator with shrinking and persisted unit-test regression replay before newly generated samples.
//!   - External fuzz crate target `fuzz/fuzz_targets/settings.rs` (`fuzz/Cargo.toml`) exercising only the public and `test-support` surface over untrusted configuration inputs seeded from the malformed-settings generator, with declared maximum input length and run-count/duration bounds.
//!
//! Branches (`admit_settings`):
//! - `BRANCH-ADMIT-SETTINGS-EMPTY-OBJECT`: Condition: `payload` is `serde_json::Value::Object(map)` with `map.is_empty()`.
//!   Decision: narrows `payload` on entry through `AdmitSettingsPayload::try_from` and constructs `ElgamalBls12_381ArkworksSettings` bound to `EnvelopeIdentifier::ElgamalBls12_381Arkworks` with zero operational settings and zero hidden defaults (`CR-04`).
//!   Dependency: `AdmitSettingsPayload::try_from`.
//!   Outcome: returns `Ok(AdmitSettingsSuccessReturn { settings })` where `settings.member_identifier() == EnvelopeIdentifier::ElgamalBls12_381Arkworks`.
//! - `BRANCH-ADMIT-SETTINGS-REFUSE-NON-OBJECT`: Condition: `payload` is any non-object `serde_json::Value` (`Null`, `Bool`, `Number`, `String`, or `Array`).
//!   Decision: `AdmitSettingsPayload::try_from` classifies `payload` into `NonObjectJsonKind` and fails closed without null-to-object coercion (`CR-04`).
//!   Dependency: `AdmitSettingsPayload::try_from`.
//!   Outcome: returns `Err(ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument { member: EnvelopeIdentifier::ElgamalBls12_381Arkworks, actual_kind })`.
//! - `BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS`: Condition: `payload` is `serde_json::Value::Object(map)` with `!map.is_empty()` (including empty-string keys or keys mapped to `null`).
//!   Decision: `AdmitSettingsPayload::try_from` collects all unexpected key names into a non-empty `BTreeSet<String>`, drops every key value, and fails closed (`CR-04`).
//!   Dependency: `AdmitSettingsPayload::try_from`.
//!   Outcome: returns `Err(ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys { member: EnvelopeIdentifier::ElgamalBls12_381Arkworks, unexpected_keys })`.
//!
//! Branches (`AdmitSettingsPayload::try_from_value` and `TryFrom<serde_json::Value>` for `AdmitSettingsPayload`):
//! - `BRANCH-PAYLOAD-GUARD-EMPTY-OBJECT`: Condition: untrusted `value` is `serde_json::Value::Object(map)` with `map.is_empty()`.
//!   Decision: confirms the boundary JSON value is an empty object carrying zero keys (`CR-04`).
//!   Dependency: none.
//!   Outcome: returns `Ok(AdmitSettingsPayload)`.
//! - `BRANCH-PAYLOAD-GUARD-NON-OBJECT`: Condition: untrusted `value` is `serde_json::Value::Null`, `Bool`, `Number`, `String`, or `Array`.
//!   Decision: exhaustive `match` maps the variant to `NonObjectJsonKind::{Null, Boolean, Number, Text, Array}` and fails closed (`CR-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument { member: EnvelopeIdentifier::ElgamalBls12_381Arkworks, actual_kind })`.
//! - `BRANCH-PAYLOAD-GUARD-EXTRA-KEYS`: Condition: untrusted `value` is `serde_json::Value::Object(map)` with `!map.is_empty()`.
//!   Decision: collects every map key into a deterministic `BTreeSet<String>`, discards every map value, and fails closed (`CR-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys { member: EnvelopeIdentifier::ElgamalBls12_381Arkworks, unexpected_keys })`.
//!
//! Branches (`ElgamalBls12_381ArkworksSettings::member_identifier` and `ElgamalBls12_381ArkworksConfigurationRefusal::member_identifier`):
//! - `BRANCH-SETTINGS-MEMBER-IDENTIFIER`: Condition: `member_identifier(&self)` is queried on a validated `ElgamalBls12_381ArkworksSettings` or on any `ElgamalBls12_381ArkworksConfigurationRefusal` variant.
//!   Decision: returns the bound typed `EnvelopeIdentifier` from [`envelope_port::declaration`] without text comparison or allocation (`CR-04`).
//!   Dependency: none.
//!   Outcome: returns `EnvelopeIdentifier::ElgamalBls12_381Arkworks`.
//!
//! Branches (`NonObjectJsonKind::name` and closed-set ordering across `NonObjectJsonKind`, `AdmitSettingsDeps`, `AdmitSettingsParams`, `AdmitSettingsPayload`, `ElgamalBls12_381ArkworksSettings`, and `AdmitSettingsSuccessReturn`):
//! - `BRANCH-NON-OBJECT-JSON-KIND-SPELLING`: Condition: any closed `NonObjectJsonKind` variant is queried via `name(self)`.
//!   Decision: exhaustive `match` maps `Null`, `Boolean`, `Number`, `Text`, and `Array` to `"null"`, `"boolean"`, `"number"`, `"string"`, and `"array"`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct canonical static spelling.
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: values of `NonObjectJsonKind` or owned settings structs are compared via `PartialOrd` or `Ord` or stored in `BTreeSet`.
//!   Decision: derived `Ord` orders `NonObjectJsonKind` in declaration order matching `NonObjectJsonKind::ALL`.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with `NonObjectJsonKind::ALL` strictly ascending.
//!
//! Branches (`ElgamalBls12_381ArkworksConfigurationRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source` for `ElgamalBls12_381ArkworksConfigurationRefusal`):
//! - `BRANCH-CONFIGURATION-REFUSAL-DISPLAY-AND-SOURCE`: Condition: any `ElgamalBls12_381ArkworksConfigurationRefusal` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` writes a secret-free diagnostic rendering `member.name()` (via `EnvelopeIdentifier::name` from [`envelope_port::declaration`], never `Debug` text) and either `actual_kind.name()` or the sorted unexpected key names (never key values or secret bytes), and `source()` returns `None` because every variant originates directly in `settings` (`CR-04`).
//!   Dependency: `EnvelopeIdentifier::name` from [`envelope_port::declaration`], `NonObjectJsonKind::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: `fmt` writes the secret-free diagnostic message and returns `std::fmt::Result`, and `source` returns `None`.

use std::collections::BTreeSet;
use std::fmt;

use envelope_port::declaration::EnvelopeIdentifier;

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_malformed;

pub use interface::{
    AdmitSettingsDeps, AdmitSettingsErrorReturn, AdmitSettingsFn, AdmitSettingsParams,
    AdmitSettingsPayload, AdmitSettingsPayloadReturn, AdmitSettingsReturn,
    AdmitSettingsSuccessReturn, ElgamalBls12_381ArkworksConfigurationRefusal,
    ElgamalBls12_381ArkworksSettings, NonObjectJsonKind,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    AdmitSettingsDepsOverrides, AdmitSettingsParamsOverrides, AdmitSettingsPayloadOverrides,
    AdmitSettingsSuccessReturnOverrides, ElgamalBls12_381ArkworksSettingsOverrides,
    MALFORMED_SETTINGS_REGRESSION_CORPUS, MalformedSettingsKind, MalformedSettingsRegressionCase,
    MalformedSettingsSample, MalformedSettingsSampleOverrides, MalformedSettingsStrategy,
    arb_malformed_settings_sample, build_admit_settings_deps, build_admit_settings_params,
    build_admit_settings_payload, build_admit_settings_success_return,
    build_elgamal_bls12_381_arkworks_settings, build_malformed_settings_sample,
    build_valid_settings_document, invalidate_settings_document,
    malformed_settings_regression_samples, malformed_settings_strategy_for_kind,
    mock_admit_settings,
};

impl NonObjectJsonKind {
    /// Complete ordered array of all `5` closed [`NonObjectJsonKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::Null,
        Self::Boolean,
        Self::Number,
        Self::Text,
        Self::Array,
    ];

    /// Total canonical lowercase spelling for this closed non-object JSON value kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Boolean => "boolean",
            Self::Number => "number",
            Self::Text => "string",
            Self::Array => "array",
        }
    }
}

impl AdmitSettingsPayload {
    /// Narrows an untrusted [`serde_json::Value`] configuration document once at the intake boundary, admitting only an empty JSON object (`{}`) and failing closed on non-objects or extra keys (`CR-04`).
    pub fn try_from_value(value: serde_json::Value) -> AdmitSettingsPayloadReturn {
        match value {
            serde_json::Value::Null => Err(
                ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                    member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                    actual_kind: NonObjectJsonKind::Null,
                },
            ),
            serde_json::Value::Bool(_) => Err(
                ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                    member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                    actual_kind: NonObjectJsonKind::Boolean,
                },
            ),
            serde_json::Value::Number(_) => Err(
                ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                    member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                    actual_kind: NonObjectJsonKind::Number,
                },
            ),
            serde_json::Value::String(_) => Err(
                ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                    member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                    actual_kind: NonObjectJsonKind::Text,
                },
            ),
            serde_json::Value::Array(_) => Err(
                ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                    member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                    actual_kind: NonObjectJsonKind::Array,
                },
            ),
            serde_json::Value::Object(entries) if entries.is_empty() => Ok(Self {
                admitted_empty_object: (),
            }),
            serde_json::Value::Object(entries) => {
                let unexpected_keys: BTreeSet<String> =
                    entries.into_iter().map(|(key, _value)| key).collect();
                Err(
                    ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys {
                        member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                        unexpected_keys,
                    },
                )
            }
        }
    }
}

impl TryFrom<serde_json::Value> for AdmitSettingsPayload {
    type Error = ElgamalBls12_381ArkworksConfigurationRefusal;

    fn try_from(value: serde_json::Value) -> AdmitSettingsPayloadReturn {
        Self::try_from_value(value)
    }
}

impl ElgamalBls12_381ArkworksSettings {
    /// Returns the fixed [`EnvelopeIdentifier::ElgamalBls12_381Arkworks`] member bound to this admitted zero-setting value (`CR-04`).
    #[must_use]
    pub const fn member_identifier(&self) -> EnvelopeIdentifier {
        let Self {
            payload: AdmitSettingsPayload {
                admitted_empty_object: (),
            },
        } = *self;
        EnvelopeIdentifier::ElgamalBls12_381Arkworks
    }
}

impl ElgamalBls12_381ArkworksConfigurationRefusal {
    /// Returns the fixed [`EnvelopeIdentifier`] bound to this pre-fold configuration refusal (`CR-04`).
    #[must_use]
    pub const fn member_identifier(&self) -> EnvelopeIdentifier {
        match self {
            Self::NonObjectDocument {
                member,
                actual_kind: _,
            }
            | Self::UnexpectedKeys {
                member,
                unexpected_keys: _,
            } => *member,
        }
    }
}

impl fmt::Display for ElgamalBls12_381ArkworksConfigurationRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonObjectDocument {
                member,
                actual_kind,
            } => write!(
                f,
                "envelope member `{}` requires an empty JSON object for settings, got `{}`",
                member.name(),
                actual_kind.name(),
            ),
            Self::UnexpectedKeys {
                member,
                unexpected_keys,
            } => {
                write!(
                    f,
                    "envelope member `{}` declares zero operational settings; unexpected keys: [",
                    member.name(),
                )?;
                for (index, key) in unexpected_keys.iter().enumerate() {
                    if index > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "\"{key}\"")?;
                }
                f.write_str("]")
            }
        }
    }
}

impl std::error::Error for ElgamalBls12_381ArkworksConfigurationRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}

/// Strict pre-fold zero-setting configuration admission for [`EnvelopeIdentifier::ElgamalBls12_381Arkworks`], narrowing untrusted [`serde_json::Value`] via [`AdmitSettingsPayload::try_from`] and failing closed on non-objects or any extra key (`CR-04`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, BRANCH-ADMIT-SETTINGS-EMPTY-OBJECT, BRANCH-ADMIT-SETTINGS-REFUSE-NON-OBJECT, BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS
/// // Contract: admit_settings admits an empty JSON object {}, refuses non-object JSON values closed without null coercion, and refuses any extra key while dropping its value.
/// // Arrange: fieldless AdmitSettingsDeps and AdmitSettingsParams, an empty JSON object, a JSON array, and an object carrying an unexpected key.
/// // Act: invoke admit_settings on all three configuration documents.
/// // Assert: empty object returns Ok with member_identifier ElgamalBls12_381Arkworks, array returns NonObjectDocument(Array), and extra key returns UnexpectedKeys({"timeout_ms"}).
/// use std::collections::BTreeSet;
///
/// use concrete_envelope_elgamal_bls12_381_arkworks::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, ElgamalBls12_381ArkworksConfigurationRefusal,
///     NonObjectJsonKind, admit_settings,
/// };
/// use envelope_port::declaration::EnvelopeIdentifier;
///
/// // Arrange
/// let deps = AdmitSettingsDeps {};
/// let params = AdmitSettingsParams {};
/// let mut extra = serde_json::Map::new();
/// extra.insert(String::from("timeout_ms"), serde_json::Value::Null);
///
/// // Act
/// let ok = admit_settings(&deps, params, serde_json::Value::Object(serde_json::Map::new()))?;
/// let array_err = admit_settings(&deps, params, serde_json::Value::Array(Vec::new()));
/// let extra_err = admit_settings(&deps, params, serde_json::Value::Object(extra));
///
/// // Assert
/// assert_eq!(
///     ok.settings.member_identifier(),
///     EnvelopeIdentifier::ElgamalBls12_381Arkworks
/// );
/// assert_eq!(
///     array_err,
///     Err(
///         ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
///             member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
///             actual_kind: NonObjectJsonKind::Array,
///         }
///     )
/// );
/// assert_eq!(
///     extra_err,
///     Err(
///         ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys {
///             member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
///             unexpected_keys: BTreeSet::from([String::from("timeout_ms")]),
///         }
///     )
/// );
/// # Ok::<(), ElgamalBls12_381ArkworksConfigurationRefusal>(())
/// ```
pub fn admit_settings(
    deps: &AdmitSettingsDeps,
    params: AdmitSettingsParams,
    payload: serde_json::Value,
) -> AdmitSettingsReturn {
    let AdmitSettingsDeps {} = *deps;
    let AdmitSettingsParams {} = params;
    let admitted_payload = AdmitSettingsPayload::try_from(payload)?;
    Ok(AdmitSettingsSuccessReturn {
        settings: ElgamalBls12_381ArkworksSettings {
            payload: admitted_payload,
        },
    })
}

const _: AdmitSettingsFn = admit_settings;
