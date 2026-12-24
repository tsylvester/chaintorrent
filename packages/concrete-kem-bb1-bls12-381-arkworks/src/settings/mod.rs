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

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test_basic;
#[cfg(test)]
mod test_error;

use std::collections::BTreeSet;
use std::fmt;

use kem_port::declaration::KemIdentifier;

pub use interface::{
    Bb1Bls12_381ArkworksSettings, Bb1Bls12_381ArkworksSettingsAdmissionDeps,
    Bb1Bls12_381ArkworksSettingsAdmissionFn, Bb1Bls12_381ArkworksSettingsAdmissionParams,
    Bb1Bls12_381ArkworksSettingsAdmissionReturn, Bb1Bls12_381ArkworksSettingsError,
    Bb1Bls12_381ArkworksZeroSettingsParams, NonObjectJsonValueKind,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    Bb1Bls12_381ArkworksSettingsAdmissionDepsOverrides,
    Bb1Bls12_381ArkworksSettingsAdmissionParamsOverrides, Bb1Bls12_381ArkworksSettingsCorruptions,
    Bb1Bls12_381ArkworksSettingsOverrides, Bb1Bls12_381ArkworksZeroSettingsParamsOverrides,
    build_bb1_bls12_381_arkworks_settings, build_bb1_bls12_381_arkworks_settings_admission_deps,
    build_bb1_bls12_381_arkworks_settings_admission_params,
    build_bb1_bls12_381_arkworks_zero_settings_params,
    build_valid_bb1_bls12_381_arkworks_settings_document,
    invalidate_bb1_bls12_381_arkworks_settings, malformed_bb1_bls12_381_arkworks_settings_corpus,
    malformed_bb1_bls12_381_arkworks_settings_strategy, mock_admit_bb1_bls12_381_arkworks_settings,
};

impl NonObjectJsonValueKind {
    /// Complete closed member array in declared ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::Null,
        Self::Bool,
        Self::Number,
        Self::String,
        Self::Array,
    ];

    /// Projects the canonical lowercase snake-case spelling for this closed non-object JSON value kind (`BRANCH-NON-OBJECT-JSON-VALUE-KIND-NAME`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool => "bool",
            Self::Number => "number",
            Self::String => "string",
            Self::Array => "array",
        }
    }
}

impl Bb1Bls12_381ArkworksSettings {
    /// Infallibly constructs admitted zero settings bound to [`KemIdentifier::Bb1Bls12_381Arkworks`] with zero runtime checks and zero defaults (`BRANCH-ZERO-SETTINGS-CONSTRUCT`).
    #[must_use]
    pub const fn new(params: Bb1Bls12_381ArkworksZeroSettingsParams) -> Self {
        let Bb1Bls12_381ArkworksZeroSettingsParams {} = params;
        Self {
            member_identifier: KemIdentifier::Bb1Bls12_381Arkworks,
        }
    }

    /// Returns the fixed `kem-port` member identifier bound to this admitted settings value (`BRANCH-ZERO-SETTINGS-CONSTRUCT`).
    #[must_use]
    pub const fn member_identifier(self) -> KemIdentifier {
        self.member_identifier
    }
}

impl Bb1Bls12_381ArkworksSettingsError {
    /// Projects the `kem-port` member identifier stored in this pre-fold configuration refusal (`BRANCH-SETTINGS-ERROR-MEMBER`).
    #[must_use]
    pub const fn member(&self) -> KemIdentifier {
        match self {
            Self::NonObjectDocument { member, .. } | Self::UnexpectedKeys { member, .. } => *member,
        }
    }
}

impl fmt::Display for Bb1Bls12_381ArkworksSettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonObjectDocument {
                member,
                actual_kind,
            } => write!(
                formatter,
                "settings admission for member '{}' requires an empty JSON object, got '{}'",
                member.name(),
                actual_kind.name()
            ),
            Self::UnexpectedKeys {
                member,
                unexpected_keys,
            } => {
                write!(
                    formatter,
                    "settings admission for member '{}' refused unexpected configuration keys: [",
                    member.name()
                )?;
                for (index, key) in unexpected_keys.iter().enumerate() {
                    if index != 0 {
                        formatter.write_str(", ")?;
                    }
                    write!(formatter, "{key:?}")?;
                }
                formatter.write_str("]")
            }
        }
    }
}

impl std::error::Error for Bb1Bls12_381ArkworksSettingsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}

/// Admits an untrusted JSON configuration document for [`KemIdentifier::Bb1Bls12_381Arkworks`] under strict zero-setting admission (`CR-08`).
///
/// Admits only an empty JSON object (`{}`), refusing any non-object document with [`Bb1Bls12_381ArkworksSettingsError::NonObjectDocument`] and any non-empty JSON object with [`Bb1Bls12_381ArkworksSettingsError::UnexpectedKeys`] while discarding all associated JSON values.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-ADMIT-EMPTY-OBJECT, BRANCH-REFUSE-NON-OBJECT-DOCUMENT, BRANCH-REFUSE-EXTRA-KEYS
/// // Contract: admit_bb1_bls12_381_arkworks_settings conforms to Bb1Bls12_381ArkworksSettingsAdmissionFn, admits an empty JSON object bound to KemIdentifier::Bb1Bls12_381Arkworks, refuses non-object JSON documents, and refuses extra keys without retaining values.
/// // Arrange: fieldless deps and params, an empty JSON object, a JSON array, and a JSON object carrying an extra key.
/// // Act: invoke admit_bb1_bls12_381_arkworks_settings via a Bb1Bls12_381ArkworksSettingsAdmissionFn binding on all three documents.
/// // Assert: empty object returns Ok with member_identifier Bb1Bls12_381Arkworks, array returns NonObjectDocument(Array), and extra key returns UnexpectedKeys({"extra"}).
/// use std::collections::BTreeSet;
///
/// use concrete_kem_bb1_bls12_381_arkworks::settings::{
///     Bb1Bls12_381ArkworksSettingsAdmissionDeps, Bb1Bls12_381ArkworksSettingsAdmissionFn,
///     Bb1Bls12_381ArkworksSettingsAdmissionParams, Bb1Bls12_381ArkworksSettingsError,
///     NonObjectJsonValueKind, admit_bb1_bls12_381_arkworks_settings,
/// };
/// use kem_port::declaration::KemIdentifier;
///
/// // Arrange
/// let admit: Bb1Bls12_381ArkworksSettingsAdmissionFn = admit_bb1_bls12_381_arkworks_settings;
/// let deps = Bb1Bls12_381ArkworksSettingsAdmissionDeps {};
/// let params = Bb1Bls12_381ArkworksSettingsAdmissionParams {};
/// let empty_object = serde_json::Value::Object(serde_json::Map::new());
/// let array_doc = serde_json::Value::Array(Vec::new());
/// let mut extra_map = serde_json::Map::new();
/// extra_map.insert(String::from("extra"), serde_json::Value::Bool(true));
/// let extra_doc = serde_json::Value::Object(extra_map);
///
/// // Act
/// let admitted = admit(&deps, params, empty_object)?;
/// let non_object = admit(&deps, params, array_doc);
/// let unexpected = admit(&deps, params, extra_doc);
///
/// // Assert
/// assert_eq!(admitted.member_identifier(), KemIdentifier::Bb1Bls12_381Arkworks);
/// assert_eq!(
///     non_object,
///     Err(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
///         member: KemIdentifier::Bb1Bls12_381Arkworks,
///         actual_kind: NonObjectJsonValueKind::Array,
///     })
/// );
/// assert_eq!(
///     unexpected,
///     Err(Bb1Bls12_381ArkworksSettingsError::UnexpectedKeys {
///         member: KemIdentifier::Bb1Bls12_381Arkworks,
///         unexpected_keys: BTreeSet::from([String::from("extra")]),
///     })
/// );
/// # Ok::<(), Bb1Bls12_381ArkworksSettingsError>(())
/// ```
pub fn admit_bb1_bls12_381_arkworks_settings(
    deps: &Bb1Bls12_381ArkworksSettingsAdmissionDeps,
    params: Bb1Bls12_381ArkworksSettingsAdmissionParams,
    payload: serde_json::Value,
) -> Bb1Bls12_381ArkworksSettingsAdmissionReturn {
    let Bb1Bls12_381ArkworksSettingsAdmissionDeps {} = *deps;
    let Bb1Bls12_381ArkworksSettingsAdmissionParams {} = params;
    match payload {
        serde_json::Value::Object(entries) => {
            if entries.is_empty() {
                Ok(Bb1Bls12_381ArkworksSettings::new(
                    Bb1Bls12_381ArkworksZeroSettingsParams {},
                ))
            } else {
                let unexpected_keys: BTreeSet<String> =
                    entries.into_iter().map(|(key, _value)| key).collect();
                Err(Bb1Bls12_381ArkworksSettingsError::UnexpectedKeys {
                    member: KemIdentifier::Bb1Bls12_381Arkworks,
                    unexpected_keys,
                })
            }
        }
        serde_json::Value::Null => Err(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
            member: KemIdentifier::Bb1Bls12_381Arkworks,
            actual_kind: NonObjectJsonValueKind::Null,
        }),
        serde_json::Value::Bool(_) => Err(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
            member: KemIdentifier::Bb1Bls12_381Arkworks,
            actual_kind: NonObjectJsonValueKind::Bool,
        }),
        serde_json::Value::Number(_) => Err(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
            member: KemIdentifier::Bb1Bls12_381Arkworks,
            actual_kind: NonObjectJsonValueKind::Number,
        }),
        serde_json::Value::String(_) => Err(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
            member: KemIdentifier::Bb1Bls12_381Arkworks,
            actual_kind: NonObjectJsonValueKind::String,
        }),
        serde_json::Value::Array(_) => Err(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
            member: KemIdentifier::Bb1Bls12_381Arkworks,
            actual_kind: NonObjectJsonValueKind::Array,
        }),
    }
}
