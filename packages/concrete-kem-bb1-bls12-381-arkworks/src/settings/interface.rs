//! Public closed non-object JSON value-kind identifier, zero-setting configuration value object, distinct pre-fold configuration refusal, and four-slot standalone admission signature types for [`super`].

use std::collections::BTreeSet;

use kem_port::declaration::KemIdentifier;

/// Closed non-object JSON value kind identifier excluding JSON objects so a [`Bb1Bls12_381ArkworksSettingsError::NonObjectDocument`] refusal cannot represent an admitted object (`CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-NON-OBJECT-JSON-VALUE-KIND-NAME
/// // Contract: NonObjectJsonValueKind::ALL enumerates all five non-object JSON kinds in strictly ascending derived Ord order and name(self) maps each variant to its canonical lowercase snake-case spelling.
/// // Arrange: NonObjectJsonValueKind::ALL in declared ascending order.
/// // Act: query name(self) for every variant in NonObjectJsonValueKind::ALL and inspect pairwise Ord ordering.
/// // Assert: spellings equal ["null", "bool", "number", "string", "array"] and ALL is strictly ascending under Ord.
/// use concrete_kem_bb1_bls12_381_arkworks::settings::NonObjectJsonValueKind;
///
/// // Arrange
/// let all = NonObjectJsonValueKind::ALL;
///
/// // Act
/// let spellings = all.map(NonObjectJsonValueKind::name);
/// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
///
/// // Assert
/// assert_eq!(spellings, ["null", "bool", "number", "string", "array"]);
/// assert!(strictly_ascending);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NonObjectJsonValueKind {
    /// JSON `null` literal (`"null"`).
    Null,
    /// JSON boolean scalar (`"bool"`).
    Bool,
    /// JSON numeric scalar (`"number"`).
    Number,
    /// JSON string scalar (`"string"`).
    String,
    /// JSON array sequence (`"array"`).
    Array,
}

/// Fieldless constructor parameters for [`Bb1Bls12_381ArkworksSettings::new`], keeping member identity fixed to [`KemIdentifier::Bb1Bls12_381Arkworks`] with zero operational settings (`CR-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bb1Bls12_381ArkworksZeroSettingsParams {}

/// Admitted zero-setting configuration value object bound to [`KemIdentifier::Bb1Bls12_381Arkworks`] with private fields so external callers cannot fabricate unadmitted settings or bind another member (`CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-ZERO-SETTINGS-CONSTRUCT
/// // Contract: Bb1Bls12_381ArkworksSettings::new totals infallibly to a settings value bound to KemIdentifier::Bb1Bls12_381Arkworks.
/// // Arrange: fieldless Bb1Bls12_381ArkworksZeroSettingsParams.
/// // Act: construct Bb1Bls12_381ArkworksSettings::new and query member_identifier(self).
/// // Assert: member_identifier(self) equals KemIdentifier::Bb1Bls12_381Arkworks.
/// use concrete_kem_bb1_bls12_381_arkworks::settings::{
///     Bb1Bls12_381ArkworksSettings, Bb1Bls12_381ArkworksZeroSettingsParams,
/// };
/// use kem_port::declaration::KemIdentifier;
///
/// // Arrange
/// let params = Bb1Bls12_381ArkworksZeroSettingsParams {};
///
/// // Act
/// let settings = Bb1Bls12_381ArkworksSettings::new(params);
/// let member = settings.member_identifier();
///
/// // Assert
/// assert_eq!(member, KemIdentifier::Bb1Bls12_381Arkworks);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bb1Bls12_381ArkworksSettings {
    /// Fixed `kem-port` member identifier kept private behind [`Bb1Bls12_381ArkworksSettings::new`].
    pub(super) member_identifier: KemIdentifier,
}

/// Secret-free, uniquely owned, thread-safe pre-fold configuration refusal for `concrete-kem-bb1-bls12-381-arkworks` zero-setting admission (`CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-SETTINGS-ERROR-MEMBER, BRANCH-REFUSE-NON-OBJECT-DOCUMENT, BRANCH-REFUSE-EXTRA-KEYS
/// // Contract: Bb1Bls12_381ArkworksSettingsError exposes member(&self) across both refusal variants, renders secret-free Display text, and returns None from Error::source.
/// // Arrange: JSON null and a JSON object containing two unexpected keys whose values hold a sentinel secret.
/// // Act: invoke admit_bb1_bls12_381_arkworks_settings on both documents, query member(&self), format Display text, and inspect Error::source.
/// // Assert: both refusals match their exact typed variants, report KemIdentifier::Bb1Bls12_381Arkworks via member(), render member.name() plus actual_kind.name() or sorted keys without the sentinel value, and return None from Error::source.
/// use std::collections::BTreeSet;
/// use std::error::Error;
///
/// use concrete_kem_bb1_bls12_381_arkworks::settings::{
///     Bb1Bls12_381ArkworksSettingsAdmissionDeps, Bb1Bls12_381ArkworksSettingsAdmissionParams,
///     Bb1Bls12_381ArkworksSettingsError, NonObjectJsonValueKind,
///     admit_bb1_bls12_381_arkworks_settings,
/// };
/// use kem_port::declaration::KemIdentifier;
///
/// // Arrange
/// let deps = Bb1Bls12_381ArkworksSettingsAdmissionDeps {};
/// let params = Bb1Bls12_381ArkworksSettingsAdmissionParams {};
/// let mut extra_map = serde_json::Map::new();
/// extra_map.insert(
///     String::from("zeta"),
///     serde_json::Value::String(String::from("SENTINEL_SECRET_VALUE")),
/// );
/// extra_map.insert(String::from("alpha"), serde_json::Value::Null);
///
/// // Act
/// let null_outcome = admit_bb1_bls12_381_arkworks_settings(&deps, params, serde_json::Value::Null);
/// let keys_outcome =
///     admit_bb1_bls12_381_arkworks_settings(&deps, params, serde_json::Value::Object(extra_map));
///
/// // Assert
/// assert_eq!(
///     null_outcome,
///     Err(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
///         member: KemIdentifier::Bb1Bls12_381Arkworks,
///         actual_kind: NonObjectJsonValueKind::Null,
///     })
/// );
/// assert_eq!(
///     keys_outcome,
///     Err(Bb1Bls12_381ArkworksSettingsError::UnexpectedKeys {
///         member: KemIdentifier::Bb1Bls12_381Arkworks,
///         unexpected_keys: BTreeSet::from([String::from("alpha"), String::from("zeta")]),
///     })
/// );
/// if let Err(null_err) = null_outcome {
///     let null_text = null_err.to_string();
///     assert_eq!(null_err.member(), KemIdentifier::Bb1Bls12_381Arkworks);
///     assert!(null_text.contains(KemIdentifier::Bb1Bls12_381Arkworks.name()));
///     assert!(null_text.contains(NonObjectJsonValueKind::Null.name()));
///     assert!(null_err.source().is_none());
/// }
/// if let Err(keys_err) = keys_outcome {
///     let keys_text = keys_err.to_string();
///     assert_eq!(keys_err.member(), KemIdentifier::Bb1Bls12_381Arkworks);
///     assert!(keys_text.contains(KemIdentifier::Bb1Bls12_381Arkworks.name()));
///     assert!(keys_text.contains("\"alpha\", \"zeta\""));
///     assert!(!keys_text.contains("SENTINEL_SECRET_VALUE"));
///     assert!(keys_err.source().is_none());
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bb1Bls12_381ArkworksSettingsError {
    /// Untrusted configuration document was not a JSON object (`{}`).
    NonObjectDocument {
        /// Bound `kem-port` member identifier (`KemIdentifier::Bb1Bls12_381Arkworks`).
        member: KemIdentifier,
        /// Closed non-object JSON value kind observed at the intake boundary.
        actual_kind: NonObjectJsonValueKind,
    },
    /// Untrusted JSON object carried one or more unexpected configuration keys, retaining only sorted key names and discarding all values.
    UnexpectedKeys {
        /// Bound `kem-port` member identifier (`KemIdentifier::Bb1Bls12_381Arkworks`).
        member: KemIdentifier,
        /// Distinct unrecognized key names in deterministic lexicographic `BTreeSet` order with all associated JSON values discarded.
        unexpected_keys: BTreeSet<String>,
    },
}

/// Fieldless collaborator dependencies for [`super::admit_bb1_bls12_381_arkworks_settings`], holding zero collaborator handles because pure in-process zero-setting admission invokes no port or sibling folder (`CR-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bb1Bls12_381ArkworksSettingsAdmissionDeps {}

/// Fieldless trusted control parameters for [`super::admit_bb1_bls12_381_arkworks_settings`], fixing member identity to [`KemIdentifier::Bb1Bls12_381Arkworks`] (`CR-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bb1Bls12_381ArkworksSettingsAdmissionParams {}

/// Named two-arm return alias for [`super::admit_bb1_bls12_381_arkworks_settings`] (`CR-08`).
pub type Bb1Bls12_381ArkworksSettingsAdmissionReturn =
    Result<Bb1Bls12_381ArkworksSettings, Bb1Bls12_381ArkworksSettingsError>;

/// Named four-slot validating function pointer type for [`super::admit_bb1_bls12_381_arkworks_settings`] (`CR-08`).
pub type Bb1Bls12_381ArkworksSettingsAdmissionFn =
    fn(
        &Bb1Bls12_381ArkworksSettingsAdmissionDeps,
        Bb1Bls12_381ArkworksSettingsAdmissionParams,
        serde_json::Value,
    ) -> Bb1Bls12_381ArkworksSettingsAdmissionReturn;
