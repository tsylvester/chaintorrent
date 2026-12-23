//! Public standalone zero-setting admission signature types, validated empty-object payload and settings value objects, closed non-object JSON value-kind identifier, and distinct pre-fold configuration refusal for [`super`].

use std::collections::BTreeSet;

use envelope_port::declaration::EnvelopeIdentifier;

/// Fieldless collaborator struct for [`super::admit_settings`], holding zero collaborators because zero-setting admission is pure in-process validation with no port or inner-family calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSettingsDeps {}

/// Fieldless trusted control parameters for [`super::admit_settings`], keeping member identity fixed to [`EnvelopeIdentifier::ElgamalBls12_381Arkworks`] so wrong-member settings requests are unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSettingsParams {}

/// Private-field validated marker representing a verified empty JSON object (`{}`) with zero keys, constructed exclusively through [`AdmitSettingsPayload::try_from_value`] or `TryFrom<serde_json::Value>`.
///
/// # Examples
///
/// ```
/// // Covers: CR-04, BRANCH-PAYLOAD-GUARD-EMPTY-OBJECT, BRANCH-PAYLOAD-GUARD-NON-OBJECT, BRANCH-PAYLOAD-GUARD-EXTRA-KEYS
/// // Contract: AdmitSettingsPayload::try_from_value and TryFrom<serde_json::Value> admit an empty JSON object and refuse non-object documents and extra keys without leaking values.
/// // Arrange: an empty JSON object, a JSON boolean literal, and a JSON object carrying an unexpected key with a sentinel value.
/// // Act: narrow all three untrusted serde_json::Value documents via try_from_value and TryFrom.
/// // Assert: empty object returns Ok and matches TryFrom, boolean returns NonObjectDocument(Boolean), and extra key returns UnexpectedKeys({"curve"}) dropping the value.
/// use std::collections::BTreeSet;
///
/// use concrete_envelope_elgamal_bls12_381_arkworks::settings::{
///     AdmitSettingsPayload, ElgamalBls12_381ArkworksConfigurationRefusal, NonObjectJsonKind,
/// };
/// use envelope_port::declaration::EnvelopeIdentifier;
///
/// // Arrange
/// let empty_object = serde_json::Value::Object(serde_json::Map::new());
/// let bool_doc = serde_json::Value::Bool(true);
/// let mut extra_map = serde_json::Map::new();
/// extra_map.insert(
///     String::from("curve"),
///     serde_json::Value::String(String::from("SENTINEL_UNTRUSTED_VALUE")),
/// );
/// let extra_doc = serde_json::Value::Object(extra_map);
///
/// // Act
/// let via_fn = AdmitSettingsPayload::try_from_value(empty_object.clone())?;
/// let via_trait = AdmitSettingsPayload::try_from(empty_object)?;
/// let non_object = AdmitSettingsPayload::try_from_value(bool_doc);
/// let extra_keys = AdmitSettingsPayload::try_from(extra_doc);
///
/// // Assert
/// assert_eq!(via_fn, via_trait);
/// assert_eq!(
///     non_object,
///     Err(
///         ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
///             member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
///             actual_kind: NonObjectJsonKind::Boolean,
///         }
///     )
/// );
/// assert_eq!(
///     extra_keys,
///     Err(
///         ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys {
///             member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
///             unexpected_keys: BTreeSet::from([String::from("curve")]),
///         }
///     )
/// );
/// # Ok::<(), ElgamalBls12_381ArkworksConfigurationRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSettingsPayload {
    pub(super) admitted_empty_object: (),
}

/// Two-arm boundary admission return type for [`AdmitSettingsPayload::try_from_value`] and `TryFrom<serde_json::Value>`.
pub type AdmitSettingsPayloadReturn =
    Result<AdmitSettingsPayload, ElgamalBls12_381ArkworksConfigurationRefusal>;

/// Private-field validated zero-setting value object constructed exclusively by [`super::admit_settings`] from a narrowed [`AdmitSettingsPayload`] and bound to [`EnvelopeIdentifier::ElgamalBls12_381Arkworks`].
///
/// # Examples
///
/// ```
/// // Covers: CR-04, BRANCH-ADMIT-SETTINGS-EMPTY-OBJECT, BRANCH-SETTINGS-MEMBER-IDENTIFIER
/// // Contract: admit_settings admits an empty JSON object into ElgamalBls12_381ArkworksSettings bound to EnvelopeIdentifier::ElgamalBls12_381Arkworks.
/// // Arrange: fieldless AdmitSettingsDeps and AdmitSettingsParams plus an empty JSON object {}.
/// // Act: invoke admit_settings and query settings.member_identifier().
/// // Assert: returns Ok carrying settings whose member_identifier() equals EnvelopeIdentifier::ElgamalBls12_381Arkworks.
/// use concrete_envelope_elgamal_bls12_381_arkworks::settings::{
///     AdmitSettingsDeps, AdmitSettingsFn, AdmitSettingsParams,
///     ElgamalBls12_381ArkworksConfigurationRefusal, admit_settings,
/// };
/// use envelope_port::declaration::EnvelopeIdentifier;
///
/// // Arrange
/// let admit: AdmitSettingsFn = admit_settings;
/// let deps = AdmitSettingsDeps {};
/// let params = AdmitSettingsParams {};
/// let document = serde_json::Value::Object(serde_json::Map::new());
///
/// // Act
/// let admitted = admit(&deps, params, document)?;
///
/// // Assert
/// assert_eq!(
///     admitted.settings.member_identifier(),
///     EnvelopeIdentifier::ElgamalBls12_381Arkworks
/// );
/// # Ok::<(), ElgamalBls12_381ArkworksConfigurationRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ElgamalBls12_381ArkworksSettings {
    pub(super) payload: AdmitSettingsPayload,
}

/// Success arm returned by [`super::admit_settings`] carrying the validated [`ElgamalBls12_381ArkworksSettings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSettingsSuccessReturn {
    /// Validated zero-setting configuration proof bound to [`EnvelopeIdentifier::ElgamalBls12_381Arkworks`].
    pub settings: ElgamalBls12_381ArkworksSettings,
}

/// Error arm returned by [`super::admit_settings`].
pub type AdmitSettingsErrorReturn = ElgamalBls12_381ArkworksConfigurationRefusal;

/// Two-arm return type for [`super::admit_settings`].
pub type AdmitSettingsReturn = Result<AdmitSettingsSuccessReturn, AdmitSettingsErrorReturn>;

/// Four-slot standalone validating function pointer signature for [`super::admit_settings`].
pub type AdmitSettingsFn =
    fn(&AdmitSettingsDeps, AdmitSettingsParams, serde_json::Value) -> AdmitSettingsReturn;

/// Closed non-object JSON value kind identifier excluding JSON objects so a [`ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument`] refusal can never represent an object.
///
/// # Examples
///
/// ```
/// // Covers: CR-04, BRANCH-NON-OBJECT-JSON-KIND-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: NonObjectJsonKind::ALL enumerates all five non-object JSON kinds in strictly ascending derived Ord order and maps each variant to its distinct canonical spelling.
/// // Arrange: NonObjectJsonKind::ALL and an ordered BTreeSet inserted in reverse order.
/// // Act: project canonical spellings across ALL and collect ALL in reverse order into a BTreeSet.
/// // Assert: spellings equal ["null", "boolean", "number", "string", "array"], ALL is strictly ascending, and BTreeSet iteration order matches ALL.
/// use std::collections::BTreeSet;
///
/// use concrete_envelope_elgamal_bls12_381_arkworks::settings::NonObjectJsonKind;
///
/// // Arrange
/// let all = NonObjectJsonKind::ALL;
///
/// // Act
/// let spellings = all.map(NonObjectJsonKind::name);
/// let ordered: Vec<NonObjectJsonKind> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<NonObjectJsonKind>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(spellings, ["null", "boolean", "number", "string", "array"]);
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(ordered, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NonObjectJsonKind {
    /// JSON `null` literal (`"null"`).
    Null,
    /// JSON boolean literal (`"boolean"`).
    Boolean,
    /// JSON numeric literal (`"number"`).
    Number,
    /// JSON string literal (`"string"`).
    Text,
    /// JSON array container (`"array"`).
    Array,
}

/// Uniquely owned, thread-safe, secret-free distinct pre-fold configuration refusal for `concrete-envelope-elgamal-bls12-381-arkworks` zero-setting admission (`CR-04`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, BRANCH-ADMIT-SETTINGS-REFUSE-NON-OBJECT, BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS, BRANCH-SETTINGS-MEMBER-IDENTIFIER, BRANCH-CONFIGURATION-REFUSAL-DISPLAY-AND-SOURCE
/// // Contract: admit_settings refuses JSON null without coercion and refuses extra keys with secret-free Display text naming member.name() and sorted keys while Error::source() returns None.
/// // Arrange: JSON null and a JSON object containing two unexpected keys whose values hold a sentinel secret.
/// // Act: invoke admit_settings on both inputs, format Display text, and inspect member_identifier() and Error::source().
/// // Assert: null returns NonObjectDocument(Null), extra keys return sorted UnexpectedKeys, member_identifier() equals ElgamalBls12_381Arkworks, Display includes member spelling with actual_kind.name() ("null") or sorted keys without sentinel values, and Error::source() is None.
/// use std::collections::BTreeSet;
/// use std::error::Error;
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
/// let mut extra_map = serde_json::Map::new();
/// extra_map.insert(
///     String::from("zeta"),
///     serde_json::Value::String(String::from("SENTINEL_SECRET_VALUE")),
/// );
/// extra_map.insert(String::from("alpha"), serde_json::Value::Null);
///
/// // Act
/// let null_refusal = admit_settings(&deps, params, serde_json::Value::Null)
///     .expect_err("JSON null must fail closed");
/// let keys_refusal = admit_settings(&deps, params, serde_json::Value::Object(extra_map))
///     .expect_err("extra keys must fail closed");
/// let null_text = null_refusal.to_string();
/// let keys_text = keys_refusal.to_string();
///
/// // Assert
/// assert_eq!(
///     null_refusal,
///     ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
///         member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
///         actual_kind: NonObjectJsonKind::Null,
///     }
/// );
/// assert_eq!(
///     keys_refusal,
///     ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys {
///         member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
///         unexpected_keys: BTreeSet::from([String::from("alpha"), String::from("zeta")]),
///     }
/// );
/// assert_eq!(
///     null_refusal.member_identifier(),
///     EnvelopeIdentifier::ElgamalBls12_381Arkworks
/// );
/// assert_eq!(
///     keys_refusal.member_identifier(),
///     EnvelopeIdentifier::ElgamalBls12_381Arkworks
/// );
/// assert!(null_text.contains(EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()));
/// assert!(null_text.contains(NonObjectJsonKind::Null.name()));
/// assert!(keys_text.contains(EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()));
/// assert!(keys_text.contains("[\"alpha\", \"zeta\"]"));
/// assert!(!keys_text.contains("SENTINEL_SECRET_VALUE"));
/// assert!(null_refusal.source().is_none());
/// assert!(keys_refusal.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElgamalBls12_381ArkworksConfigurationRefusal {
    /// Untrusted configuration document was a non-object JSON value rather than `{}`.
    NonObjectDocument {
        /// Fixed owning `envelope-port` member identifier ([`EnvelopeIdentifier::ElgamalBls12_381Arkworks`]).
        member: EnvelopeIdentifier,
        /// Closed non-object JSON value kind observed at the intake boundary.
        actual_kind: NonObjectJsonKind,
    },
    /// Untrusted JSON object carried one or more extra configuration keys on the zero-setting member.
    UnexpectedKeys {
        /// Fixed owning `envelope-port` member identifier ([`EnvelopeIdentifier::ElgamalBls12_381Arkworks`]).
        member: EnvelopeIdentifier,
        /// Non-empty canonically sorted set of unexpected key names with all key values discarded.
        unexpected_keys: BTreeSet<String>,
    },
}
