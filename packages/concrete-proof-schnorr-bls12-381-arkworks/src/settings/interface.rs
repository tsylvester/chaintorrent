//! Public standalone zero-setting admission signature types, narrowed payload witness, admitted settings value, closed non-object JSON kind identifier, and pre-fold configuration refusal for [`super`].

use std::collections::BTreeSet;

use proof_port::declaration::DeliveryProofIdentifier;

/// Fieldless dependency struct for [`super::admit_schnorr_bls12_381_arkworks_settings`], retaining the four-slot standalone signature while holding zero collaborator handles because pure in-process zero-setting admission performs no I/O or inner family calls (`CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSchnorrBls12_381ArkworksSettingsDeps {}

/// Fieldless parameter struct for [`super::admit_schnorr_bls12_381_arkworks_settings`], fixing member identity to [`DeliveryProofIdentifier::SchnorrBls12_381Arkworks`] with zero operational knobs (`CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSchnorrBls12_381ArkworksSettingsParams {}

/// Narrowed witness proving an untrusted [`serde_json::Value`] configuration document is strictly an empty JSON object (`{}`) with zero keys, constructed exclusively via [`SchnorrBls12_381ArkworksSettingsPayload::try_new`] (`CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT, BRANCH-SETTINGS-REFUSE-NON-OBJECT-JSON, BRANCH-SETTINGS-REFUSE-EXTRA-KEYS
/// // Contract: SchnorrBls12_381ArkworksSettingsPayload::try_new admits an empty JSON object {}, refuses non-object JSON values, and refuses any extra key while dropping its value.
/// // Arrange: an empty JSON object, a JSON boolean literal, and a JSON object carrying an unexpected key with a sentinel value.
/// // Act: narrow all three untrusted serde_json::Value documents via SchnorrBls12_381ArkworksSettingsPayload::try_new and project the admitted payload through SchnorrBls12_381ArkworksSettings::from_payload.
/// // Assert: empty object constructs settings bound to DeliveryProofIdentifier::SchnorrBls12_381Arkworks, boolean returns ExpectedJsonObject(Bool), and extra key returns UnexpectedKeys({"curve"}).
/// use std::collections::BTreeSet;
///
/// use concrete_proof_schnorr_bls12_381_arkworks::settings::{
///     NonObjectJsonKind, SchnorrBls12_381ArkworksSettings, SchnorrBls12_381ArkworksSettingsError,
///     SchnorrBls12_381ArkworksSettingsPayload,
/// };
/// use proof_port::declaration::DeliveryProofIdentifier;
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
/// let admitted = SchnorrBls12_381ArkworksSettingsPayload::try_new(empty_object)?;
/// let settings = SchnorrBls12_381ArkworksSettings::from_payload(admitted);
/// let non_object = SchnorrBls12_381ArkworksSettingsPayload::try_new(bool_doc);
/// let extra_keys = SchnorrBls12_381ArkworksSettingsPayload::try_new(extra_doc);
///
/// // Assert
/// assert_eq!(
///     settings.member_identifier(),
///     DeliveryProofIdentifier::SchnorrBls12_381Arkworks
/// );
/// assert_eq!(
///     non_object,
///     Err(SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject {
///         member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
///         actual_kind: NonObjectJsonKind::Bool,
///     })
/// );
/// assert_eq!(
///     extra_keys,
///     Err(SchnorrBls12_381ArkworksSettingsError::UnexpectedKeys {
///         member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
///         unexpected_keys: BTreeSet::from([String::from("curve")]),
///     })
/// );
/// # Ok::<(), SchnorrBls12_381ArkworksSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchnorrBls12_381ArkworksSettingsPayload {
    pub(super) admitted_empty_object: (),
}

/// Two-arm boundary admission return type for [`SchnorrBls12_381ArkworksSettingsPayload::try_new`].
pub type SchnorrBls12_381ArkworksSettingsPayloadReturn =
    Result<SchnorrBls12_381ArkworksSettingsPayload, SchnorrBls12_381ArkworksSettingsError>;

/// Admitted zero-setting configuration value constructed exclusively from a proven [`SchnorrBls12_381ArkworksSettingsPayload`] via [`SchnorrBls12_381ArkworksSettings::from_payload`] and fixed to [`DeliveryProofIdentifier::SchnorrBls12_381Arkworks`] (`CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT, BRANCH-SETTINGS-MEMBER-IDENTIFIER
/// // Contract: admit_schnorr_bls12_381_arkworks_settings admits an empty JSON object into SchnorrBls12_381ArkworksSettings whose member_identifier() equals DeliveryProofIdentifier::SchnorrBls12_381Arkworks.
/// // Arrange: fieldless deps and params plus an empty JSON object {}.
/// // Act: invoke admit_schnorr_bls12_381_arkworks_settings via AdmitSchnorrBls12_381ArkworksSettingsFn and query member_identifier().
/// // Assert: returns Ok carrying settings whose member_identifier() equals DeliveryProofIdentifier::SchnorrBls12_381Arkworks.
/// use concrete_proof_schnorr_bls12_381_arkworks::settings::{
///     AdmitSchnorrBls12_381ArkworksSettingsDeps, AdmitSchnorrBls12_381ArkworksSettingsFn,
///     AdmitSchnorrBls12_381ArkworksSettingsParams, SchnorrBls12_381ArkworksSettingsError,
///     admit_schnorr_bls12_381_arkworks_settings,
/// };
/// use proof_port::declaration::DeliveryProofIdentifier;
///
/// // Arrange
/// let admit: AdmitSchnorrBls12_381ArkworksSettingsFn = admit_schnorr_bls12_381_arkworks_settings;
/// let deps = AdmitSchnorrBls12_381ArkworksSettingsDeps {};
/// let params = AdmitSchnorrBls12_381ArkworksSettingsParams {};
/// let document = serde_json::Value::Object(serde_json::Map::new());
///
/// // Act
/// let settings = admit(&deps, params, document)?;
///
/// // Assert
/// assert_eq!(
///     settings.member_identifier(),
///     DeliveryProofIdentifier::SchnorrBls12_381Arkworks
/// );
/// # Ok::<(), SchnorrBls12_381ArkworksSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchnorrBls12_381ArkworksSettings {
    pub(super) payload: SchnorrBls12_381ArkworksSettingsPayload,
}

/// Two-arm return type for [`super::admit_schnorr_bls12_381_arkworks_settings`].
pub type AdmitSchnorrBls12_381ArkworksSettingsReturn =
    Result<SchnorrBls12_381ArkworksSettings, SchnorrBls12_381ArkworksSettingsError>;

/// Four-slot standalone validating function signature for [`super::admit_schnorr_bls12_381_arkworks_settings`].
pub type AdmitSchnorrBls12_381ArkworksSettingsFn =
    fn(
        &AdmitSchnorrBls12_381ArkworksSettingsDeps,
        AdmitSchnorrBls12_381ArkworksSettingsParams,
        serde_json::Value,
    ) -> AdmitSchnorrBls12_381ArkworksSettingsReturn;

/// Closed non-object JSON value kind identifier excluding JSON objects so [`SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject`] cannot represent an object (`CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, BRANCH-NON-OBJECT-JSON-KIND-SPELLING-AND-ORDER
/// // Contract: NonObjectJsonKind::ALL enumerates all five non-object JSON kinds in strictly ascending Ord order and maps each variant to its distinct lowercase spelling.
/// // Arrange: NonObjectJsonKind::ALL and a BTreeSet populated in reverse order.
/// // Act: map NonObjectJsonKind::name across ALL and collect reversed ALL into a BTreeSet.
/// // Assert: spellings equal ["null", "bool", "number", "string", "array"], ALL is strictly ascending, and BTreeSet iteration order matches ALL.
/// use std::collections::BTreeSet;
///
/// use concrete_proof_schnorr_bls12_381_arkworks::settings::NonObjectJsonKind;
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
/// assert_eq!(spellings, ["null", "bool", "number", "string", "array"]);
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(ordered, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NonObjectJsonKind {
    /// JSON `null` literal (`"null"`).
    Null,
    /// JSON boolean literal (`"bool"`).
    Bool,
    /// JSON numeric literal (`"number"`).
    Number,
    /// JSON string literal (`"string"`).
    String,
    /// JSON array container (`"array"`).
    Array,
}

/// Uniquely owned, secret-free, thread-safe pre-fold configuration refusal for `concrete-proof-schnorr-bls12-381-arkworks` zero-setting admission (`CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, BRANCH-SETTINGS-REFUSE-NON-OBJECT-JSON, BRANCH-SETTINGS-REFUSE-EXTRA-KEYS, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE
/// // Contract: admit_schnorr_bls12_381_arkworks_settings refuses JSON null without coercion and refuses extra keys with secret-free Display naming "schnorr_bls12_381_arkworks" and sorted keys while Error::source() returns None.
/// // Arrange: JSON null and a JSON object containing two unexpected keys whose values hold a sentinel secret.
/// // Act: invoke admit_schnorr_bls12_381_arkworks_settings on both inputs, format Display text, and inspect Error::source().
/// // Assert: null returns ExpectedJsonObject(Null), extra keys return sorted UnexpectedKeys, Display includes "schnorr_bls12_381_arkworks" with "null" or sorted keys without sentinel values, and Error::source() is None.
/// use std::collections::BTreeSet;
/// use std::error::Error;
///
/// use concrete_proof_schnorr_bls12_381_arkworks::settings::{
///     AdmitSchnorrBls12_381ArkworksSettingsDeps, AdmitSchnorrBls12_381ArkworksSettingsParams,
///     NonObjectJsonKind, SchnorrBls12_381ArkworksSettingsError,
///     admit_schnorr_bls12_381_arkworks_settings,
/// };
/// use proof_port::declaration::DeliveryProofIdentifier;
///
/// // Arrange
/// let deps = AdmitSchnorrBls12_381ArkworksSettingsDeps {};
/// let params = AdmitSchnorrBls12_381ArkworksSettingsParams {};
/// let mut extra_map = serde_json::Map::new();
/// extra_map.insert(
///     String::from("zeta"),
///     serde_json::Value::String(String::from("SENTINEL_SECRET_VALUE")),
/// );
/// extra_map.insert(String::from("alpha"), serde_json::Value::Null);
///
/// // Act
/// let null_refusal = admit_schnorr_bls12_381_arkworks_settings(&deps, params, serde_json::Value::Null)
///     .expect_err("JSON null must fail closed");
/// let keys_refusal = admit_schnorr_bls12_381_arkworks_settings(
///     &deps,
///     params,
///     serde_json::Value::Object(extra_map),
/// )
/// .expect_err("extra keys must fail closed");
/// let null_text = null_refusal.to_string();
/// let keys_text = keys_refusal.to_string();
///
/// // Assert
/// assert_eq!(
///     null_refusal,
///     SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject {
///         member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
///         actual_kind: NonObjectJsonKind::Null,
///     }
/// );
/// assert_eq!(
///     keys_refusal,
///     SchnorrBls12_381ArkworksSettingsError::UnexpectedKeys {
///         member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
///         unexpected_keys: BTreeSet::from([String::from("alpha"), String::from("zeta")]),
///     }
/// );
/// assert!(null_text.contains(DeliveryProofIdentifier::SchnorrBls12_381Arkworks.name()));
/// assert!(null_text.contains(NonObjectJsonKind::Null.name()));
/// assert!(keys_text.contains(DeliveryProofIdentifier::SchnorrBls12_381Arkworks.name()));
/// assert!(keys_text.contains("[\"alpha\", \"zeta\"]"));
/// assert!(!keys_text.contains("SENTINEL_SECRET_VALUE"));
/// assert!(null_refusal.source().is_none());
/// assert!(keys_refusal.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchnorrBls12_381ArkworksSettingsError {
    /// Untrusted configuration document was a non-object JSON value rather than `{}`.
    ExpectedJsonObject {
        /// Fixed owning `proof-port` member identifier ([`DeliveryProofIdentifier::SchnorrBls12_381Arkworks`]).
        member_identifier: DeliveryProofIdentifier,
        /// Closed non-object JSON value kind observed at the intake boundary.
        actual_kind: NonObjectJsonKind,
    },
    /// Untrusted JSON object carried one or more extra configuration keys on the zero-setting member.
    UnexpectedKeys {
        /// Fixed owning `proof-port` member identifier ([`DeliveryProofIdentifier::SchnorrBls12_381Arkworks`]).
        member_identifier: DeliveryProofIdentifier,
        /// Non-empty sorted set of rejected key names with all associated JSON values discarded.
        unexpected_keys: BTreeSet<String>,
    },
}
