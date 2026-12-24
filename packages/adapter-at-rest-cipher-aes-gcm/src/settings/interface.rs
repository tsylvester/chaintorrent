//! Declared constants, closed-set identifiers, immutable admitted settings record, four-slot admission signature types, and secret-free configuration refusal surface for [`super`].

use std::collections::BTreeSet;

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclarationError, AtRestCipherOperation, AtRestCustodyPurpose, DeviceCustodyRole,
    MAX_AT_REST_PLAINTEXT_BYTES, MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
    MIN_AT_REST_PLAINTEXT_BYTES,
};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

/// Pre-parse byte ceiling (`4_096`) guarding raw untrusted JSON configuration documents ahead of JSON parsing (`CR-07`).
pub const MAX_AES_256_GCM_SETTINGS_DOCUMENT_BYTES: usize = 4_096;

/// Top-level JSON object key-count ceiling (`7`, equal to `Aes256GcmAtRestSettingsField::ALL.len()`) refusing oversized objects before entry iteration.
pub const MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS: usize = 7;

/// Byte-length ceiling (`64`) on any JSON key or boundary identifier string before spelling scan or error capture.
pub const MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES: usize = 64;

/// Inclusive minimum per-call operational deadline in milliseconds (`10` ms).
pub const MIN_AES_256_GCM_CALL_DEADLINE_MILLIS: u64 = 10;

/// Shipped default per-call operational deadline in milliseconds (`5_000` ms), adjusted from setting-named instrumentation events (`CR-07`).
pub const DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS: u64 = 5_000;

/// Inclusive maximum per-call operational deadline in milliseconds (`60_000` ms).
pub const MAX_AES_256_GCM_CALL_DEADLINE_MILLIS: u64 = 60_000;

/// Inclusive minimum in-memory adapter-managed erasable key slots (`1`) whenever any `HolderManagedSlot` purpose is admitted.
pub const MIN_AES_256_GCM_MANAGED_KEY_SLOTS: usize = 1;

/// Shipped default in-memory adapter-managed erasable key slots (`256`) whenever any `HolderManagedSlot` purpose is admitted (`CR-07`).
pub const DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS: usize = 256;

/// Inclusive maximum in-memory adapter-managed erasable key slots (`65_536`) whenever any `HolderManagedSlot` purpose is admitted.
pub const MAX_AES_256_GCM_MANAGED_KEY_SLOTS: usize = 65_536;

/// Shipped default maximum plaintext byte ceiling (`8_388_608`, equal to [`MAX_AT_REST_PLAINTEXT_BYTES`]).
pub const DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES: usize = MAX_AT_REST_PLAINTEXT_BYTES;

const _: () = assert!(
    MIN_AES_256_GCM_CALL_DEADLINE_MILLIS <= DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS
        && DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS <= MAX_AES_256_GCM_CALL_DEADLINE_MILLIS
);
const _: () = assert!(
    MIN_AES_256_GCM_MANAGED_KEY_SLOTS <= DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS
        && DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS <= MAX_AES_256_GCM_MANAGED_KEY_SLOTS
);
const _: () = assert!(
    MIN_AT_REST_PLAINTEXT_BYTES <= MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES
        && MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES <= DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES
);

/// Closed additive settings-document schema-version identifier (`"v1"`, version `1`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-OVERSIZED-TEXT, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// // Contract: Aes256GcmAtRestSettingsSchemaVersion maps V1 to "v1" and 1_u32, round-trips through try_from_name/try_from_version_number and TryFrom, and refuses oversized or unknown inputs.
/// // Arrange: canonical V1 spelling/number, an oversized 65-byte string, an unknown spelling "v2", and unsupported version 2_u32.
/// // Act: call name, version_number, try_from_name, try_from_version_number, and TryFrom conversions.
/// // Assert: V1 round-trips identically while oversized, unknown-name, and unsupported-number inputs return exact typed refusals.
/// use adapter_at_rest_cipher_aes_gcm::settings::{
///     Aes256GcmAtRestSettingsError, Aes256GcmAtRestSettingsSchemaVersion,
///     MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
/// };
///
/// // Arrange
/// let oversized = "v".repeat(MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES + 1);
///
/// // Act
/// let spelling = Aes256GcmAtRestSettingsSchemaVersion::V1.name();
/// let number = Aes256GcmAtRestSettingsSchemaVersion::V1.version_number();
/// let by_name = Aes256GcmAtRestSettingsSchemaVersion::try_from_name(spelling)?;
/// let by_trait_name = Aes256GcmAtRestSettingsSchemaVersion::try_from(spelling)?;
/// let by_number = Aes256GcmAtRestSettingsSchemaVersion::try_from_version_number(number)?;
/// let by_trait_number = Aes256GcmAtRestSettingsSchemaVersion::try_from(number)?;
/// let err_oversized = Aes256GcmAtRestSettingsSchemaVersion::try_from_name(&oversized);
/// let err_unknown = Aes256GcmAtRestSettingsSchemaVersion::try_from_name("v2");
/// let err_number = Aes256GcmAtRestSettingsSchemaVersion::try_from_version_number(2_u32);
///
/// // Assert
/// assert_eq!(spelling, "v1");
/// assert_eq!(number, 1_u32);
/// assert_eq!(by_name, Aes256GcmAtRestSettingsSchemaVersion::V1);
/// assert_eq!(by_trait_name, Aes256GcmAtRestSettingsSchemaVersion::V1);
/// assert_eq!(by_number, Aes256GcmAtRestSettingsSchemaVersion::V1);
/// assert_eq!(by_trait_number, Aes256GcmAtRestSettingsSchemaVersion::V1);
/// assert_eq!(
///     err_oversized,
///     Err(Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum {
///         field: None,
///         actual_bytes: 65,
///         max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
///     })
/// );
/// assert_eq!(
///     err_unknown,
///     Err(Aes256GcmAtRestSettingsError::UnknownSchemaVersionName {
///         unrecognized_name: String::from("v2"),
///     })
/// );
/// assert_eq!(
///     err_number,
///     Err(Aes256GcmAtRestSettingsError::UnsupportedSchemaVersionNumber {
///         version_number: 2_u32,
///     })
/// );
/// Ok::<(), Aes256GcmAtRestSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Aes256GcmAtRestSettingsSchemaVersion {
    /// Initial schema version (`"v1"`, `1_u32`).
    V1,
}

/// Two-arm boundary admission return type for [`Aes256GcmAtRestSettingsSchemaVersion`].
pub type Aes256GcmSettingsSchemaVersionAdmissionReturn =
    Result<Aes256GcmAtRestSettingsSchemaVersion, Aes256GcmAtRestSettingsError>;

/// Closed JSON configuration-field identifier typing every admitted key in refusals and setting-named instrumentation events.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// // Contract: Aes256GcmAtRestSettingsField::ALL lists all seven fields in strictly ascending Ord order with distinct spellings round-tripping through try_from_name and failing closed on unknown names.
/// // Arrange: Aes256GcmAtRestSettingsField::ALL and an unrecognized field spelling "timeout_ms".
/// // Act: round-trip every variant through name()/try_from_name(), collect reversed ALL into BTreeSet, and reject "timeout_ms".
/// // Assert: every variant round-trips, BTreeSet reproduces ALL, and "timeout_ms" returns UnknownFieldName.
/// use std::collections::BTreeSet;
/// use adapter_at_rest_cipher_aes_gcm::settings::{
///     Aes256GcmAtRestSettingsError, Aes256GcmAtRestSettingsField,
/// };
///
/// // Arrange
/// let all = Aes256GcmAtRestSettingsField::ALL;
///
/// // Act
/// let round_tripped: Result<Vec<_>, _> = all
///     .iter()
///     .map(|field| Aes256GcmAtRestSettingsField::try_from_name(field.name()))
///     .collect();
/// let ordered: Vec<_> = all.iter().rev().copied().collect::<BTreeSet<_>>().into_iter().collect();
/// let rejected = Aes256GcmAtRestSettingsField::try_from_name("timeout_ms");
///
/// // Assert
/// assert_eq!(round_tripped?, all.to_vec());
/// assert_eq!(ordered, all.to_vec());
/// assert_eq!(
///     rejected,
///     Err(Aes256GcmAtRestSettingsError::UnknownFieldName {
///         unrecognized_name: String::from("timeout_ms"),
///     })
/// );
/// Ok::<(), Aes256GcmAtRestSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Aes256GcmAtRestSettingsField {
    /// Required schema-version key (`"schema_version"`).
    SchemaVersion,
    /// Required custody-purpose array key (`"allowed_purposes"`).
    AllowedPurposes,
    /// Optional device-role array key (`"allowed_device_roles"`).
    AllowedDeviceRoles,
    /// Optional cipher-operation array key (`"allowed_operations"`).
    AllowedOperations,
    /// Optional operational call-deadline key in milliseconds (`"call_deadline_millis"`).
    CallDeadlineMillis,
    /// Optional maximum plaintext byte-ceiling key (`"max_plaintext_bytes"`).
    MaxPlaintextBytes,
    /// Optional maximum managed key-slot count key (`"max_managed_key_slots"`).
    MaxManagedKeySlots,
}

/// Two-arm boundary admission return type for [`Aes256GcmAtRestSettingsField`].
pub type Aes256GcmSettingsFieldAdmissionReturn =
    Result<Aes256GcmAtRestSettingsField, Aes256GcmAtRestSettingsError>;

/// Closed expected JSON value-kind identifier typing wrong-type configuration refusals.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// // Contract: Aes256GcmAtRestSettingsJsonType round-trips all four canonical JSON value-kind spellings and refuses unrecognized spellings.
/// // Arrange: Aes256GcmAtRestSettingsJsonType::ALL and an unrecognized spelling "boolean".
/// // Act: round-trip each variant through name()/TryFrom<&str> and attempt admission of "boolean".
/// // Assert: all four variants round-trip and "boolean" returns UnknownJsonTypeName.
/// use adapter_at_rest_cipher_aes_gcm::settings::{
///     Aes256GcmAtRestSettingsError, Aes256GcmAtRestSettingsJsonType,
/// };
///
/// // Arrange
/// let all = Aes256GcmAtRestSettingsJsonType::ALL;
///
/// // Act
/// let round_tripped: Result<Vec<_>, _> = all
///     .iter()
///     .map(|kind| Aes256GcmAtRestSettingsJsonType::try_from(kind.name()))
///     .collect();
/// let rejected = Aes256GcmAtRestSettingsJsonType::try_from_name("boolean");
///
/// // Assert
/// assert_eq!(round_tripped?, all.to_vec());
/// assert_eq!(
///     rejected,
///     Err(Aes256GcmAtRestSettingsError::UnknownJsonTypeName {
///         unrecognized_name: String::from("boolean"),
///     })
/// );
/// Ok::<(), Aes256GcmAtRestSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Aes256GcmAtRestSettingsJsonType {
    /// Top-level JSON object (`"object"`).
    Object,
    /// JSON UTF-8 string (`"string"`).
    String,
    /// JSON array of UTF-8 strings (`"string_array"`).
    StringArray,
    /// Non-negative integer fitting in `u64` (`"unsigned_integer"`).
    UnsignedInteger,
}

/// Two-arm boundary admission return type for [`Aes256GcmAtRestSettingsJsonType`].
pub type Aes256GcmSettingsJsonTypeAdmissionReturn =
    Result<Aes256GcmAtRestSettingsJsonType, Aes256GcmAtRestSettingsError>;

/// Immutable, holder-scoped, validated operational settings for `AtRestCipherIdentifier::Aes256Gcm` (`CR-07`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, IW-05@v2, BRANCH-SETTINGS-ACCESSOR-PROJECTIONS, BRANCH-SETTINGS-ADMITS-CONTEXT-FORM, BRANCH-ADMIT-SUCCESS-WITH-EXPLICIT-OR-DEFAULT-SETTINGS
/// // Contract: admitting a PairwiseReaderSync-only document constructs Aes256GcmAtRestSettings with 0 managed key slots, default deadline/plaintext ceiling, all operations admitted, and only PairwiseReaderSync context forms admitted.
/// // Arrange: fieldless deps and params plus a minimal PairwiseReaderSync JSON document scoped to Reader.
/// // Act: invoke admit_aes_256_gcm_at_rest_settings and query every accessor and context-form projection.
/// // Assert: member identifier is Aes256Gcm, deadline is 5s, managed key slots is 0, has_holder_managed_slot_purpose is false, and admitted_context_forms contains only the four pairwise Reader forms.
/// use std::time::Duration;
/// use adapter_at_rest_cipher_aes_gcm::settings::{
///     AdmitAes256GcmAtRestSettingsDeps, AdmitAes256GcmAtRestSettingsParams,
///     Aes256GcmAtRestSettingsError, Aes256GcmAtRestSettingsSchemaVersion,
///     DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS, DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES,
///     admit_aes_256_gcm_at_rest_settings,
/// };
/// use at_rest_cipher_port::declaration::{
///     AtRestCipherIdentifier, AtRestCipherOperation, AtRestContextFormDescriptor,
///     AtRestCustodyPurpose, DeviceCustodyRole,
/// };
///
/// // Arrange
/// let deps = AdmitAes256GcmAtRestSettingsDeps {};
/// let params = AdmitAes256GcmAtRestSettingsParams {};
/// let document = serde_json::json!({
///     "schema_version": "v1",
///     "allowed_purposes": ["pairwise_reader_sync"],
///     "allowed_device_roles": ["reader"]
/// });
///
/// // Act
/// let settings = admit_aes_256_gcm_at_rest_settings(&deps, params, document)?.settings;
/// let admitted_forms = settings.admitted_context_forms();
///
/// // Assert
/// assert_eq!(settings.member_identifier(), AtRestCipherIdentifier::Aes256Gcm);
/// assert_eq!(settings.schema_version(), Aes256GcmAtRestSettingsSchemaVersion::V1);
/// assert_eq!(settings.call_deadline_millis(), DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS);
/// assert_eq!(settings.call_deadline(), Duration::from_millis(DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS));
/// assert_eq!(settings.max_plaintext_bytes(), DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES);
/// assert_eq!(settings.max_managed_key_slots(), 0);
/// assert!(!settings.has_holder_managed_slot_purpose());
/// assert!(settings.admits_operation(AtRestCipherOperation::Seal));
/// assert!(settings.allowed_purposes().contains(&AtRestCustodyPurpose::PairwiseReaderSync));
/// assert!(settings.allowed_device_roles().contains(&DeviceCustodyRole::Reader));
/// assert!(settings.admits_context_form(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm));
/// assert!(!settings.admits_context_form(AtRestContextFormDescriptor::HolderKeyringRootEvm));
/// assert_eq!(admitted_forms.len(), 4);
/// Ok::<(), Aes256GcmAtRestSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Aes256GcmAtRestSettings {
    pub(super) schema_version: Aes256GcmAtRestSettingsSchemaVersion,
    pub(super) allowed_purposes: BTreeSet<AtRestCustodyPurpose>,
    pub(super) allowed_device_roles: BTreeSet<DeviceCustodyRole>,
    pub(super) allowed_operations: BTreeSet<AtRestCipherOperation>,
    pub(super) call_deadline_millis: u64,
    pub(super) max_plaintext_bytes: usize,
    pub(super) max_managed_key_slots: usize,
}

/// Fieldless collaborator slot for [`super::admit_aes_256_gcm_at_rest_settings`], carrying zero unused handles and zero production `Default` impl.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitAes256GcmAtRestSettingsDeps {}

/// Fieldless trusted caller parameter slot for [`super::admit_aes_256_gcm_at_rest_settings`], carrying zero production `Default` impl.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitAes256GcmAtRestSettingsParams {}

/// Strong-typed configuration payload narrowed on entry from untrusted [`serde_json::Value`] ahead of semantic holder-scope and operational-bound checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitAes256GcmAtRestSettingsPayload {
    /// Admitted settings-document schema version.
    pub schema_version: Aes256GcmAtRestSettingsSchemaVersion,
    /// Admitted custody-purpose set narrowed from `"allowed_purposes"`.
    pub allowed_purposes: BTreeSet<AtRestCustodyPurpose>,
    /// Optional admitted device-role set narrowed from `"allowed_device_roles"`.
    pub allowed_device_roles: Option<BTreeSet<DeviceCustodyRole>>,
    /// Optional admitted operation set narrowed from `"allowed_operations"`.
    pub allowed_operations: Option<BTreeSet<AtRestCipherOperation>>,
    /// Optional explicit per-call operational deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional explicit maximum plaintext byte ceiling.
    pub max_plaintext_bytes: Option<u64>,
    /// Optional explicit maximum adapter-managed erasable key-slot count.
    pub max_managed_key_slots: Option<u64>,
}

/// Success return record for [`super::admit_aes_256_gcm_at_rest_settings`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitAes256GcmAtRestSettingsSuccessReturn {
    /// Immutable validated holder-scoped settings record.
    pub settings: Aes256GcmAtRestSettings,
}

/// Error return alias for [`super::admit_aes_256_gcm_at_rest_settings`].
pub type AdmitAes256GcmAtRestSettingsErrorReturn = Aes256GcmAtRestSettingsError;

/// Two-arm return type for [`super::admit_aes_256_gcm_at_rest_settings`].
pub type AdmitAes256GcmAtRestSettingsReturn =
    Result<AdmitAes256GcmAtRestSettingsSuccessReturn, AdmitAes256GcmAtRestSettingsErrorReturn>;

/// Standalone four-slot function signature for [`super::admit_aes_256_gcm_at_rest_settings`].
pub type AdmitAes256GcmAtRestSettingsFn = fn(
    &AdmitAes256GcmAtRestSettingsDeps,
    AdmitAes256GcmAtRestSettingsParams,
    serde_json::Value,
) -> AdmitAes256GcmAtRestSettingsReturn;

/// Uniquely owned secret-free pre-fold configuration refusal for `adapter-at-rest-cipher-aes-gcm` settings admission (`CR-07`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, IW-05@v2, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE, BRANCH-ADMIT-REFUSE-INVALID-SCHEMA-OR-IDENTIFIER@v2
/// // Contract: DeclarationIdentifierRefusal formats closed field diagnostics and exposes the carried AtRestCipherDeclarationError unchanged via Error::source, while local refusals return None from source().
/// // Arrange: a document with an unrecognized purpose spelling "unknown_purpose" and a non-object document.
/// // Act: admit both documents, format both refusals via Display, and inspect std::error::Error::source.
/// // Assert: DeclarationIdentifierRefusal downcasts its source to AtRestCipherDeclarationError::UnknownIdentifierName and RootNotJsonObject returns None from source().
/// use std::error::Error;
/// use adapter_at_rest_cipher_aes_gcm::settings::{
///     AdmitAes256GcmAtRestSettingsDeps, AdmitAes256GcmAtRestSettingsParams,
///     Aes256GcmAtRestSettingsError, Aes256GcmAtRestSettingsField,
///     admit_aes_256_gcm_at_rest_settings,
/// };
/// use at_rest_cipher_port::declaration::{AtRestCipherDeclarationError, AtRestCipherDomain};
///
/// // Arrange
/// let deps = AdmitAes256GcmAtRestSettingsDeps {};
/// let params = AdmitAes256GcmAtRestSettingsParams {};
/// let bad_purpose = serde_json::json!({
///     "schema_version": "v1",
///     "allowed_purposes": ["unknown_purpose"]
/// });
///
/// // Act
/// let decl_err = admit_aes_256_gcm_at_rest_settings(&deps, params, bad_purpose)
///     .err()
///     .expect("unknown purpose spelling is refused");
/// let root_err = admit_aes_256_gcm_at_rest_settings(&deps, params, serde_json::Value::Null)
///     .err()
///     .expect("null root is refused");
/// let decl_text = decl_err.to_string();
/// let root_text = root_err.to_string();
/// let recovered = decl_err
///     .source()
///     .and_then(|src| src.downcast_ref::<AtRestCipherDeclarationError>());
///
/// // Assert
/// assert_eq!(
///     decl_err,
///     Aes256GcmAtRestSettingsError::DeclarationIdentifierRefusal {
///         field: Aes256GcmAtRestSettingsField::AllowedPurposes,
///         source: AtRestCipherDeclarationError::UnknownIdentifierName {
///             domain: AtRestCipherDomain::CustodyPurpose,
///             unrecognized_name: String::from("unknown_purpose"),
///         },
///     }
/// );
/// assert!(decl_text.contains("allowed_purposes"));
/// assert!(!root_text.is_empty());
/// assert_eq!(
///     recovered,
///     Some(&AtRestCipherDeclarationError::UnknownIdentifierName {
///         domain: AtRestCipherDomain::CustodyPurpose,
///         unrecognized_name: String::from("unknown_purpose"),
///     })
/// );
/// assert!(root_err.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Aes256GcmAtRestSettingsError {
    /// Boundary text matched no [`Aes256GcmAtRestSettingsSchemaVersion`] spelling.
    UnknownSchemaVersionName {
        /// Unrecognized schema-version spelling within the text-length cap.
        unrecognized_name: String,
    },
    /// Boundary numeric version matched no [`Aes256GcmAtRestSettingsSchemaVersion`] variant.
    UnsupportedSchemaVersionNumber {
        /// Unsupported numeric schema version.
        version_number: u32,
    },
    /// Boundary text matched no [`Aes256GcmAtRestSettingsField`] spelling.
    UnknownFieldName {
        /// Unrecognized field spelling within the text-length cap.
        unrecognized_name: String,
    },
    /// Boundary text matched no [`Aes256GcmAtRestSettingsJsonType`] spelling.
    UnknownJsonTypeName {
        /// Unrecognized JSON-type spelling within the text-length cap.
        unrecognized_name: String,
    },
    /// Top-level untrusted JSON document was not a JSON object.
    RootNotJsonObject,
    /// Top-level JSON object carried more keys than [`MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS`].
    TooManySettingKeys {
        /// Actual top-level key count observed.
        actual_keys: usize,
        /// Inclusive maximum top-level key count permitted.
        max_keys: usize,
    },
    /// A JSON key or boundary identifier string exceeded [`MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES`].
    IdentifierTextExceedsMaximum {
        /// Governing field when inspecting a field value, or `None` for top-level keys or direct identifier admission.
        field: Option<Aes256GcmAtRestSettingsField>,
        /// Actual byte length observed.
        actual_bytes: usize,
        /// Inclusive maximum byte length permitted.
        max_bytes: usize,
    },
    /// Top-level JSON object contained a key matching no [`Aes256GcmAtRestSettingsField`] spelling.
    UnknownSettingKey {
        /// Unrecognized top-level key within the text-length cap.
        unrecognized_key: String,
    },
    /// A required top-level settings field was absent from the JSON object.
    MissingRequiredField {
        /// Missing required field identifier.
        field: Aes256GcmAtRestSettingsField,
    },
    /// A present JSON field had a value kind disagreeing with its expected [`Aes256GcmAtRestSettingsJsonType`].
    WrongFieldType {
        /// Field carrying the mismatched value kind.
        field: Aes256GcmAtRestSettingsField,
        /// Expected closed JSON value kind.
        expected_type: Aes256GcmAtRestSettingsJsonType,
    },
    /// A string-array field exceeded the closed-set cardinality of its target identifier type.
    ArrayLengthExceedsMaximum {
        /// Array field exceeding its closed-set cardinality.
        field: Aes256GcmAtRestSettingsField,
        /// Actual array element count observed.
        actual_len: usize,
        /// Inclusive maximum element count permitted.
        max_len: usize,
    },
    /// `"allowed_purposes"` repeated a closed [`AtRestCustodyPurpose`] member.
    DuplicatePurpose {
        /// Duplicated custody purpose.
        purpose: AtRestCustodyPurpose,
    },
    /// `"allowed_device_roles"` repeated a closed [`DeviceCustodyRole`] member.
    DuplicateDeviceRole {
        /// Duplicated device custody role.
        role: DeviceCustodyRole,
    },
    /// `"allowed_operations"` repeated a closed [`AtRestCipherOperation`] member.
    DuplicateOperation {
        /// Duplicated cipher operation.
        operation: AtRestCipherOperation,
    },
    /// Upstream `at_rest_cipher_port::declaration` identifier admission rejected a spelling, carried unchanged.
    DeclarationIdentifierRefusal {
        /// Field whose element failed upstream declaration identifier admission.
        field: Aes256GcmAtRestSettingsField,
        /// Underlying [`AtRestCipherDeclarationError`] surfaced unchanged via `Error::source`.
        source: AtRestCipherDeclarationError,
    },
    /// `"allowed_purposes"` was empty.
    EmptyAllowedPurposes,
    /// Explicitly supplied `"allowed_operations"` was empty.
    EmptyAllowedOperations,
    /// An admitted purpose lacked a required [`DeviceCustodyRole`] in `"allowed_device_roles"` (`IW-05`).
    MissingDeviceRoleForPurpose {
        /// Admitted purpose missing its required device role.
        purpose: AtRestCustodyPurpose,
    },
    /// An admitted [`DeviceCustodyRole`] was unused by every admitted purpose (`IW-05`).
    UnusedDeviceRoleForPurposes {
        /// Unused ambient device role.
        role: DeviceCustodyRole,
    },
    /// Supplied `"call_deadline_millis"` lay outside `MIN_AES_256_GCM_CALL_DEADLINE_MILLIS..=MAX_AES_256_GCM_CALL_DEADLINE_MILLIS`.
    CallDeadlineOutOfBounds {
        /// Supplied deadline in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum deadline in milliseconds.
        min_millis: u64,
        /// Inclusive maximum deadline in milliseconds.
        max_millis: u64,
    },
    /// Supplied `"max_plaintext_bytes"` lay outside the purpose-scoped `effective_min..=MAX_AT_REST_PLAINTEXT_BYTES` bounds.
    MaxPlaintextBytesOutOfBounds {
        /// Supplied plaintext byte ceiling.
        actual_bytes: u64,
        /// Inclusive minimum plaintext byte ceiling for the admitted purpose scope.
        min_bytes: usize,
        /// Inclusive maximum plaintext byte ceiling.
        max_bytes: usize,
    },
    /// Supplied `"max_managed_key_slots"` lay outside `MIN_AES_256_GCM_MANAGED_KEY_SLOTS..=MAX_AES_256_GCM_MANAGED_KEY_SLOTS` for a `HolderManagedSlot` scope.
    ManagedKeySlotsOutOfBounds {
        /// Supplied managed key-slot capacity.
        actual_slots: u64,
        /// Inclusive minimum managed key-slot count.
        min_slots: usize,
        /// Inclusive maximum managed key-slot count.
        max_slots: usize,
    },
    /// Non-zero `"max_managed_key_slots"` was configured for a `PairwiseReaderSync`-only scope (`CR-07`, `IW-05`).
    ManagedKeySlotsForbiddenForPairwiseOnlyScope {
        /// Non-zero slot count supplied for a pairwise-only scope.
        configured_slots: u64,
    },
}

/// Named `proptest` strategy alias emitting valid holder-scoped `AES-256-GCM` settings JSON documents.
#[cfg(any(test, feature = "test-support"))]
pub type Aes256GcmSettingsDocumentStrategy = BoxedStrategy<serde_json::Value>;

/// Named `proptest` strategy alias emitting malformed `AES-256-GCM` settings JSON documents across every refusal class.
#[cfg(any(test, feature = "test-support"))]
pub type Aes256GcmMalformedSettingsStrategy = BoxedStrategy<serde_json::Value>;

/// Persisted reduced regression fixture replayed ahead of seeded property generation (`CR-07`, `IW-05`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Aes256GcmSettingsRegressionCase {
    /// Stable descriptive identifier for the persisted regression fixture.
    pub case_name: &'static str,
    /// Reduced raw UTF-8 JSON document replayed by unit tests and fuzz targets.
    pub raw_json: &'static str,
}

pub(super) type DeclarationNameParseFn<T> = fn(&str) -> Result<T, AtRestCipherDeclarationError>;

pub(super) type DuplicateMemberErrorFn<T> = fn(T) -> Aes256GcmAtRestSettingsError;

pub(super) type NarrowedClosedSetReturn<T> = Result<BTreeSet<T>, Aes256GcmAtRestSettingsError>;

pub(super) type NarrowedOptionalU64Return = Result<Option<u64>, Aes256GcmAtRestSettingsError>;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ValidPurposeRoleScope {
    pub(super) allowed_purposes: BTreeSet<AtRestCustodyPurpose>,
    pub(super) allowed_device_roles: Option<BTreeSet<DeviceCustodyRole>>,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct OptionalOperationSet {
    pub(super) allowed_operations: Option<BTreeSet<AtRestCipherOperation>>,
}
