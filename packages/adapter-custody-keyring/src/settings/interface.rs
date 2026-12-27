//! Public constants, closed-set identifiers, validated settings record, admission signatures, and secret-free error types for [`super`].

use std::collections::BTreeSet;

use custody_port::declaration::{
    CustodyBlobVersion, CustodyDeclarationError, CustodyKdfProfile, CustodyUserPresenceMode,
    DeviceRole, MAX_CUSTODY_HELD_ENVELOPE_UPGRADE_SUITES, MultiDeviceCustodyMode,
    WrappingKeyProtectionKind,
};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

/// Shortest valid JSON object byte length (`"{}"`, `2` bytes) for settings document intake.
pub const MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES: usize = 2;

/// Default pre-parse maximum byte ceiling (`16_384`, `16 KiB`) for raw settings JSON byte slices.
pub const DEFAULT_MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES: usize = 16_384;

/// Hard upper byte ceiling (`65_536`, `64 KiB`) for [`AdmitKeyringCustodySettingsBytesParams::max_document_bytes`] (`XA-01`).
pub const MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES: usize = 65_536;

/// Inclusive minimum byte length for `keystore_service_namespace` (`1`).
pub const MIN_KEYSTORE_NAMESPACE_BYTES: usize = 1;

/// Inclusive maximum byte length for `keystore_service_namespace` (`128`).
pub const MAX_KEYSTORE_NAMESPACE_BYTES: usize = 128;

/// Default holder-scoped OS keystore service namespace (`"chaintorrent.custody.keyring"`).
pub const DEFAULT_KEYSTORE_SERVICE_NAMESPACE: &str = "chaintorrent.custody.keyring";

/// Inclusive minimum byte length for `blob_store_relative_subdir` (`1`).
pub const MIN_BLOB_STORE_SUBDIR_BYTES: usize = 1;

/// Inclusive maximum byte length for `blob_store_relative_subdir` (`128`).
pub const MAX_BLOB_STORE_SUBDIR_BYTES: usize = 128;

/// Default traversal-free relative subdirectory for custody blob files (`"custody/keyring"`).
pub const DEFAULT_BLOB_STORE_RELATIVE_SUBDIR: &str = "custody/keyring";

/// Inclusive minimum custody blob ceiling in bytes (`1_024`), strictly above [`custody_port::declaration::CUSTODY_BLOB_HEADER_WIRE_BYTES`].
pub const MIN_CUSTODY_BLOB_BYTES: usize = 1_024;

/// Default maximum custody blob size in bytes (`1_048_576`, `1 MiB`).
pub const DEFAULT_MAX_CUSTODY_BLOB_BYTES: usize = 1_048_576;

/// Hard maximum custody blob size in bytes (`4_194_304`, `4 MiB`), strictly below [`boundary_wrappers::secret_wrapper::MAX_SECRET_BYTE_LENGTH`].
pub const MAX_CUSTODY_BLOB_BYTES: usize = 4_194_304;

/// Inclusive minimum entitlement-envelope ceiling per holder (`1`).
pub const MIN_ENTITLEMENT_ENVELOPES_PER_HOLDER: usize = 1;

/// Default maximum persisted entitlement envelopes per holder (`1_024`).
pub const DEFAULT_MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER: usize = 1_024;

/// Hard maximum persisted entitlement envelopes per holder (`16_384`).
pub const MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER: usize = 16_384;

/// Inclusive minimum held-envelope suites verified during an in-place upgrade (`1`).
pub const MIN_UPGRADE_HELD_ENVELOPE_SUITES: usize = 1;

/// Default and hard maximum held-envelope suites verified during an in-place upgrade (`7`, matching [`MAX_CUSTODY_HELD_ENVELOPE_UPGRADE_SUITES`]).
pub const DEFAULT_MAX_UPGRADE_HELD_ENVELOPE_SUITES: usize =
    MAX_CUSTODY_HELD_ENVELOPE_UPGRADE_SUITES;

/// Inclusive minimum entitlement envelopes re-encrypted per upgrade run (`1`).
pub const MIN_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN: usize = 1;

/// Default maximum entitlement envelopes re-encrypted per upgrade run (`256`).
pub const DEFAULT_MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN: usize = 256;

/// Hard maximum entitlement envelopes re-encrypted per upgrade run (`4_096`).
pub const MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN: usize = 4_096;

/// Inclusive minimum recovery envelopes processed in a single `RecoverRootFromHolderSeed` call (`1`).
pub const MIN_RECOVERY_ENVELOPES_PER_CALL: usize = 1;

/// Default maximum recovery envelopes processed in a single `RecoverRootFromHolderSeed` call (`256`).
pub const DEFAULT_MAX_RECOVERY_ENVELOPES_PER_CALL: usize = 256;

/// Hard maximum recovery envelopes processed in a single `RecoverRootFromHolderSeed` call (`256`).
pub const MAX_RECOVERY_ENVELOPES_PER_CALL: usize = 256;

/// Pre-parse array-length ceiling capping untrusted JSON string arrays before identifier admission (`16`).
pub const MAX_ALLOWED_IDENTIFIER_SET_ENTRIES: usize = 16;

/// Inclusive minimum inner process-boundary call deadline in milliseconds (`100`).
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 100;

/// Inclusive maximum inner process-boundary call deadline in milliseconds (`300_000`).
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 300_000;

/// Default credential-store inner port call deadline in milliseconds (`15_000`).
pub const DEFAULT_CREDENTIAL_STORE_CALL_DEADLINE_MILLIS: u64 = 15_000;

/// Default filesystem inner port call deadline in milliseconds (`10_000`).
pub const DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS: u64 = 10_000;

/// Default idempotency-store inner port call deadline in milliseconds (`10_000`).
pub const DEFAULT_IDEMPOTENCY_STORE_CALL_DEADLINE_MILLIS: u64 = 10_000;

/// Default at-rest-cipher inner port call deadline in milliseconds (`10_000`).
pub const DEFAULT_AT_REST_CIPHER_CALL_DEADLINE_MILLIS: u64 = 10_000;

/// Default chain-read inner port call deadline in milliseconds (`30_000`).
pub const DEFAULT_CHAIN_READ_CALL_DEADLINE_MILLIS: u64 = 30_000;

/// Inclusive minimum user-presence prompt deadline in milliseconds (`1_000`).
pub const MIN_USER_PRESENCE_DEADLINE_MILLIS: u64 = 1_000;

/// Default user-presence prompt deadline in milliseconds (`60_000`).
pub const DEFAULT_USER_PRESENCE_PROMPT_DEADLINE_MILLIS: u64 = 60_000;

/// Inclusive maximum user-presence prompt deadline in milliseconds (`600_000`).
pub const MAX_USER_PRESENCE_DEADLINE_MILLIS: u64 = 600_000;

/// Inclusive minimum fencing lease TTL in milliseconds (`5_000`).
pub const MIN_LEASE_TTL_MILLIS: u64 = 5_000;

/// Default fencing lease TTL in milliseconds (`120_000`).
pub const DEFAULT_LEASE_TTL_MILLIS: u64 = 120_000;

/// Inclusive maximum fencing lease TTL in milliseconds (`3_600_000`).
pub const MAX_LEASE_TTL_MILLIS: u64 = 3_600_000;

/// Closed schema version identifier for `adapter-custody-keyring` settings documents.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-SCHEMA-VERSION-SPELLING-AND-WIRE-CODE, BRANCH-SCHEMA-VERSION-ADMIT-KNOWN, BRANCH-SCHEMA-VERSION-REFUSE-UNKNOWN
/// // Contract: KeyringCustodySettingsSchemaVersion exposes canonical spelling/wire code for V1 and refuses unknown values fail-closed.
/// // Arrange: V1 wire code 1_u16, spelling "v1", and unsupported wire code 2_u16 / spelling "v2".
/// // Act: admit both known and unknown wire codes and spellings.
/// // Assert: V1 round-trips identically while unsupported inputs return typed UnsupportedSchemaVersion errors.
/// use adapter_custody_keyring::settings::{
///     KeyringCustodySettingsError, KeyringCustodySettingsSchemaVersion,
/// };
///
/// // Arrange
/// let v1 = KeyringCustodySettingsSchemaVersion::V1;
///
/// // Act
/// let admitted_code = KeyringCustodySettingsSchemaVersion::try_from_wire_code(v1.wire_code());
/// let admitted_name = KeyringCustodySettingsSchemaVersion::try_from_name(v1.name());
/// let refused_code = KeyringCustodySettingsSchemaVersion::try_from_wire_code(2_u16);
/// let refused_name = KeyringCustodySettingsSchemaVersion::try_from_name("v2");
///
/// // Assert
/// assert_eq!(v1.wire_code(), 1_u16);
/// assert_eq!(v1.name(), "v1");
/// assert_eq!(admitted_code, Ok(v1));
/// assert_eq!(admitted_name, Ok(v1));
/// assert_eq!(
///     refused_code,
///     Err(KeyringCustodySettingsError::UnsupportedSchemaVersion { version: 2_u64 })
/// );
/// assert_eq!(
///     refused_name,
///     Err(KeyringCustodySettingsError::UnsupportedSchemaVersionName { byte_length: 2 })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyringCustodySettingsSchemaVersion {
    /// Initial schema version (`wire_code = 1_u16`, spelling `"v1"`).
    V1,
}

/// Closed identifier typing every admitted JSON key in `adapter-custody-keyring` settings documents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyringCustodySettingsField {
    /// `"schema_version"`
    SchemaVersion,
    /// `"device_role"`
    DeviceRole,
    /// `"multi_device_mode"`
    MultiDeviceMode,
    /// `"allow_root_publisher_seed"`
    AllowRootPublisherSeed,
    /// `"keystore_service_namespace"`
    KeystoreServiceNamespace,
    /// `"blob_store_relative_subdir"`
    BlobStoreRelativeSubdir,
    /// `"max_custody_blob_bytes"`
    MaxCustodyBlobBytes,
    /// `"max_entitlement_envelopes_per_holder"`
    MaxEntitlementEnvelopesPerHolder,
    /// `"emitted_blob_version"`
    EmittedBlobVersion,
    /// `"readable_blob_versions"`
    ReadableBlobVersions,
    /// `"default_kdf_profile"`
    DefaultKdfProfile,
    /// `"allowed_kdf_profiles"`
    AllowedKdfProfiles,
    /// `"default_wrapping_key_protection"`
    DefaultWrappingKeyProtection,
    /// `"allowed_wrapping_key_protections"`
    AllowedWrappingKeyProtections,
    /// `"default_user_presence_mode"`
    DefaultUserPresenceMode,
    /// `"allowed_user_presence_modes"`
    AllowedUserPresenceModes,
    /// `"max_upgrade_held_envelope_suites"`
    MaxUpgradeHeldEnvelopeSuites,
    /// `"max_upgrade_entitlement_envelopes_per_run"`
    MaxUpgradeEntitlementEnvelopesPerRun,
    /// `"max_recovery_envelopes_per_call"`
    MaxRecoveryEnvelopesPerCall,
    /// `"credential_store_call_deadline_millis"`
    CredentialStoreCallDeadlineMillis,
    /// `"filesystem_call_deadline_millis"`
    FilesystemCallDeadlineMillis,
    /// `"idempotency_store_call_deadline_millis"`
    IdempotencyStoreCallDeadlineMillis,
    /// `"at_rest_cipher_call_deadline_millis"`
    AtRestCipherCallDeadlineMillis,
    /// `"chain_read_call_deadline_millis"`
    ChainReadCallDeadlineMillis,
    /// `"user_presence_prompt_deadline_millis"`
    UserPresencePromptDeadlineMillis,
    /// `"lease_ttl_millis"`
    LeaseTtlMillis,
}

/// Closed identifier typing expected JSON value shapes for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyringCustodySettingsExpectedType {
    /// JSON object (`"object"`).
    Object,
    /// Non-negative integer JSON number (`"unsigned_integer"`).
    UnsignedInteger,
    /// JSON boolean (`"boolean"`).
    Boolean,
    /// JSON string (`"string"`).
    String,
    /// JSON array of strings (`"string_array"`).
    StringArray,
}

/// Validated, sealed configuration record for `adapter-custody-keyring` (`XA-01`, `IW-02`, `IW-04`, `IW-05`, `CR-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyringCustodySettings {
    pub(super) schema_version: KeyringCustodySettingsSchemaVersion,
    pub(super) device_role: DeviceRole,
    pub(super) multi_device_mode: MultiDeviceCustodyMode,
    pub(super) allow_root_publisher_seed: bool,
    pub(super) keystore_service_namespace: String,
    pub(super) blob_store_relative_subdir: String,
    pub(super) max_custody_blob_bytes: usize,
    pub(super) max_entitlement_envelopes_per_holder: usize,
    pub(super) emitted_blob_version: CustodyBlobVersion,
    pub(super) readable_blob_versions: BTreeSet<CustodyBlobVersion>,
    pub(super) default_kdf_profile: CustodyKdfProfile,
    pub(super) allowed_kdf_profiles: BTreeSet<CustodyKdfProfile>,
    pub(super) default_wrapping_key_protection: WrappingKeyProtectionKind,
    pub(super) allowed_wrapping_key_protections: BTreeSet<WrappingKeyProtectionKind>,
    pub(super) default_user_presence_mode: CustodyUserPresenceMode,
    pub(super) allowed_user_presence_modes: BTreeSet<CustodyUserPresenceMode>,
    pub(super) max_upgrade_held_envelope_suites: usize,
    pub(super) max_upgrade_entitlement_envelopes_per_run: usize,
    pub(super) max_recovery_envelopes_per_call: usize,
    pub(super) credential_store_call_deadline_millis: u64,
    pub(super) filesystem_call_deadline_millis: u64,
    pub(super) idempotency_store_call_deadline_millis: u64,
    pub(super) at_rest_cipher_call_deadline_millis: u64,
    pub(super) chain_read_call_deadline_millis: u64,
    pub(super) user_presence_prompt_deadline_millis: u64,
    pub(super) lease_ttl_millis: u64,
}

/// Collaborator slot for [`super::admit_keyring_custody_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitKeyringCustodySettingsDeps {}

/// Parameter slot for [`super::admit_keyring_custody_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitKeyringCustodySettingsParams {}

/// Collaborator slot for [`super::admit_keyring_custody_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitKeyringCustodySettingsBytesDeps {}

/// Parameter slot for [`super::admit_keyring_custody_settings_bytes`], enforcing a pre-parse byte ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitKeyringCustodySettingsBytesParams {
    /// Maximum untrusted JSON byte length admitted prior to parsing (`MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES..=MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES`).
    pub max_document_bytes: usize,
}

/// Two-arm boundary admission outcome for [`KeyringCustodySettingsSchemaVersion`].
pub type KeyringCustodySettingsSchemaVersionAdmissionReturn =
    Result<KeyringCustodySettingsSchemaVersion, KeyringCustodySettingsError>;

/// Two-arm boundary admission outcome for [`super::admit_keyring_custody_settings`] and [`super::admit_keyring_custody_settings_bytes`].
pub type AdmitKeyringCustodySettingsReturn =
    Result<KeyringCustodySettings, KeyringCustodySettingsError>;

/// Function pointer alias matching [`super::admit_keyring_custody_settings`].
pub type AdmitKeyringCustodySettingsFn = fn(
    &AdmitKeyringCustodySettingsDeps,
    AdmitKeyringCustodySettingsParams,
    serde_json::Value,
) -> AdmitKeyringCustodySettingsReturn;

/// Function pointer alias matching [`super::admit_keyring_custody_settings_bytes`].
pub type AdmitKeyringCustodySettingsBytesFn = fn(
    &AdmitKeyringCustodySettingsBytesDeps,
    AdmitKeyringCustodySettingsBytesParams,
    &[u8],
) -> AdmitKeyringCustodySettingsReturn;

/// Uniquely owned secret-free thread-safe error enumerating all `adapter-custody-keyring` settings admission refusals (`XA-01`, `IW-02`, `IW-04`, `IW-05`, `CR-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyringCustodySettingsError {
    /// Pre-parse `max_document_bytes` parameter fell outside `MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES..=MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES`.
    InvalidMaxDocumentBytesParam {
        /// Requested pre-parse ceiling in bytes.
        requested_bytes: usize,
        /// Inclusive minimum allowed ceiling in bytes.
        min_bytes: usize,
        /// Inclusive maximum allowed ceiling in bytes.
        max_bytes: usize,
    },
    /// Raw settings byte slice was empty.
    EmptySettingsDocument,
    /// Raw settings byte slice exceeded `max_document_bytes` before JSON parsing.
    SettingsDocumentExceedsMaxBytes {
        /// Actual untrusted byte length.
        actual_bytes: usize,
        /// Configured pre-parse ceiling in bytes.
        max_bytes: usize,
    },
    /// Raw settings bytes were not valid UTF-8 JSON syntax.
    MalformedJsonSyntax,
    /// Top-level JSON document was not an object.
    InvalidDocumentRootType {
        /// Expected root JSON value shape.
        expected: KeyringCustodySettingsExpectedType,
    },
    /// JSON object contained an unrecognized setting field key.
    UnknownSettingField {
        /// Byte length of the unrecognized key (raw key text is omitted).
        field_name_byte_length: usize,
    },
    /// Numeric `schema_version` was not a supported schema version wire code.
    UnsupportedSchemaVersion {
        /// Unrecognized numeric schema version.
        version: u64,
    },
    /// String schema version name was not a supported spelling.
    UnsupportedSchemaVersionName {
        /// Byte length of the unrecognized schema version spelling.
        byte_length: usize,
    },
    /// Known setting field carried a JSON value whose type disagreed with its declared schema.
    WrongFieldType {
        /// Typed setting field identifier.
        field: KeyringCustodySettingsField,
        /// Expected JSON value shape.
        expected: KeyringCustodySettingsExpectedType,
    },
    /// Array-valued identifier set field was empty.
    EmptyIdentifierSet {
        /// Typed setting field identifier.
        field: KeyringCustodySettingsField,
    },
    /// Array-valued identifier set field exceeded [`MAX_ALLOWED_IDENTIFIER_SET_ENTRIES`].
    IdentifierSetExceedsMaxEntries {
        /// Typed setting field identifier.
        field: KeyringCustodySettingsField,
        /// Actual untrusted array entry count.
        actual_entries: usize,
        /// Maximum allowed array entry count.
        max_entries: usize,
    },
    /// `keystore_service_namespace` violated length or `[a-zA-Z0-9._-]` character bounds.
    InvalidKeystoreServiceNamespace {
        /// Byte length of the rejected namespace string.
        byte_length: usize,
    },
    /// `blob_store_relative_subdir` violated length, relative-path, or traversal-free bounds.
    InvalidBlobStoreRelativeSubdir {
        /// Byte length of the rejected relative subdirectory string.
        byte_length: usize,
    },
    /// Numeric setting fell outside its declared inclusive `[min_value, max_value]` range.
    NumericBoundOutOfRange {
        /// Typed setting field identifier.
        field: KeyringCustodySettingsField,
        /// Out-of-range value supplied in the document.
        actual_value: u64,
        /// Inclusive minimum allowed value.
        min_value: u64,
        /// Inclusive maximum allowed value.
        max_value: u64,
    },
    /// Active default capability was absent from its corresponding allowed capability set.
    DefaultNotInAllowedSet {
        /// Typed setting field identifier for the inconsistent default.
        field: KeyringCustodySettingsField,
    },
    /// `DeviceRole::Reader` cannot operate under `MultiDeviceCustodyMode::SingleRootOnly`.
    ReaderRoleForbidsSingleRootOnlyMode,
    /// `DeviceRole::Reader` cannot enable `allow_root_publisher_seed`.
    ReaderRoleForbidsRootPublisherSeed,
    /// `lease_ttl_millis` was strictly less than the maximum inner port call deadline.
    LeaseTtlBelowMaxInnerCallDeadline {
        /// Configured fencing lease TTL in milliseconds.
        lease_ttl_millis: u64,
        /// Maximum of the five inner process-boundary port call deadlines in milliseconds.
        max_inner_call_deadline_millis: u64,
    },
    /// Upstream `custody-port` declaration identifier admission refusal preserved unchanged.
    CustodyDeclaration(CustodyDeclarationError),
}

/// Persisted reduced failing input replayed by unit tests and the `settings` fuzz target (`XA-01`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyringCustodySettingsRegressionCase {
    /// Human-readable regression fixture label.
    pub label: String,
    /// Raw untrusted settings bytes replayed against [`super::admit_keyring_custody_settings_bytes`].
    pub raw_bytes: Vec<u8>,
    /// Pre-parse byte ceiling supplied to [`AdmitKeyringCustodySettingsBytesParams`].
    pub max_document_bytes: usize,
    /// Exact expected whole-error refusal.
    pub expected_error: KeyringCustodySettingsError,
}

/// Named `proptest` strategy alias generating valid [`KeyringCustodySettings`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type KeyringCustodySettingsStrategy = BoxedStrategy<KeyringCustodySettings>;

/// Named `proptest` strategy alias generating malformed raw settings byte slices for shrinking and fuzz seeding.
#[cfg(any(test, feature = "test-support"))]
pub type KeyringCustodySettingsBytesStrategy = BoxedStrategy<Vec<u8>>;
