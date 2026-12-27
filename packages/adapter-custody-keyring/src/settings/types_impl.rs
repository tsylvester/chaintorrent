//! Production method implementations for closed-set identifiers, [`KeyringCustodySettings`] defaults/getters, and secret-free [`KeyringCustodySettingsError`] `Display`/`Error`.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Display, Formatter, Result as FmtResult};

use custody_port::declaration::{
    CustodyBlobVersion, CustodyKdfProfile, CustodyUserPresenceMode, DeviceRole,
    MultiDeviceCustodyMode, WrappingKeyProtectionKind,
};

use super::interface::{
    DEFAULT_AT_REST_CIPHER_CALL_DEADLINE_MILLIS, DEFAULT_BLOB_STORE_RELATIVE_SUBDIR,
    DEFAULT_CHAIN_READ_CALL_DEADLINE_MILLIS, DEFAULT_CREDENTIAL_STORE_CALL_DEADLINE_MILLIS,
    DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS, DEFAULT_IDEMPOTENCY_STORE_CALL_DEADLINE_MILLIS,
    DEFAULT_KEYSTORE_SERVICE_NAMESPACE, DEFAULT_LEASE_TTL_MILLIS, DEFAULT_MAX_CUSTODY_BLOB_BYTES,
    DEFAULT_MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER, DEFAULT_MAX_RECOVERY_ENVELOPES_PER_CALL,
    DEFAULT_MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN, DEFAULT_MAX_UPGRADE_HELD_ENVELOPE_SUITES,
    DEFAULT_USER_PRESENCE_PROMPT_DEADLINE_MILLIS, KeyringCustodySettings,
    KeyringCustodySettingsError, KeyringCustodySettingsExpectedType, KeyringCustodySettingsField,
    KeyringCustodySettingsSchemaVersion, KeyringCustodySettingsSchemaVersionAdmissionReturn,
};

const fn max_u64(a: u64, b: u64) -> u64 {
    if a >= b { a } else { b }
}

impl KeyringCustodySettingsSchemaVersion {
    /// Complete ordered array of all schema versions in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling for this schema version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Distinct nonzero `u16` wire code for this schema version.
    #[must_use]
    pub const fn wire_code(self) -> u16 {
        match self {
            Self::V1 => 1_u16,
        }
    }

    /// Admits a boundary `u16` wire code into [`Self`], refusing unsupported codes fail-closed.
    pub fn try_from_wire_code(
        wire_code: u16,
    ) -> KeyringCustodySettingsSchemaVersionAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(KeyringCustodySettingsError::UnsupportedSchemaVersion {
            version: u64::from(wire_code),
        })
    }

    /// Admits a boundary string spelling into [`Self`], refusing unsupported names fail-closed.
    pub fn try_from_name(name: &str) -> KeyringCustodySettingsSchemaVersionAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(KeyringCustodySettingsError::UnsupportedSchemaVersionName {
            byte_length: name.len(),
        })
    }
}

impl TryFrom<u16> for KeyringCustodySettingsSchemaVersion {
    type Error = KeyringCustodySettingsError;

    fn try_from(value: u16) -> KeyringCustodySettingsSchemaVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl TryFrom<&str> for KeyringCustodySettingsSchemaVersion {
    type Error = KeyringCustodySettingsError;

    fn try_from(value: &str) -> KeyringCustodySettingsSchemaVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl KeyringCustodySettingsField {
    /// Complete ordered array of all declared settings fields in strictly ascending `Ord` order.
    pub const ALL: [Self; 26] = [
        Self::SchemaVersion,
        Self::DeviceRole,
        Self::MultiDeviceMode,
        Self::AllowRootPublisherSeed,
        Self::KeystoreServiceNamespace,
        Self::BlobStoreRelativeSubdir,
        Self::MaxCustodyBlobBytes,
        Self::MaxEntitlementEnvelopesPerHolder,
        Self::EmittedBlobVersion,
        Self::ReadableBlobVersions,
        Self::DefaultKdfProfile,
        Self::AllowedKdfProfiles,
        Self::DefaultWrappingKeyProtection,
        Self::AllowedWrappingKeyProtections,
        Self::DefaultUserPresenceMode,
        Self::AllowedUserPresenceModes,
        Self::MaxUpgradeHeldEnvelopeSuites,
        Self::MaxUpgradeEntitlementEnvelopesPerRun,
        Self::MaxRecoveryEnvelopesPerCall,
        Self::CredentialStoreCallDeadlineMillis,
        Self::FilesystemCallDeadlineMillis,
        Self::IdempotencyStoreCallDeadlineMillis,
        Self::AtRestCipherCallDeadlineMillis,
        Self::ChainReadCallDeadlineMillis,
        Self::UserPresencePromptDeadlineMillis,
        Self::LeaseTtlMillis,
    ];

    /// Total canonical lowercase snake-case JSON key spelling for this field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::DeviceRole => "device_role",
            Self::MultiDeviceMode => "multi_device_mode",
            Self::AllowRootPublisherSeed => "allow_root_publisher_seed",
            Self::KeystoreServiceNamespace => "keystore_service_namespace",
            Self::BlobStoreRelativeSubdir => "blob_store_relative_subdir",
            Self::MaxCustodyBlobBytes => "max_custody_blob_bytes",
            Self::MaxEntitlementEnvelopesPerHolder => "max_entitlement_envelopes_per_holder",
            Self::EmittedBlobVersion => "emitted_blob_version",
            Self::ReadableBlobVersions => "readable_blob_versions",
            Self::DefaultKdfProfile => "default_kdf_profile",
            Self::AllowedKdfProfiles => "allowed_kdf_profiles",
            Self::DefaultWrappingKeyProtection => "default_wrapping_key_protection",
            Self::AllowedWrappingKeyProtections => "allowed_wrapping_key_protections",
            Self::DefaultUserPresenceMode => "default_user_presence_mode",
            Self::AllowedUserPresenceModes => "allowed_user_presence_modes",
            Self::MaxUpgradeHeldEnvelopeSuites => "max_upgrade_held_envelope_suites",
            Self::MaxUpgradeEntitlementEnvelopesPerRun => {
                "max_upgrade_entitlement_envelopes_per_run"
            }
            Self::MaxRecoveryEnvelopesPerCall => "max_recovery_envelopes_per_call",
            Self::CredentialStoreCallDeadlineMillis => "credential_store_call_deadline_millis",
            Self::FilesystemCallDeadlineMillis => "filesystem_call_deadline_millis",
            Self::IdempotencyStoreCallDeadlineMillis => "idempotency_store_call_deadline_millis",
            Self::AtRestCipherCallDeadlineMillis => "at_rest_cipher_call_deadline_millis",
            Self::ChainReadCallDeadlineMillis => "chain_read_call_deadline_millis",
            Self::UserPresencePromptDeadlineMillis => "user_presence_prompt_deadline_millis",
            Self::LeaseTtlMillis => "lease_ttl_millis",
        }
    }

    /// Resolves a boundary JSON object key to its typed [`Self`] variant, returning `None` on unrecognized keys.
    #[must_use]
    pub fn try_from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|&field| field.name() == name)
    }
}

impl KeyringCustodySettingsExpectedType {
    /// Complete ordered array of all expected JSON value shapes in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::Object,
        Self::UnsignedInteger,
        Self::Boolean,
        Self::String,
        Self::StringArray,
    ];

    /// Total canonical lowercase snake-case spelling for this expected JSON value shape.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::UnsignedInteger => "unsigned_integer",
            Self::Boolean => "boolean",
            Self::String => "string",
            Self::StringArray => "string_array",
        }
    }
}

impl KeyringCustodySettings {
    /// Constructs the canonical shipped `V1` `DeviceRole::Root` `AccountRegistryPairedReaders` configuration from declared constants.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: XA-01, IW-02, BRANCH-SHIPPED-DEFAULTS-AND-GETTERS
    /// // Contract: KeyringCustodySettings::shipped_defaults constructs a valid V1 Root configuration with max_inner_call_deadline_millis <= lease_ttl_millis.
    /// // Arrange: no external inputs.
    /// // Act: construct KeyringCustodySettings::shipped_defaults().
    /// // Assert: schema_version is V1, device_role is Root, allow_root_publisher_seed is false, and max_inner_call_deadline_millis <= lease_ttl_millis.
    /// use adapter_custody_keyring::settings::{
    ///     KeyringCustodySettings, KeyringCustodySettingsSchemaVersion,
    /// };
    /// use custody_port::declaration::{DeviceRole, MultiDeviceCustodyMode};
    ///
    /// // Act
    /// let defaults = KeyringCustodySettings::shipped_defaults();
    ///
    /// // Assert
    /// assert_eq!(defaults.schema_version(), KeyringCustodySettingsSchemaVersion::V1);
    /// assert_eq!(defaults.device_role(), DeviceRole::Root);
    /// assert_eq!(
    ///     defaults.multi_device_mode(),
    ///     MultiDeviceCustodyMode::AccountRegistryPairedReaders
    /// );
    /// assert!(!defaults.allow_root_publisher_seed());
    /// assert!(defaults.max_inner_call_deadline_millis() <= defaults.lease_ttl_millis());
    /// ```
    #[must_use]
    pub fn shipped_defaults() -> Self {
        Self {
            schema_version: KeyringCustodySettingsSchemaVersion::V1,
            device_role: DeviceRole::Root,
            multi_device_mode: MultiDeviceCustodyMode::AccountRegistryPairedReaders,
            allow_root_publisher_seed: false,
            keystore_service_namespace: DEFAULT_KEYSTORE_SERVICE_NAMESPACE.to_owned(),
            blob_store_relative_subdir: DEFAULT_BLOB_STORE_RELATIVE_SUBDIR.to_owned(),
            max_custody_blob_bytes: DEFAULT_MAX_CUSTODY_BLOB_BYTES,
            max_entitlement_envelopes_per_holder: DEFAULT_MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER,
            emitted_blob_version: CustodyBlobVersion::V1,
            readable_blob_versions: CustodyBlobVersion::ALL.into_iter().collect(),
            default_kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
            allowed_kdf_profiles: CustodyKdfProfile::ALL.into_iter().collect(),
            default_wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
            allowed_wrapping_key_protections: WrappingKeyProtectionKind::ALL.into_iter().collect(),
            default_user_presence_mode: CustodyUserPresenceMode::KeystoreAndDaemonPrompt,
            allowed_user_presence_modes: CustodyUserPresenceMode::ALL.into_iter().collect(),
            max_upgrade_held_envelope_suites: DEFAULT_MAX_UPGRADE_HELD_ENVELOPE_SUITES,
            max_upgrade_entitlement_envelopes_per_run:
                DEFAULT_MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN,
            max_recovery_envelopes_per_call: DEFAULT_MAX_RECOVERY_ENVELOPES_PER_CALL,
            credential_store_call_deadline_millis: DEFAULT_CREDENTIAL_STORE_CALL_DEADLINE_MILLIS,
            filesystem_call_deadline_millis: DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS,
            idempotency_store_call_deadline_millis: DEFAULT_IDEMPOTENCY_STORE_CALL_DEADLINE_MILLIS,
            at_rest_cipher_call_deadline_millis: DEFAULT_AT_REST_CIPHER_CALL_DEADLINE_MILLIS,
            chain_read_call_deadline_millis: DEFAULT_CHAIN_READ_CALL_DEADLINE_MILLIS,
            user_presence_prompt_deadline_millis: DEFAULT_USER_PRESENCE_PROMPT_DEADLINE_MILLIS,
            lease_ttl_millis: DEFAULT_LEASE_TTL_MILLIS,
        }
    }

    /// Returns the admitted settings schema version.
    #[must_use]
    pub const fn schema_version(&self) -> KeyringCustodySettingsSchemaVersion {
        self.schema_version
    }

    /// Returns the admitted device custody authority role.
    #[must_use]
    pub const fn device_role(&self) -> DeviceRole {
        self.device_role
    }

    /// Returns the admitted multi-device custody topology mode.
    #[must_use]
    pub const fn multi_device_mode(&self) -> MultiDeviceCustodyMode {
        self.multi_device_mode
    }

    /// Returns whether `Root`-confined publisher derivation seed enablement is admitted.
    #[must_use]
    pub const fn allow_root_publisher_seed(&self) -> bool {
        self.allow_root_publisher_seed
    }

    /// Returns the holder-scoped OS keystore service namespace.
    #[must_use]
    pub fn keystore_service_namespace(&self) -> &str {
        &self.keystore_service_namespace
    }

    /// Returns the traversal-free relative subdirectory for custody blob files.
    #[must_use]
    pub fn blob_store_relative_subdir(&self) -> &str {
        &self.blob_store_relative_subdir
    }

    /// Returns the maximum admitted custody blob size in bytes.
    #[must_use]
    pub const fn max_custody_blob_bytes(&self) -> usize {
        self.max_custody_blob_bytes
    }

    /// Returns the maximum admitted persisted entitlement envelopes per holder.
    #[must_use]
    pub const fn max_entitlement_envelopes_per_holder(&self) -> usize {
        self.max_entitlement_envelopes_per_holder
    }

    /// Returns the active custody blob version emitted for new blobs.
    #[must_use]
    pub const fn emitted_blob_version(&self) -> CustodyBlobVersion {
        self.emitted_blob_version
    }

    /// Returns the admitted set of readable custody blob versions.
    #[must_use]
    pub const fn readable_blob_versions(&self) -> &BTreeSet<CustodyBlobVersion> {
        &self.readable_blob_versions
    }

    /// Returns the active default custody KDF profile.
    #[must_use]
    pub const fn default_kdf_profile(&self) -> CustodyKdfProfile {
        self.default_kdf_profile
    }

    /// Returns the admitted set of allowed custody KDF profiles.
    #[must_use]
    pub const fn allowed_kdf_profiles(&self) -> &BTreeSet<CustodyKdfProfile> {
        &self.allowed_kdf_profiles
    }

    /// Returns the active default wrapping-key protection kind.
    #[must_use]
    pub const fn default_wrapping_key_protection(&self) -> WrappingKeyProtectionKind {
        self.default_wrapping_key_protection
    }

    /// Returns the admitted set of allowed wrapping-key protection kinds.
    #[must_use]
    pub const fn allowed_wrapping_key_protections(&self) -> &BTreeSet<WrappingKeyProtectionKind> {
        &self.allowed_wrapping_key_protections
    }

    /// Returns the active default user-presence confirmation policy.
    #[must_use]
    pub const fn default_user_presence_mode(&self) -> CustodyUserPresenceMode {
        self.default_user_presence_mode
    }

    /// Returns the admitted set of allowed user-presence confirmation policies.
    #[must_use]
    pub const fn allowed_user_presence_modes(&self) -> &BTreeSet<CustodyUserPresenceMode> {
        &self.allowed_user_presence_modes
    }

    /// Returns the maximum held-envelope suites verified during an in-place upgrade.
    #[must_use]
    pub const fn max_upgrade_held_envelope_suites(&self) -> usize {
        self.max_upgrade_held_envelope_suites
    }

    /// Returns the maximum entitlement envelopes re-encrypted per upgrade run.
    #[must_use]
    pub const fn max_upgrade_entitlement_envelopes_per_run(&self) -> usize {
        self.max_upgrade_entitlement_envelopes_per_run
    }

    /// Returns the maximum recovery envelopes processed per `RecoverRootFromHolderSeed` call.
    #[must_use]
    pub const fn max_recovery_envelopes_per_call(&self) -> usize {
        self.max_recovery_envelopes_per_call
    }

    /// Returns the credential-store inner port call deadline in milliseconds.
    #[must_use]
    pub const fn credential_store_call_deadline_millis(&self) -> u64 {
        self.credential_store_call_deadline_millis
    }

    /// Returns the filesystem inner port call deadline in milliseconds.
    #[must_use]
    pub const fn filesystem_call_deadline_millis(&self) -> u64 {
        self.filesystem_call_deadline_millis
    }

    /// Returns the idempotency-store inner port call deadline in milliseconds.
    #[must_use]
    pub const fn idempotency_store_call_deadline_millis(&self) -> u64 {
        self.idempotency_store_call_deadline_millis
    }

    /// Returns the at-rest-cipher inner port call deadline in milliseconds.
    #[must_use]
    pub const fn at_rest_cipher_call_deadline_millis(&self) -> u64 {
        self.at_rest_cipher_call_deadline_millis
    }

    /// Returns the chain-read inner port call deadline in milliseconds.
    #[must_use]
    pub const fn chain_read_call_deadline_millis(&self) -> u64 {
        self.chain_read_call_deadline_millis
    }

    /// Returns the user-presence prompt deadline in milliseconds.
    #[must_use]
    pub const fn user_presence_prompt_deadline_millis(&self) -> u64 {
        self.user_presence_prompt_deadline_millis
    }

    /// Returns the fencing lease TTL in milliseconds.
    #[must_use]
    pub const fn lease_ttl_millis(&self) -> u64 {
        self.lease_ttl_millis
    }

    /// Returns the maximum of the five inner process-boundary port call deadlines in milliseconds.
    #[must_use]
    pub const fn max_inner_call_deadline_millis(&self) -> u64 {
        let a = max_u64(
            self.credential_store_call_deadline_millis,
            self.filesystem_call_deadline_millis,
        );
        let b = max_u64(
            self.idempotency_store_call_deadline_millis,
            self.at_rest_cipher_call_deadline_millis,
        );
        max_u64(max_u64(a, b), self.chain_read_call_deadline_millis)
    }
}

impl Display for KeyringCustodySettingsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::InvalidMaxDocumentBytesParam {
                requested_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "max_document_bytes parameter {requested_bytes} is outside [{min_bytes}, {max_bytes}]"
            ),
            Self::EmptySettingsDocument => write!(f, "keyring custody settings document is empty"),
            Self::SettingsDocumentExceedsMaxBytes {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "keyring custody settings document length {actual_bytes} bytes exceeds limit {max_bytes} bytes"
            ),
            Self::MalformedJsonSyntax => {
                write!(
                    f,
                    "keyring custody settings document is not valid UTF-8 JSON"
                )
            }
            Self::InvalidDocumentRootType { expected } => write!(
                f,
                "keyring custody settings document root must have JSON type {}",
                expected.name()
            ),
            Self::UnknownSettingField {
                field_name_byte_length,
            } => write!(
                f,
                "unrecognized keyring custody setting field ({field_name_byte_length} bytes)"
            ),
            Self::UnsupportedSchemaVersion { version } => {
                write!(
                    f,
                    "unsupported keyring custody settings schema_version {version}"
                )
            }
            Self::UnsupportedSchemaVersionName { byte_length } => write!(
                f,
                "unsupported keyring custody settings schema version name ({byte_length} bytes)"
            ),
            Self::WrongFieldType { field, expected } => write!(
                f,
                "keyring custody setting '{}' must have JSON type {}",
                field.name(),
                expected.name()
            ),
            Self::EmptyIdentifierSet { field } => write!(
                f,
                "keyring custody setting '{}' must contain at least one identifier",
                field.name()
            ),
            Self::IdentifierSetExceedsMaxEntries {
                field,
                actual_entries,
                max_entries,
            } => write!(
                f,
                "keyring custody setting '{}' has {actual_entries} entries, exceeding maximum {max_entries}",
                field.name()
            ),
            Self::InvalidKeystoreServiceNamespace { byte_length } => write!(
                f,
                "invalid keystore_service_namespace ({byte_length} bytes)"
            ),
            Self::InvalidBlobStoreRelativeSubdir { byte_length } => write!(
                f,
                "invalid blob_store_relative_subdir ({byte_length} bytes)"
            ),
            Self::NumericBoundOutOfRange {
                field,
                actual_value,
                min_value,
                max_value,
            } => write!(
                f,
                "keyring custody setting '{}' value {actual_value} is outside [{min_value}, {max_value}]",
                field.name()
            ),
            Self::DefaultNotInAllowedSet { field } => write!(
                f,
                "keyring custody default setting '{}' is not present in its allowed set",
                field.name()
            ),
            Self::ReaderRoleForbidsSingleRootOnlyMode => write!(
                f,
                "device_role 'reader' forbids multi_device_mode 'single_root_only'"
            ),
            Self::ReaderRoleForbidsRootPublisherSeed => write!(
                f,
                "device_role 'reader' forbids allow_root_publisher_seed = true"
            ),
            Self::LeaseTtlBelowMaxInnerCallDeadline {
                lease_ttl_millis,
                max_inner_call_deadline_millis,
            } => write!(
                f,
                "lease_ttl_millis ({lease_ttl_millis}) must be >= max inner call deadline ({max_inner_call_deadline_millis})"
            ),
            Self::CustodyDeclaration(error) => write!(f, "custody declaration refusal: {error}"),
        }
    }
}

impl Error for KeyringCustodySettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CustodyDeclaration(error) => Some(error),
            Self::InvalidMaxDocumentBytesParam { .. }
            | Self::EmptySettingsDocument
            | Self::SettingsDocumentExceedsMaxBytes { .. }
            | Self::MalformedJsonSyntax
            | Self::InvalidDocumentRootType { .. }
            | Self::UnknownSettingField { .. }
            | Self::UnsupportedSchemaVersion { .. }
            | Self::UnsupportedSchemaVersionName { .. }
            | Self::WrongFieldType { .. }
            | Self::EmptyIdentifierSet { .. }
            | Self::IdentifierSetExceedsMaxEntries { .. }
            | Self::InvalidKeystoreServiceNamespace { .. }
            | Self::InvalidBlobStoreRelativeSubdir { .. }
            | Self::NumericBoundOutOfRange { .. }
            | Self::DefaultNotInAllowedSet { .. }
            | Self::ReaderRoleForbidsSingleRootOnlyMode
            | Self::ReaderRoleForbidsRootPublisherSeed
            | Self::LeaseTtlBelowMaxInnerCallDeadline { .. } => None,
        }
    }
}
