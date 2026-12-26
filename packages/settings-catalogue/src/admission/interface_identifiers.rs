//! Local admission bounds, closed-set admission identifiers, boundary key classifier, named two-arm return aliases, and standalone function type alias in [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};

use crate::declaration::{
    ForbiddenSettingKind, ProtocolFixedFieldKind, SETTINGS_CATALOGUE_COUNT, SettingIdentifier,
};
use crate::error::SettingsCatalogueError;

use super::interface_mutation::{
    AdmittedSettingsMutation, AdmittedSettingsSnapshot, SettingsAdmissionDeps,
    SettingsAdmissionParams, SettingsAdmissionPayload, SettingsAdmissionPolicyContext,
    ValidatedPresenceConfirmationNonce,
};
use super::interface_values_paths::{
    ValidatedExplicitFirewallPortRange, ValidatedHttpsEndpointUrl, ValidatedLoopbackHttpUrl,
    ValidatedRpcEndpointList, ValidatedScheduleWindowList, ValidatedServiceEndpointUrl,
    ValidatedStoreRootPath, ValidatedStoreRootSet, ValidatedTrackerUrlList,
};
use super::interface_values_policies::{
    SettingValue, ValidatedDevicePairingPolicy, ValidatedIpcEndpointConfig,
    ValidatedJobConcurrency, ValidatedMetricsRetentionHours, ValidatedNetworkContractBinding,
    ValidatedNetworkContractBindings, ValidatedObjectSeedingEntry, ValidatedPerObjectSeedingPolicy,
    ValidatedPricedPaymentBinding, ValidatedPublisherIssuancePolicy, ValidatedTraceExportConfig,
};

/// Minimum byte length of a raw untrusted setting key (`1`, `XA-01`, `ST-03`).
pub const MIN_SETTING_KEY_BYTES: usize = 1;

/// Maximum byte length of a raw untrusted setting key ahead of spelling classification (`128`, `XA-01`, `ST-03`).
pub const MAX_SETTING_KEY_BYTES: usize = 128;

/// Maximum byte length of a raw untrusted setting key expressed as `u32` (`128`, `XA-01`, `ST-03`).
pub const MAX_SETTING_KEY_BYTES_U32: u32 = 128;

/// Minimum byte length of an admitted remote HTTPS or loopback HTTP endpoint URL (`12`, e.g., `"https://a.bc"` or `"http://[::1]"`).
pub const MIN_ENDPOINT_URL_BYTES: usize = 12;

/// Maximum byte length of an admitted remote HTTPS or loopback HTTP endpoint URL (`512`, `XA-01`, `ST-03`).
pub const MAX_ENDPOINT_URL_BYTES: usize = 512;

/// Maximum per-`bytes64`-root seeding override entries admitted in a single settings snapshot (`1_024`, `XA-01`, `ST-03`).
pub const MAX_PER_OBJECT_SEEDING_OVERRIDES: usize = 1_024;

/// Maximum network contract binding records matching [`crate::declaration::ChainNetworkProfileIdentifier::ALL`] (`6`).
pub const MAX_NETWORK_CONTRACT_BINDINGS: usize = 6;

/// Maximum setting entries admitted in a single settings admission snapshot (`70`, matching [`SETTINGS_CATALOGUE_COUNT`]).
pub const MAX_ADMISSION_SNAPSHOT_ENTRIES: usize = SETTINGS_CATALOGUE_COUNT;

/// Maximum pre-parse byte ceiling on raw untrusted boundary admission payloads ahead of JSON parsing (`65_536`, `64 KiB`, `XA-01`).
pub const MAX_RAW_ADMISSION_INPUT_BYTES: usize = 65_536;

/// Maximum pre-parse byte ceiling on raw untrusted boundary admission payloads expressed as `u32` (`65_536`, `XA-01`).
pub const MAX_RAW_ADMISSION_INPUT_BYTES_U32: u32 = 65_536;

/// Two-arm return alias for [`ValidatedStoreRootPath::try_new`].
pub type ValidatedStoreRootPathReturn = Result<ValidatedStoreRootPath, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedStoreRootSet::try_new`] and [`ValidatedStoreRootSet::with_updated_root`].
pub type ValidatedStoreRootSetReturn = Result<ValidatedStoreRootSet, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedHttpsEndpointUrl::try_new`].
pub type ValidatedHttpsEndpointUrlReturn =
    Result<ValidatedHttpsEndpointUrl, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedLoopbackHttpUrl::try_new`].
pub type ValidatedLoopbackHttpUrlReturn = Result<ValidatedLoopbackHttpUrl, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedServiceEndpointUrl::try_new`].
pub type ValidatedServiceEndpointUrlReturn =
    Result<ValidatedServiceEndpointUrl, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedRpcEndpointList::try_new`].
pub type ValidatedRpcEndpointListReturn = Result<ValidatedRpcEndpointList, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedTrackerUrlList::try_new`].
pub type ValidatedTrackerUrlListReturn = Result<ValidatedTrackerUrlList, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedScheduleWindowList::try_new`].
pub type ValidatedScheduleWindowListReturn =
    Result<ValidatedScheduleWindowList, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedExplicitFirewallPortRange::try_new`].
pub type ValidatedExplicitFirewallPortRangeReturn =
    Result<ValidatedExplicitFirewallPortRange, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedObjectSeedingEntry::try_new`].
pub type ValidatedObjectSeedingEntryReturn =
    Result<ValidatedObjectSeedingEntry, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedPerObjectSeedingPolicy::try_new`].
pub type ValidatedPerObjectSeedingPolicyReturn =
    Result<ValidatedPerObjectSeedingPolicy, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedNetworkContractBinding::try_new`].
pub type ValidatedNetworkContractBindingReturn =
    Result<ValidatedNetworkContractBinding, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedNetworkContractBindings::try_new`].
pub type ValidatedNetworkContractBindingsReturn =
    Result<ValidatedNetworkContractBindings, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedDevicePairingPolicy::try_new`].
pub type ValidatedDevicePairingPolicyReturn =
    Result<ValidatedDevicePairingPolicy, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedPricedPaymentBinding::try_new`].
pub type ValidatedPricedPaymentBindingReturn =
    Result<ValidatedPricedPaymentBinding, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedPublisherIssuancePolicy::try_new`].
pub type ValidatedPublisherIssuancePolicyReturn =
    Result<ValidatedPublisherIssuancePolicy, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedTraceExportConfig::try_new`].
pub type ValidatedTraceExportConfigReturn =
    Result<ValidatedTraceExportConfig, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedMetricsRetentionHours::try_new`].
pub type ValidatedMetricsRetentionHoursReturn =
    Result<ValidatedMetricsRetentionHours, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedJobConcurrency::try_new`].
pub type ValidatedJobConcurrencyReturn = Result<ValidatedJobConcurrency, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedIpcEndpointConfig::try_new`].
pub type ValidatedIpcEndpointConfigReturn =
    Result<ValidatedIpcEndpointConfig, SettingsCatalogueError>;

/// Two-arm return alias for [`SettingValue::try_new`].
pub type SettingValueReturn = Result<SettingValue, SettingsCatalogueError>;

/// Two-arm return alias for [`SettingsAdmissionPolicyContext::try_new`].
pub type SettingsAdmissionPolicyContextReturn =
    Result<SettingsAdmissionPolicyContext, SettingsCatalogueError>;

/// Two-arm return alias for [`ValidatedPresenceConfirmationNonce::try_new`].
pub type ValidatedPresenceConfirmationNonceReturn =
    Result<ValidatedPresenceConfirmationNonce, SettingsCatalogueError>;

/// Two-arm return alias for [`AdmittedSettingsSnapshot::try_new`].
pub type AdmittedSettingsSnapshotReturn = Result<AdmittedSettingsSnapshot, SettingsCatalogueError>;

/// Two-arm return alias for [`super::admit_settings_mutation`].
pub type SettingsAdmissionReturn = Result<AdmittedSettingsMutation, SettingsCatalogueError>;

/// Standalone four-slot function signature for [`super::admit_settings_mutation`].
pub type AdmitSettingsMutationFn = fn(
    &SettingsAdmissionDeps,
    SettingsAdmissionParams,
    SettingsAdmissionPayload,
) -> SettingsAdmissionReturn;

/// Closed classification of a boundary setting key target (`XA-01`, `ST-01`, `ST-03`, `ST-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsAdmissionTargetKind {
    /// Declared catalogue setting identifier (`"declared_setting"`).
    DeclaredSetting,
    /// Hash-card or protocol-fixed field refused from configuration (`"protocol_fixed_field"`).
    ProtocolFixedField,
    /// Specification-forbidden setting refused unconditionally (`"forbidden_setting"`).
    ForbiddenSetting,
    /// Secret, seed, key, token, or credential key pattern refused fail-closed (`"secret_key_pattern"`).
    SecretKeyPattern,
    /// Untrusted key exceeded [`MAX_SETTING_KEY_BYTES`] ahead of spelling inspection (`"key_ceiling_exceeded"`).
    KeyCeilingExceeded,
    /// Empty or unrecognized setting key spelling (`"unknown_key"`).
    UnknownKey,
}

/// Closed classification of secret-bearing key patterns refused from settings admission (`ST-03`, `ST-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecretKeyPatternKind {
    /// Private key token pattern (`"private_key"`).
    PrivateKey,
    /// Secret key token pattern (`"secret_key"`).
    SecretKey,
    /// Holder root derivation seed pattern (`"holder_seed"`).
    HolderSeed,
    /// Seed mnemonic phrase pattern (`"mnemonic"`).
    Mnemonic,
    /// Passphrase pattern (`"passphrase"`).
    Passphrase,
    /// Authentication or API token pattern (`"auth_token"`).
    AuthToken,
    /// Generic credential material pattern (`"credential_material"`).
    CredentialMaterial,
    /// Decrypted bearer or holder credential pattern (`"decrypted_credential"`).
    DecryptedCredential,
    /// Piece-group symmetric decryption key pattern (`"piece_group_key"`).
    PieceGroupKey,
    /// At-rest wrapping key pattern (`"wrapping_key"`).
    WrappingKey,
    /// Credential or capability issuance secret pattern (`"issuance_secret"`).
    IssuanceSecret,
}

/// Closed loopback host literal admitted for local HTTP service endpoints (`ST-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LoopbackHostKind {
    /// IPv4 loopback address `"127.0.0.1"`.
    Ipv4Loopback,
    /// IPv6 loopback bracketed address `"[::1]"`.
    Ipv6Loopback,
    /// Localhost hostname `"localhost"`.
    Localhost,
}

/// Closed catalog plaintext-disclosure classification enforcing `LC-03` public-plaintext-only launch on `Base`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherCatalogDisclosureKind {
    /// Public plaintext catalog (`"public_plaintext"`).
    PublicPlaintext,
    /// Confidential encrypted catalog (`"confidential_encrypted"`).
    ConfidentialEncrypted,
}

/// Narrowed active remote trace export target excluding `TraceExportTargetIdentifier::None` (`XA-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActiveTraceExportTarget {
    /// OTLP/gRPC over `0-RTT`-rejecting TLS 1.3 (`"otlp_grpc_tls13"`).
    OtlpGrpcTls13,
    /// OTLP/HTTP over `0-RTT`-rejecting TLS 1.3 (`"otlp_http_tls13"`).
    OtlpHttpTls13,
}

/// Closed preset retention windows for [`ValidatedMetricsRetentionHours::from_preset`] (`ST-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MetricsRetentionPreset {
    /// Twenty-four hours (`24`, `"one_day_24h"`).
    OneDay24h,
    /// Seven days (`168`, `"seven_days_168h"`).
    SevenDays168h,
    /// Thirty days (`720`, `"thirty_days_720h"`).
    ThirtyDays720h,
    /// Three hundred sixty-five days (`8_760`, `"one_year_8760h"`).
    OneYear8760h,
}

/// Narrowed closed anti-grinding pair making `(PreEncapsulationCommitThenReveal, QrOutOfBandPresence)` unrepresentable (`XA-02`, `ST-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedPairingAntiGrindingPair {
    /// `512`-bit out-of-band QR commitment paired with physical QR presence (`"qr_512_with_out_of_band_presence"`).
    Qr512WithOutOfBandPresence,
    /// `512`-bit out-of-band QR commitment paired with interactive transcript SAS approval (`"qr_512_with_interactive_sas"`).
    Qr512WithInteractiveSas,
    /// Pre-encapsulation commit-then-reveal paired with interactive transcript SAS approval (`"commit_then_reveal_with_interactive_sas"`).
    CommitThenRevealWithInteractiveSas,
}

/// Closed sum classifying raw untrusted setting keys ahead of admission (`XA-01`, `ST-01`, `ST-03`, `ST-08`, `FF-04`).
///
/// # Examples
///
/// ```
/// // Covers: ST-01, ST-03@v2, ST-08, XA-01, FF-04, LC-03, LC-11, S40, X31, X33, XA-11, BRANCH-KEY-CLASSIFY-CEILING-EXCEEDED, BRANCH-KEY-CLASSIFY-FORBIDDEN-SETTING, BRANCH-KEY-CLASSIFY-PROTOCOL-FIXED, BRANCH-KEY-CLASSIFY-SECRET-PATTERN, BRANCH-KEY-CLASSIFY-DECLARED-SETTING, BRANCH-KEY-CLASSIFY-UNKNOWN, BRANCH-KEY-CLASSIFY-TARGET-KIND-PROJECTION
/// // Contract: SettingsAdmissionKeyClassification::classify checks key byte ceiling first, then forbidden settings, protocol-fixed fields, secret patterns, declared settings, and unknown keys, with target_kind projecting bijectively.
/// // Arrange: one oversized key, one forbidden setting name, one protocol-fixed field name, one secret key name, one declared setting name, and one unrecognized key.
/// // Act: classify each key via SettingsAdmissionKeyClassification::classify and project target_kind().
/// // Assert: each key lands in its exact closed classification variant and matching SettingsAdmissionTargetKind.
/// use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
/// use settings_catalogue::admission::{
///     MAX_SETTING_KEY_BYTES, SecretKeyPatternKind, SettingsAdmissionKeyClassification,
///     SettingsAdmissionTargetKind,
/// };
/// use settings_catalogue::declaration::{
///     ForbiddenSettingKind, ProtocolFixedFieldKind, SettingIdentifier,
/// };
///
/// // Arrange
/// let oversized = "k".repeat(MAX_SETTING_KEY_BYTES + 1);
///
/// // Act
/// let ceiling = SettingsAdmissionKeyClassification::classify(&oversized);
/// let forbidden = SettingsAdmissionKeyClassification::classify("disable_hard_zeroization");
/// let fixed = SettingsAdmissionKeyClassification::classify("piece_group_size");
/// let secret = SettingsAdmissionKeyClassification::classify("holder_seed");
/// let declared = SettingsAdmissionKeyClassification::classify("cache_only_mode");
/// let unknown = SettingsAdmissionKeyClassification::classify("no_such_setting");
///
/// // Assert
/// assert_eq!(
///     ceiling,
///     SettingsAdmissionKeyClassification::KeyCeilingExceeded {
///         actual_bytes: MAX_SETTING_KEY_BYTES + 1,
///     }
/// );
/// assert_eq!(ceiling.target_kind(), SettingsAdmissionTargetKind::KeyCeilingExceeded);
/// assert_eq!(
///     forbidden,
///     SettingsAdmissionKeyClassification::ForbiddenSetting(
///         ForbiddenSettingKind::DisableHardZeroization,
///     )
/// );
/// assert_eq!(forbidden.target_kind(), SettingsAdmissionTargetKind::ForbiddenSetting);
/// assert_eq!(
///     fixed,
///     SettingsAdmissionKeyClassification::ProtocolFixedField(
///         ProtocolFixedFieldKind::PieceGroupSize,
///     )
/// );
/// assert_eq!(fixed.target_kind(), SettingsAdmissionTargetKind::ProtocolFixedField);
/// assert_eq!(
///     secret,
///     SettingsAdmissionKeyClassification::SecretKeyPattern {
///         pattern: SecretKeyPatternKind::HolderSeed,
///         material_kind: Some(SecretMaterialKind::HolderSeed),
///         custody_class: Some(SecretCustodyClass::CustodyProtected),
///     }
/// );
/// assert_eq!(secret.target_kind(), SettingsAdmissionTargetKind::SecretKeyPattern);
/// assert_eq!(
///     declared,
///     SettingsAdmissionKeyClassification::DeclaredSetting(SettingIdentifier::CacheOnlyMode)
/// );
/// assert_eq!(declared.target_kind(), SettingsAdmissionTargetKind::DeclaredSetting);
/// assert_eq!(unknown, SettingsAdmissionKeyClassification::UnknownKey);
/// assert_eq!(unknown.target_kind(), SettingsAdmissionTargetKind::UnknownKey);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsAdmissionKeyClassification {
    /// Canonical declared catalogue setting identifier.
    DeclaredSetting(SettingIdentifier),
    /// Protocol-fixed or hash-card field refused from configuration.
    ProtocolFixedField(ProtocolFixedFieldKind),
    /// Specification-forbidden setting refused unconditionally.
    ForbiddenSetting(ForbiddenSettingKind),
    /// Raw secret, key, seed, token, or credential key pattern refused fail-closed.
    SecretKeyPattern {
        /// Matched closed secret key pattern classification.
        pattern: SecretKeyPatternKind,
        /// Matching [`SecretMaterialKind`] when deterministically known.
        material_kind: Option<SecretMaterialKind>,
        /// Matching [`SecretCustodyClass`] when deterministically known.
        custody_class: Option<SecretCustodyClass>,
    },
    /// Raw key exceeded [`MAX_SETTING_KEY_BYTES`] ahead of spelling classification.
    KeyCeilingExceeded {
        /// Observed raw key byte count.
        actual_bytes: usize,
    },
    /// Empty or unrecognized key spelling.
    UnknownKey,
}
