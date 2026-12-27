//! Constants, four-slot declaration signature types, and refusal error surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use credential_store_port::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreDeclaration,
    CredentialStoreDeclarationError, CredentialStoreFinalityMode,
    CredentialStoreInnerSelectionPolicy, CredentialStoreOperationKind,
    CredentialStorePostEffectRefusalCapability, CredentialStoreSlotRelation, WrappingKeyWidthClass,
};
use protocol_products::deployment_identity::PrincipalId;

use crate::settings::MacosKeychainSettings;

/// Primary symmetric wrapping-key width class for macOS Keychain (`32`-byte `AES-256-GCM`).
pub const MACOS_KEYCHAIN_PRIMARY_WRAPPING_KEY_WIDTH: WrappingKeyWidthClass =
    WrappingKeyWidthClass::Bits256;

/// Accepted symmetric wrapping-key width classes for macOS Keychain (`256`-bit and `512`-bit).
pub const MACOS_KEYCHAIN_ACCEPTED_WRAPPING_KEY_WIDTHS: [WrappingKeyWidthClass; 2] = [
    WrappingKeyWidthClass::Bits256,
    WrappingKeyWidthClass::Bits512,
];

/// Accepted `CustodyProtected` wrapping-key secret form descriptors for macOS Keychain.
pub const MACOS_KEYCHAIN_ACCEPTED_SECRET_FORMS: [SecretFormDescriptor; 2] = [
    WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
    WrappingKeyWidthClass::Bits512.secret_form_descriptor(),
];

/// Accepted unscoped single-use wrapping-key form descriptors for macOS Keychain.
pub const MACOS_KEYCHAIN_ACCEPTED_SINGLE_USE_FORMS: [SingleUseFormDescriptor; 2] = [
    WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
    WrappingKeyWidthClass::Bits512.single_use_form_descriptor(),
];

/// Supported credential-store operations for macOS Keychain.
pub const MACOS_KEYCHAIN_SUPPORTED_OPERATIONS: [CredentialStoreOperationKind; 6] =
    CredentialStoreOperationKind::ALL;

/// Required cross-slot relations for macOS Keychain stages.
pub const MACOS_KEYCHAIN_REQUIRED_SLOT_RELATIONS: [CredentialStoreSlotRelation; 3] =
    CredentialStoreSlotRelation::ALL;

/// Inner-family selection policy for macOS Keychain (`ZeroInnerFamilySelections`).
pub const MACOS_KEYCHAIN_INNER_SELECTION_POLICY: CredentialStoreInnerSelectionPolicy =
    CredentialStoreInnerSelectionPolicy::ZeroInnerFamilySelections;

/// Fixed irreversible-effect declaration flag for macOS Keychain (`true`).
pub const MACOS_KEYCHAIN_PERFORMS_IRREVERSIBLE_EFFECT: bool = true;

/// Supported finality modes for macOS Keychain (`Compensable` and `Resumable`).
pub const MACOS_KEYCHAIN_SUPPORTED_FINALITY_MODES: [CredentialStoreFinalityMode; 2] =
    CredentialStoreFinalityMode::ALL;

/// Crash-repetition deduplication policy for macOS Keychain (`DeduplicatedBySlotId`).
pub const MACOS_KEYCHAIN_CRASH_REPETITION_POLICY: CredentialStoreCrashRepetitionPolicy =
    CredentialStoreCrashRepetitionPolicy::DeduplicatedBySlotId;

/// Fixed post-admission refusal capability flag for macOS Keychain (`true`).
pub const MACOS_KEYCHAIN_CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE: bool = true;

/// Post-effect refusal capability for macOS Keychain (`RefusalMayFollowProvisionalEffect`).
pub const MACOS_KEYCHAIN_POST_EFFECT_REFUSAL_CAPABILITY:
    CredentialStorePostEffectRefusalCapability =
    CredentialStorePostEffectRefusalCapability::RefusalMayFollowProvisionalEffect;

/// Primary settlement outcome-record version for macOS Keychain (`V1`).
pub const MACOS_KEYCHAIN_PRIMARY_OUTCOME_RECORD_VERSION: SettlementOutcomeRecordVersion =
    SettlementOutcomeRecordVersion::V1;

/// Supported settlement outcome-record versions for macOS Keychain (`[V1]`).
pub const MACOS_KEYCHAIN_SUPPORTED_OUTCOME_RECORD_VERSIONS: [SettlementOutcomeRecordVersion; 1] =
    SettlementOutcomeRecordVersion::ALL;

/// Fieldless dependency bundle for [`super::declare_macos_keychain_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareMacosKeychainMemberDeps {}

/// Parameter bundle for [`super::declare_macos_keychain_member`] holding admitted [`MacosKeychainSettings`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclareMacosKeychainMemberParams {
    /// Already-admitted macOS Keychain settings providing the namespace and principal ceiling.
    pub settings: MacosKeychainSettings,
}

/// Payload bundle for [`super::declare_macos_keychain_member`] holding the runtime holder principal allowlist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclareMacosKeychainMemberPayload {
    /// Runtime holder principal allowlist bound into the least-authority holder scope.
    pub authorized_principals: BTreeSet<PrincipalId>,
}

/// Two-arm return type for [`super::declare_macos_keychain_member`].
pub type DeclareMacosKeychainMemberReturn =
    Result<CredentialStoreDeclaration, MacosKeychainDeclarationError>;

/// Function-pointer signature for [`super::declare_macos_keychain_member`].
pub type DeclareMacosKeychainMemberFn = fn(
    &DeclareMacosKeychainMemberDeps,
    DeclareMacosKeychainMemberParams,
    DeclareMacosKeychainMemberPayload,
) -> DeclareMacosKeychainMemberReturn;

/// Secret-free uniquely owned pre-fold declaration refusal for macOS Keychain member declaration.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, BRANCH-DECLARE-HOLDER-SCOPE-REFUSED, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-DECLARATION-ERROR-SOURCE
/// // Contract: empty authorized_principals returns PortDeclaration(EmptyAuthorizedPrincipals) with secret-free Display and downcastable source().
/// // Arrange: admitted MacosKeychainSettings and an empty BTreeSet<PrincipalId>.
/// // Act: invoke declare_macos_keychain_member, format Display, and downcast Error::source().
/// // Assert: error equals PortDeclaration(EmptyAuthorizedPrincipals), Display is non-empty, and source() downcasts to EmptyAuthorizedPrincipals.
/// use std::collections::BTreeSet;
/// use std::error::Error;
/// use adapter_credential_store_macos_keychain::declaration::{
///     DeclareMacosKeychainMemberDeps, DeclareMacosKeychainMemberParams,
///     DeclareMacosKeychainMemberPayload, MacosKeychainDeclarationError,
///     declare_macos_keychain_member,
/// };
/// use adapter_credential_store_macos_keychain::settings::{
///     AdmitMacosKeychainSettingsBytesDeps, AdmitMacosKeychainSettingsBytesParams,
///     MacosKeychainSettingsError, admit_macos_keychain_settings_bytes,
/// };
/// use credential_store_port::declaration::CredentialStoreDeclarationError;
///
/// // Arrange
/// let settings = admit_macos_keychain_settings_bytes(
///     &AdmitMacosKeychainSettingsBytesDeps {},
///     AdmitMacosKeychainSettingsBytesParams {},
///     br#"{"schema_version":"v1"}"#,
/// )?;
///
/// // Act
/// let result = declare_macos_keychain_member(
///     &DeclareMacosKeychainMemberDeps {},
///     DeclareMacosKeychainMemberParams { settings },
///     DeclareMacosKeychainMemberPayload {
///         authorized_principals: BTreeSet::new(),
///     },
/// );
///
/// // Assert
/// assert_eq!(
///     result,
///     Err(MacosKeychainDeclarationError::PortDeclaration(
///         CredentialStoreDeclarationError::EmptyAuthorizedPrincipals
///     ))
/// );
/// let Err(err) = result else {
///     unreachable!("empty authorized principals must be refused");
/// };
/// assert!(!err.to_string().is_empty());
/// let source = err.source().and_then(|s| s.downcast_ref::<CredentialStoreDeclarationError>());
/// assert_eq!(source, Some(&CredentialStoreDeclarationError::EmptyAuthorizedPrincipals));
/// Ok::<(), MacosKeychainSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacosKeychainDeclarationError {
    /// Runtime holder principal count exceeded the admitted `MacosKeychainSettings::max_authorized_principals()` ceiling.
    AuthorizedPrincipalsExceedConfiguredMaximum {
        /// Observed number of runtime holder principals supplied.
        actual_count: usize,
        /// Configured inclusive maximum from `MacosKeychainSettings::max_authorized_principals()`.
        configured_max_count: usize,
    },
    /// Port-level holder-scope or declaration validation refused the inputs.
    PortDeclaration(CredentialStoreDeclarationError),
}
