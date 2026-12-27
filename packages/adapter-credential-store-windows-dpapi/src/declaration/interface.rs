//! Non-configurable declaration constants, four-slot builder types, and pre-fold declaration error for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use credential_store_port::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreDeclaration,
    CredentialStoreDeclarationError, CredentialStoreFinalityMode, CredentialStoreIdentifier,
    CredentialStoreInnerSelectionPolicy, CredentialStoreOperationKind,
    CredentialStorePostEffectRefusalCapability, CredentialStoreSlotRelation, WrappingKeyWidthClass,
};
use protocol_products::deployment_identity::PrincipalId;

use crate::settings::{ADAPTER_IDENTIFIER, WindowsDpapiSettings};

/// Fixed Windows DPAPI credential-store adapter member identifier.
pub const WINDOWS_DPAPI_IDENTIFIER: CredentialStoreIdentifier = ADAPTER_IDENTIFIER;

/// Fixed inner-family selection policy declaring zero inner family selections.
pub const WINDOWS_DPAPI_INNER_SELECTION_POLICY: CredentialStoreInnerSelectionPolicy =
    CredentialStoreInnerSelectionPolicy::ZeroInnerFamilySelections;

/// Fixed primary symmetric wrapping-key width class (`256`-bit `AES-256-GCM`).
pub const WINDOWS_DPAPI_PRIMARY_WRAPPING_KEY_WIDTH: WrappingKeyWidthClass =
    WrappingKeyWidthClass::Bits256;

/// Fixed additional symmetric wrapping-key width classes (`512`-bit `KMAC256`).
pub const WINDOWS_DPAPI_ADDITIONAL_WRAPPING_KEY_WIDTHS: [WrappingKeyWidthClass; 1] =
    [WrappingKeyWidthClass::Bits512];

/// Fixed ordered array of all supported symmetric wrapping-key width classes.
pub const WINDOWS_DPAPI_SUPPORTED_WRAPPING_KEY_WIDTHS: [WrappingKeyWidthClass; 2] =
    WrappingKeyWidthClass::ALL;

/// Fixed ordered array of all supported cohesive credential-store operations.
pub const WINDOWS_DPAPI_SUPPORTED_OPERATIONS: [CredentialStoreOperationKind; 6] =
    CredentialStoreOperationKind::ALL;

/// Fixed ordered array of all supported finality modes (`Compensable` and `Resumable`).
pub const WINDOWS_DPAPI_SUPPORTED_FINALITY_MODES: [CredentialStoreFinalityMode; 2] =
    CredentialStoreFinalityMode::ALL;

/// Fixed ordered array of all required cross-slot relations.
pub const WINDOWS_DPAPI_REQUIRED_SLOT_RELATIONS: [CredentialStoreSlotRelation; 3] =
    CredentialStoreSlotRelation::ALL;

/// Fixed crash-repetition deduplication policy for slot-addressed Windows DPAPI entries.
pub const WINDOWS_DPAPI_CRASH_REPETITION_POLICY: CredentialStoreCrashRepetitionPolicy =
    CredentialStoreCrashRepetitionPolicy::DeduplicatedBySlotId;

/// Fixed post-effect refusal capability for provisional Windows DPAPI writes (`IW-04`).
pub const WINDOWS_DPAPI_POST_EFFECT_REFUSAL_CAPABILITY: CredentialStorePostEffectRefusalCapability =
    CredentialStorePostEffectRefusalCapability::RefusalMayFollowProvisionalEffect;

/// Fixed primary settlement outcome-record version supported by this adapter.
pub const WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION: SettlementOutcomeRecordVersion =
    SettlementOutcomeRecordVersion::V1;

/// Fixed irreversible-effect declaration flag for the Windows DPAPI adapter.
pub const WINDOWS_DPAPI_PERFORMS_IRREVERSIBLE_EFFECT: bool = true;

/// Fixed post-admission refusal or failure capability flag for the Windows DPAPI adapter.
pub const WINDOWS_DPAPI_CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE: bool = true;

/// Fixed accepted custody-protected secret form descriptors (`256`-bit and `512`-bit wrapping keys; excludes memory-only material under `IW-04` and `CR-07`).
pub const WINDOWS_DPAPI_ACCEPTED_SECRET_FORMS: [SecretFormDescriptor; 2] = [
    WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
    WrappingKeyWidthClass::Bits512.secret_form_descriptor(),
];

/// Fixed accepted unscoped single-use form descriptors over [`WINDOWS_DPAPI_ACCEPTED_SECRET_FORMS`].
pub const WINDOWS_DPAPI_ACCEPTED_SINGLE_USE_FORMS: [SingleUseFormDescriptor; 2] = [
    WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
    WrappingKeyWidthClass::Bits512.single_use_form_descriptor(),
];

/// Fieldless collaborator slot for Windows DPAPI declaration construction (invokes no external port).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, BRANCH-DECLARATION-EMPTY-SLOTS
/// // Contract: BuildWindowsDpapiDeclarationDeps::empty and BuildWindowsDpapiDeclarationParams::empty construct the fieldless four-slot values without deriving Default.
/// // Arrange: no input arguments.
/// // Act: invoke BuildWindowsDpapiDeclarationDeps::empty() and BuildWindowsDpapiDeclarationParams::empty().
/// // Assert: constructed values equal their fieldless struct literals.
/// use adapter_credential_store_windows_dpapi::declaration::{
///     BuildWindowsDpapiDeclarationDeps, BuildWindowsDpapiDeclarationParams,
/// };
///
/// // Arrange
/// let expected_deps = BuildWindowsDpapiDeclarationDeps {};
/// let expected_params = BuildWindowsDpapiDeclarationParams {};
///
/// // Act
/// let deps = BuildWindowsDpapiDeclarationDeps::empty();
/// let params = BuildWindowsDpapiDeclarationParams::empty();
///
/// // Assert
/// assert_eq!(deps, expected_deps);
/// assert_eq!(params, expected_params);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildWindowsDpapiDeclarationDeps {}

/// Fieldless parameter slot for Windows DPAPI declaration construction (all adapter capabilities are fixed constants).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildWindowsDpapiDeclarationParams {}

/// Input payload carrying admitted [`WindowsDpapiSettings`] and the caller-supplied holder principal allowlist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildWindowsDpapiDeclarationPayload {
    /// Validated Windows DPAPI settings supplying keystore namespace and least-authority principal ceiling.
    pub settings: WindowsDpapiSettings,
    /// Caller-supplied ordered holder principal allowlist bounded by `settings.max_authorized_principals()`.
    pub authorized_principals: BTreeSet<PrincipalId>,
}

/// Success arm type for Windows DPAPI declaration construction.
pub type BuildWindowsDpapiDeclarationSuccessReturn = CredentialStoreDeclaration;

/// Error arm type for Windows DPAPI declaration construction.
pub type BuildWindowsDpapiDeclarationErrorReturn = WindowsDpapiDeclarationError;

/// Two-arm return type for [`super::build_windows_dpapi_declaration`].
pub type BuildWindowsDpapiDeclarationReturn =
    Result<BuildWindowsDpapiDeclarationSuccessReturn, BuildWindowsDpapiDeclarationErrorReturn>;

/// Standalone function-pointer alias for [`super::build_windows_dpapi_declaration`].
pub type BuildWindowsDpapiDeclarationFn = fn(
    &BuildWindowsDpapiDeclarationDeps,
    BuildWindowsDpapiDeclarationParams,
    BuildWindowsDpapiDeclarationPayload,
) -> BuildWindowsDpapiDeclarationReturn;

/// Distinct secret-free pre-fold refusal raised when constructing a Windows DPAPI [`CredentialStoreDeclaration`] (`IW-04`, `CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsDpapiDeclarationError {
    /// Caller-supplied `authorized_principals` count exceeded `settings.max_authorized_principals()`.
    AuthorizedPrincipalsExceedSettingsLimit {
        /// Observed number of authorized holder principals supplied by the caller.
        actual_count: usize,
        /// Maximum number of authorized holder principals admitted by [`WindowsDpapiSettings`].
        max_allowed_by_settings: usize,
    },
    /// Underlying [`credential_store_port::declaration::CredentialStoreHolderScope::try_new`] refusal preserved unchanged.
    HolderScope(CredentialStoreDeclarationError),
}
