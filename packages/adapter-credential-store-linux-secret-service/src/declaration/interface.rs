//! Constants, four-slot signature types, and distinct secret-free declaration error for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use credential_store_port::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreDeclaration,
    CredentialStoreDeclarationError, CredentialStoreFinalityMode, CredentialStoreIdentifier,
    CredentialStoreInnerSelectionPolicy, CredentialStoreOperationKind,
    CredentialStorePostEffectRefusalCapability, CredentialStoreSlotRelation,
};
use protocol_products::deployment_identity::PrincipalId;

use crate::settings::LinuxSecretServiceSettings;

/// Fixed operating-system credential-store member identifier for this Linux Secret Service adapter.
pub const MEMBER_IDENTIFIER: CredentialStoreIdentifier = crate::settings::MEMBER_IDENTIFIER;

/// Fixed inner-family selection policy (`ZeroInnerFamilySelections`); `idempotency-store-port` saga custody is wired at the adapter boundary.
pub const INNER_SELECTION_POLICY: CredentialStoreInnerSelectionPolicy =
    CredentialStoreInnerSelectionPolicy::ZeroInnerFamilySelections;

/// Fixed irreversible-effect declaration flag (`true` because store, rotate, finalize, compensate, and retire mutate OS keystore state).
pub const PERFORMS_IRREVERSIBLE_EFFECT: bool = true;

/// Fixed post-admission refusal/failure flag (`true` because D-Bus Secret Service and kernel keyring calls can fail after admission).
pub const CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE: bool = true;

/// Fixed cohesive set of credential-store operations supported by this Linux Secret Service adapter.
pub const SUPPORTED_OPERATIONS: [CredentialStoreOperationKind; 6] =
    CredentialStoreOperationKind::ALL;

/// Fixed finality modes supported by this adapter (`Compensable` for provisional writes, `Resumable` for finalize, compensate, and retire).
pub const SUPPORTED_FINALITY_MODES: [CredentialStoreFinalityMode; 2] =
    CredentialStoreFinalityMode::ALL;

/// Fixed cross-slot relations enforced by this adapter, including distinct rotation and retirement slots.
pub const REQUIRED_SLOT_RELATIONS: [CredentialStoreSlotRelation; 3] =
    CredentialStoreSlotRelation::ALL;

/// Fixed crash-repetition policy (`DeduplicatedBySlotId`, fenced by `WrappingKeySlotId` and monotonic `FencingToken`).
pub const CRASH_REPETITION_POLICY: CredentialStoreCrashRepetitionPolicy =
    CredentialStoreCrashRepetitionPolicy::DeduplicatedBySlotId;

/// Fixed post-effect refusal capability (`RefusalMayFollowProvisionalEffect`, requiring `Compensable` finality with saga wiring).
pub const POST_EFFECT_REFUSAL_CAPABILITY: CredentialStorePostEffectRefusalCapability =
    CredentialStorePostEffectRefusalCapability::RefusalMayFollowProvisionalEffect;

/// Primary settlement outcome-record version supported by this adapter.
pub const PRIMARY_OUTCOME_RECORD_VERSION: SettlementOutcomeRecordVersion =
    SettlementOutcomeRecordVersion::V1;

/// All settlement outcome-record versions supported by this adapter.
pub const SUPPORTED_OUTCOME_RECORD_VERSIONS: [SettlementOutcomeRecordVersion; 1] =
    SettlementOutcomeRecordVersion::ALL;

/// Fieldless collaborator bundle for [`super::declare_linux_secret_service`] (pure declaration assembly invokes zero collaborators).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareLinuxSecretServiceDeps {}

/// Fieldless policy parameter bundle for [`super::declare_linux_secret_service`] (all adapter declaration policies are fixed constants).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareLinuxSecretServiceParams {}

/// Trusted payload for [`super::declare_linux_secret_service`] pairing validated settings with authorized holder principals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclareLinuxSecretServicePayload {
    /// Validated Linux Secret Service adapter settings admitted by [`crate::settings`].
    pub settings: LinuxSecretServiceSettings,
    /// Ordered set of authorized holder principals to bind into the declaration's holder scope.
    pub authorized_principals: BTreeSet<PrincipalId>,
}

/// Two-arm return type for [`super::declare_linux_secret_service`].
pub type DeclareLinuxSecretServiceReturn =
    Result<CredentialStoreDeclaration, LinuxSecretServiceDeclarationError>;

/// Standalone function pointer type for [`super::declare_linux_secret_service`].
pub type DeclareLinuxSecretServiceFn = fn(
    &DeclareLinuxSecretServiceDeps,
    DeclareLinuxSecretServiceParams,
    DeclareLinuxSecretServicePayload,
) -> DeclareLinuxSecretServiceReturn;

/// Distinct secret-free pre-run declaration error for Linux Secret Service adapter declaration assembly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxSecretServiceDeclarationError {
    /// Port-level declaration or holder-scope validation refusal carried unchanged from [`credential_store_port::declaration`].
    PortDeclaration(CredentialStoreDeclarationError),
    /// Holder principal allowlist cardinality exceeded `LinuxSecretServiceSettings::max_authorized_principals`.
    AuthorizedPrincipalsExceedSettingsLimit {
        /// Number of principals supplied in `authorized_principals`.
        actual_count: usize,
        /// Admitted principal allowlist ceiling configured in [`LinuxSecretServiceSettings`].
        settings_max_principals: usize,
    },
}
