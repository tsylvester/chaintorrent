//! Public member-policy constants, four-slot declaration structs, and return/signature aliases for [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use custody_port::declaration::{
    CustodyBlobVersion, CustodyCrashRepetitionBehavior, CustodyFinalityMode, CustodyIdentifier,
    CustodyMemberDeclaration, CustodyOperationKind,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::settings::KeyringCustodySettings;

/// Fixed persistent keyring custody member identifier (`"keyring"`, wire code `1_u8`, `IW-02`).
pub const KEYRING_CUSTODY_IDENTIFIER: CustodyIdentifier = CustodyIdentifier::Keyring;

/// Fixed keyring custody-blob emitted format version (`"v1"`, wire code `1_u8`, additive framing, `IW-02`).
pub const KEYRING_EMITTED_BLOB_VERSION: CustodyBlobVersion = CustodyBlobVersion::V1;

/// Fixed additive-versioned data-only settlement outcome record version emitted by keyring custody.
pub const KEYRING_EMITTED_OUTCOME_RECORD_VERSION: SettlementOutcomeRecordVersion =
    SettlementOutcomeRecordVersion::V1;

/// Fixed keyring lease-fenced crash-repetition deduplication behavior by `StageIdempotencyKey` and blob identity.
pub const KEYRING_CRASH_REPETITION_BEHAVIOR: CustodyCrashRepetitionBehavior =
    CustodyCrashRepetitionBehavior::DeduplicatedByKeyAndBlobIdentity;

/// Fixed leaf-adapter inner-family selection flag (`false`; inner ports are selected and wired solely by the composition root).
pub const KEYRING_HAS_FIXED_INNER_FAMILY_SELECTIONS: bool = false;

/// Finality modes supported by `adapter-custody-keyring` in strictly ascending `Ord` and `wire_code` order (`Compensable`, `Resumable`).
pub const KEYRING_SUPPORTED_FINALITY_MODES: [CustodyFinalityMode; 2] = [
    CustodyFinalityMode::Compensable,
    CustodyFinalityMode::Resumable,
];

/// Custody operations supported on `DeviceRole::Root` in strictly ascending `Ord` and `wire_code` order (`1_u8..=9_u8`).
pub const KEYRING_ROOT_SUPPORTED_OPERATIONS: [CustodyOperationKind; 9] = CustodyOperationKind::ALL;

/// Custody operations supported on `DeviceRole::Reader` in strictly ascending `Ord` and `wire_code` order (excluding `Root`-confined operations per `IW-04` and `IW-05`).
pub const KEYRING_READER_SUPPORTED_OPERATIONS: [CustodyOperationKind; 6] = [
    CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
    CustodyOperationKind::PersistEntitlementEnvelope,
    CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
    CustodyOperationKind::FinalizeVerifiedUpgrade,
    CustodyOperationKind::PurgeRevokedDeviceCustody,
    CustodyOperationKind::ReadCustodiedMaterial,
];

/// Signing schemes supported on `DeviceRole::Root` in strictly ascending `Ord` order (`IW-02`, `IW-05`).
pub const KEYRING_ROOT_SIGNING_SCHEMES: [SignatureSchemeId; 8] = SignatureSchemeId::ALL;

/// Signing schemes supported on `DeviceRole::Reader` (confined to per-device `ML-DSA-87` signers per `IW-02` and `IW-05`).
pub const KEYRING_READER_SIGNING_SCHEMES: [SignatureSchemeId; 1] = [SignatureSchemeId::MlDsa87];

/// Stateless collaborator slot for [`super::declare_keyring_custody_member`] (pure pre-fold projection with zero external ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyringDeclarationDeps {}

/// Pre-fold parameter slot for [`super::declare_keyring_custody_member`] (fieldless because all admitted policy inputs arrive in [`KeyringCustodySettings`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyringDeclarationParams {}

/// Borrowed validated pre-fold settings payload for [`super::declare_keyring_custody_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyringDeclarationPayload<'a> {
    /// Already-admitted keyring custody settings from [`crate::settings`].
    pub settings: &'a KeyringCustodySettings,
}

/// Direct infallible return type for [`super::declare_keyring_custody_member`].
pub type KeyringDeclarationReturn = CustodyMemberDeclaration;

/// Standalone function signature for [`super::declare_keyring_custody_member`].
pub type DeclareKeyringCustodyMemberFn = fn(
    &KeyringDeclarationDeps,
    KeyringDeclarationParams,
    KeyringDeclarationPayload<'_>,
) -> KeyringDeclarationReturn;
