//! Unit tests covering `failed_capability` and `safe_recovery_action` across all classification branches for [`super::IdentityLifecycleError`].

use clock_port::error::{
    ClockDisposition, ClockErrorConstructorParamsOverrides, build_clock_error,
};
use custody_port::error::{CustodyDisposition, CustodyErrorOverrides, build_custody_error};
use entropy_port::error::{
    EntropyDisposition, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use identity_stage_port::declaration::IdentityStageOperationKind;
use identity_stage_port::error::{IdentityStageFailedCapability, IdentityStageRecoveryAction};
use pairing_stage_port::error::{
    PairingPreEffectRefusalParamsOverrides, build_pairing_stage_error,
};
use wallet_port::error::{WalletErrorConstructorParamsOverrides, build_wallet_error};

use super::{
    BackupPolicyRefusal, IdentityLifecycleError, LifecycleStageRefusal, OfflineKitRefusal,
    RecoveryBundleRefusal, RestoreFsmRefusal,
};

/// Covers: IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, LC-13, CR-07, XA-04, X33, BRANCH-FAILED-CAPABILITY-EXPLICIT-SUBSYSTEM, BRANCH-FAILED-CAPABILITY-FROM-OPERATION
/// Contract: Explicit subsystem variants map to their fixed IdentityStageFailedCapability regardless of operation, while the remaining 16 variants delegate to IdentityStageFailedCapability::from_operation_kind(operation).
/// Arrange: all explicit-subsystem variants (IdempotencyStore, Wallet, PairingStage, RecoveryBundle, OfflineKit, BackupPolicy, RestoreFsm, and all 6 LifecycleStageRefusal arms) plus representative operation-delegated variants.
/// Act: evaluate failed_capability() across distinct operations.
/// Assert: explicit-subsystem variants return their exact fixed capabilities and delegated variants match IdentityStageFailedCapability::from_operation_kind(operation).
#[test]
fn failed_capability_attributes_explicit_subsystems_and_delegates_other_variants() {
    // Arrange
    let explicit_cases = [
        (
            IdentityLifecycleError::from(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides::default(),
            )),
            IdentityStageFailedCapability::IdempotencyCustody,
        ),
        (
            IdentityLifecycleError::from(LifecycleStageRefusal::MissingInFlightCheckpoint),
            IdentityStageFailedCapability::IdempotencyCustody,
        ),
        (
            IdentityLifecycleError::from(build_wallet_error(
                WalletErrorConstructorParamsOverrides::default(),
            )),
            IdentityStageFailedCapability::ExternalWalletSigning,
        ),
        (
            IdentityLifecycleError::from(build_pairing_stage_error(
                PairingPreEffectRefusalParamsOverrides::default(),
            )),
            IdentityStageFailedCapability::Q17gReaderPairing,
        ),
        (
            IdentityLifecycleError::from(RecoveryBundleRefusal::MalformedSyntax),
            IdentityStageFailedCapability::IdentityRecovery,
        ),
        (
            IdentityLifecycleError::from(OfflineKitRefusal::PlaintextHolderSeedForbidden),
            IdentityStageFailedCapability::IdentityRecovery,
        ),
        (
            IdentityLifecycleError::from(BackupPolicyRefusal::ReceiptStaleOrMissing),
            IdentityStageFailedCapability::IdentityRecovery,
        ),
        (
            IdentityLifecycleError::from(RestoreFsmRefusal::CacheOnlyModeForbidden),
            IdentityStageFailedCapability::IdentityRecovery,
        ),
        (
            IdentityLifecycleError::from(LifecycleStageRefusal::CustodyUpgradeVerificationFailed {
                previous_version: 1,
                target_version: 2,
            }),
            IdentityStageFailedCapability::CustodyInPlaceUpgrade,
        ),
        (
            IdentityLifecycleError::from(LifecycleStageRefusal::RevocationViewStale {
                observed_age_seconds: 90_000,
                max_age_seconds: 86_400,
            }),
            IdentityStageFailedCapability::RevokedDeviceLocalPurge,
        ),
        (
            IdentityLifecycleError::from(LifecycleStageRefusal::AuthorityRotationBindingDrift),
            IdentityStageFailedCapability::AuthorityRotation,
        ),
        (
            IdentityLifecycleError::from(LifecycleStageRefusal::PqRotationRequiresExistingAnchor),
            IdentityStageFailedCapability::PqKeyCommitmentRotation,
        ),
        (
            IdentityLifecycleError::from(LifecycleStageRefusal::EnvelopeKeyOverlapsWalletKey),
            IdentityStageFailedCapability::EnvelopeKeyRegistration,
        ),
    ];
    let delegated_err = IdentityLifecycleError::from(build_entropy_error(
        EntropyErrorConstructorParamsOverrides::default(),
    ));

    // Act
    let explicit_observed: Vec<IdentityStageFailedCapability> = explicit_cases
        .iter()
        .map(|(err, _)| err.failed_capability(IdentityStageOperationKind::AdmitDevice))
        .collect();
    let explicit_expected: Vec<IdentityStageFailedCapability> =
        explicit_cases.iter().map(|(_, cap)| *cap).collect();
    let delegated_bind = delegated_err.failed_capability(IdentityStageOperationKind::BindIdentity);
    let delegated_rotate =
        delegated_err.failed_capability(IdentityStageOperationKind::RotatePqKeyCommitment);

    // Assert
    assert_eq!(explicit_observed, explicit_expected);
    assert_eq!(
        delegated_bind,
        IdentityStageFailedCapability::from_operation_kind(
            IdentityStageOperationKind::BindIdentity
        )
    );
    assert_eq!(
        delegated_rotate,
        IdentityStageFailedCapability::from_operation_kind(
            IdentityStageOperationKind::RotatePqKeyCommitment
        )
    );
} // failed_capability_attributes_explicit_subsystems_and_delegates_other_variants

/// Covers: IW-02, IW-04, IW-05, IW-06, EC-04, LC-13, XA-04, X33, BRANCH-RECOVERY-ACTION-AMBIGUOUS-IN-FLIGHT, BRANCH-RECOVERY-ACTION-SETTLED-POST-EFFECT, BRANCH-RECOVERY-ACTION-PRE-EFFECT-LOCAL, BRANCH-RECOVERY-ACTION-PRE-EFFECT-INNER-PORT
/// Contract: safe_recovery_action maps ambiguous in-flight, settled post-effect, pre-effect local, and pre-effect inner-port errors to exact bypass-free IdentityStageRecoveryAction values.
/// Arrange: errors covering all 4 recovery-action branch families and every operation-sensitive arm.
/// Act: evaluate safe_recovery_action(operation) on each test case.
/// Assert: every case returns the exact documented IdentityStageRecoveryAction.
#[test]
fn safe_recovery_action_covers_all_four_classification_branches() {
    // Arrange
    let cases = [
        (
            IdentityLifecycleError::from(RestoreFsmRefusal::OverflowBackfillInterrupted {
                chunk_index: 0,
                total_chunks: 3,
            }),
            IdentityStageOperationKind::RecoverIdentity,
            IdentityStageRecoveryAction::ReconcileInFlightStage,
        ),
        (
            IdentityLifecycleError::from(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
                ..Default::default()
            })),
            IdentityStageOperationKind::BindIdentity,
            IdentityStageRecoveryAction::ReconcileInFlightStage,
        ),
        (
            IdentityLifecycleError::from(LifecycleStageRefusal::CustodyUpgradeVerificationFailed {
                previous_version: 1,
                target_version: 2,
            }),
            IdentityStageOperationKind::BindIdentity,
            IdentityStageRecoveryAction::VerifyCustodyAndRollback,
        ),
        (
            IdentityLifecycleError::from(build_custody_error(CustodyErrorOverrides {
                disposition: Some(CustodyDisposition::SettledPostEffectFailure),
                ..Default::default()
            })),
            IdentityStageOperationKind::UpgradeCustodyInPlace,
            IdentityStageRecoveryAction::VerifyCustodyAndRollback,
        ),
        (
            IdentityLifecycleError::from(build_custody_error(CustodyErrorOverrides {
                disposition: Some(CustodyDisposition::SettledPostEffectFailure),
                ..Default::default()
            })),
            IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
            IdentityStageRecoveryAction::CompleteRevokedDevicePurge,
        ),
        (
            IdentityLifecycleError::from(build_custody_error(CustodyErrorOverrides {
                disposition: Some(CustodyDisposition::SettledPostEffectFailure),
                ..Default::default()
            })),
            IdentityStageOperationKind::RotateAuthority,
            IdentityStageRecoveryAction::VerifyPrincipalAndAuthorityBindings,
        ),
        (
            IdentityLifecycleError::from(build_custody_error(CustodyErrorOverrides {
                disposition: Some(CustodyDisposition::SettledPostEffectFailure),
                ..Default::default()
            })),
            IdentityStageOperationKind::BindIdentity,
            IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan,
        ),
        (
            IdentityLifecycleError::from(RestoreFsmRefusal::ReaderRoleForbidden),
            IdentityStageOperationKind::RecoverIdentity,
            IdentityStageRecoveryAction::ReauthenticateOnRootDevice,
        ),
        (
            IdentityLifecycleError::from(LifecycleStageRefusal::RevocationViewStale {
                observed_age_seconds: 90_000,
                max_age_seconds: 86_400,
            }),
            IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
            IdentityStageRecoveryAction::CompleteRevokedDevicePurge,
        ),
        (
            IdentityLifecycleError::from(LifecycleStageRefusal::AuthorityRotationBindingDrift),
            IdentityStageOperationKind::RotateAuthority,
            IdentityStageRecoveryAction::VerifyPrincipalAndAuthorityBindings,
        ),
        (
            IdentityLifecycleError::from(RecoveryBundleRefusal::Argon2idDerivationFailed),
            IdentityStageOperationKind::RecoverIdentity,
            IdentityStageRecoveryAction::RetryAfterResolvingDependency,
        ),
        (
            IdentityLifecycleError::from(OfflineKitRefusal::CompanionSheetRenderFailed),
            IdentityStageOperationKind::RecoverIdentity,
            IdentityStageRecoveryAction::RetryAfterResolvingDependency,
        ),
        (
            IdentityLifecycleError::from(RestoreFsmRefusal::QuorumPreflightHalted),
            IdentityStageOperationKind::RecoverIdentity,
            IdentityStageRecoveryAction::RetryAfterResolvingDependency,
        ),
        (
            IdentityLifecycleError::from(RecoveryBundleRefusal::MalformedSyntax),
            IdentityStageOperationKind::RecoverIdentity,
            IdentityStageRecoveryAction::FixPlanOrReceiptForm,
        ),
        (
            IdentityLifecycleError::from(build_entropy_error(
                EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::ValueRefusal),
                    ..Default::default()
                },
            )),
            IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
            IdentityStageRecoveryAction::CompleteRevokedDevicePurge,
        ),
        (
            IdentityLifecycleError::from(build_entropy_error(
                EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::ValueRefusal),
                    ..Default::default()
                },
            )),
            IdentityStageOperationKind::RotateAuthority,
            IdentityStageRecoveryAction::VerifyPrincipalAndAuthorityBindings,
        ),
        (
            IdentityLifecycleError::from(build_entropy_error(
                EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::ValueRefusal),
                    ..Default::default()
                },
            )),
            IdentityStageOperationKind::UpgradeCustodyInPlace,
            IdentityStageRecoveryAction::VerifyCustodyAndRollback,
        ),
        (
            IdentityLifecycleError::from(build_entropy_error(
                EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::ValueRefusal),
                    ..Default::default()
                },
            )),
            IdentityStageOperationKind::BindIdentity,
            IdentityStageRecoveryAction::FixPlanOrReceiptForm,
        ),
        (
            IdentityLifecycleError::from(build_entropy_error(
                EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                    ..Default::default()
                },
            )),
            IdentityStageOperationKind::UpgradeCustodyInPlace,
            IdentityStageRecoveryAction::VerifyCustodyAndRollback,
        ),
        (
            IdentityLifecycleError::from(build_entropy_error(
                EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                    ..Default::default()
                },
            )),
            IdentityStageOperationKind::BindIdentity,
            IdentityStageRecoveryAction::RetryAfterResolvingDependency,
        ),
    ];

    // Act
    let observed: Vec<IdentityStageRecoveryAction> = cases
        .iter()
        .map(|(err, op, _)| err.safe_recovery_action(*op))
        .collect();
    let expected: Vec<IdentityStageRecoveryAction> =
        cases.iter().map(|(_, _, action)| *action).collect();

    // Assert
    assert_eq!(observed, expected);
} // safe_recovery_action_covers_all_four_classification_branches
