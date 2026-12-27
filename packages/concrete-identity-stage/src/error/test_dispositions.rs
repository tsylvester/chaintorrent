//! Unit tests covering `IdentityLifecycleError::disposition` across all 15 direct inner ports, all 9 `QuorumViewError` variants, declaration/policy refusals, and all 5 concrete-local refusal enums.

use at_rest_cipher_port::error::{
    AtRestCipherDisposition, AtRestCipherErrorConstructorParamsOverrides,
    build_at_rest_cipher_error,
};
use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsErrorCause, ChainFormsErrorParamsOverrides,
    ChainFormsFailureClassification, ChainFormsInputSlot, ChainFormsRefusalDetail,
    build_chain_forms_error,
};
use chain_port::declaration::ChainOperation;
use chain_port::error::{
    ChainError, ChainErrorInvariantViolation, ChainValidErrorParamsOverrides,
    build_chain_valid_error_params,
};
use chain_port::ledger_views::{
    ChainIdentifier, ChainLedgerViewError, ChainLedgerViewsDomain, SettlementReferenceOverrides,
    build_settlement_reference,
};
use chain_port::quorum_view::{
    BackwardClockRegressionDetail, LicenseWindowClampedExpiredDetail, QuorumViewError,
    QuorumViewValidationError,
};
use clock_port::declaration::ClockDeclarationError;
use clock_port::error::{
    ClockDisposition, ClockErrorConstructorParamsOverrides, build_clock_error,
};
use custody_port::error::{CustodyDisposition, CustodyErrorOverrides, build_custody_error};
use entropy_port::error::{
    EntropyDisposition, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use envelope_port::error::{
    EnvelopeDisposition, EnvelopeErrorConstructorParamsOverrides, build_envelope_error,
};
use hashing_port::declaration::HashingIdentifier;
use hashing_port::error::{
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingRecoverableDisposition,
    build_hashing_error, build_hashing_synthetic_member_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use identity_port::error::{
    IdentityError, IdentityNonRecoverableDisposition,
    IdentityNonRecoverableMemberSourceErrorParamsOverrides,
    build_identity_non_recoverable_member_source_error_params,
};
use identity_stage_port::acceptance::IdentityStageCompositionRefusal;
use identity_stage_port::declaration::{IdentityStageDeclarationError, IdentityStageOperationKind};
use identity_stage_port::error::IdentityStageDisposition;
use kdf_port::error::{KdfDisposition, KdfErrorConstructorParamsOverrides, build_kdf_error};
use pairing_stage_port::error::{
    PairingPostCustodyDisposition, PairingPostCustodyMemberErrorParamsOverrides,
    build_post_custody_member_pairing_stage_error,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{
    EntitlementIdConstructorParamsOverrides, build_entitlement_id,
};
use signature_port::error::{
    SignatureDisposition, SignatureErrorConstructorParamsOverrides, build_signature_error,
};
use submission_port::error::{
    SubmissionDisposition, SubmissionErrorOverrides, build_sample_submission_member_error,
    build_submission_error,
};
use wallet_port::error::{
    WalletDisposition, WalletErrorConstructorParamsOverrides, build_wallet_error,
};

use crate::declaration::AccountLifecycleDeclarationError;

use super::{
    BackupPolicyRefusal, BackupVerificationPhase, IdentityLifecycleError, LifecycleStageRefusal,
    OfflineKitRefusal, RecoveryBundleRefusal, RestoreFsmRefusal,
};

/// Covers: IW-01, IW-02, IW-04, IW-05, IW-07, XA-04, X33, BRANCH-DISPOSITION-INNER-PORT-DIRECT
/// Contract: All 15 direct inner-port variants project their 4-arm inner dispositions 1-to-1 onto IdentityStageDisposition.
/// Arrange: inner-port errors spanning ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure across all 15 direct inner ports.
/// Act: query disposition() on each wrapped IdentityLifecycleError.
/// Assert: every variant returns the exact matching IdentityStageDisposition.
#[test]
fn inner_port_errors_project_dispositions_one_to_one() {
    // Arrange
    let cases = [
        (
            IdentityLifecycleError::from(build_entropy_error(
                EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                    ..Default::default()
                },
            )),
            IdentityStageDisposition::PreEffectFailure,
        ),
        (
            IdentityLifecycleError::from(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
                ..Default::default()
            })),
            IdentityStageDisposition::AmbiguousInFlightFailure,
        ),
        (
            IdentityLifecycleError::from(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides {
                    disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
                    ..Default::default()
                },
            )),
            IdentityStageDisposition::SettledPostEffectFailure,
        ),
        (
            IdentityLifecycleError::from(build_at_rest_cipher_error(
                AtRestCipherErrorConstructorParamsOverrides {
                    disposition: Some(AtRestCipherDisposition::PreEffectFailure),
                    ..Default::default()
                },
            )),
            IdentityStageDisposition::PreEffectFailure,
        ),
        (
            IdentityLifecycleError::from(build_hashing_error(
                HashingErrorConstructorParamsOverrides {
                    origin: Some(HashingErrorOrigin::PreEffectMember {
                        disposition: HashingRecoverableDisposition::PreEffectFailure,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(build_hashing_synthetic_member_error(Default::default())),
                        unconsumed_single_use_inputs: Vec::new(),
                    }),
                },
            )),
            IdentityStageDisposition::PreEffectFailure,
        ),
        (
            IdentityLifecycleError::from(build_kdf_error(KdfErrorConstructorParamsOverrides {
                disposition: Some(KdfDisposition::SettledPostEffectFailure),
                ..Default::default()
            })),
            IdentityStageDisposition::SettledPostEffectFailure,
        ),
        (
            IdentityLifecycleError::from(build_signature_error(
                SignatureErrorConstructorParamsOverrides {
                    disposition: Some(SignatureDisposition::AmbiguousInFlightFailure),
                    ..Default::default()
                },
            )),
            IdentityStageDisposition::AmbiguousInFlightFailure,
        ),
        (
            IdentityLifecycleError::from(build_chain_forms_error(ChainFormsErrorParamsOverrides {
                classification: Some(ChainFormsFailureClassification::WithoutInputRecovery {
                    disposition: ChainFormsDisposition::PreEffectFailure,
                    cause: ChainFormsErrorCause::RefusalDetail(
                        ChainFormsRefusalDetail::ReceiptFormRefusal {
                            expected_slot: ChainFormsInputSlot::SignedIntent,
                        },
                    ),
                }),
                ..Default::default()
            })),
            IdentityStageDisposition::PreEffectFailure,
        ),
        (
            IdentityLifecycleError::from(build_envelope_error(
                EnvelopeErrorConstructorParamsOverrides {
                    disposition: Some(EnvelopeDisposition::ValueRefusal),
                    ..Default::default()
                },
            )),
            IdentityStageDisposition::ValueRefusal,
        ),
        (
            IdentityLifecycleError::from(ChainError::from_valid(build_chain_valid_error_params(
                ChainValidErrorParamsOverrides::default(),
            ))),
            IdentityStageDisposition::PreEffectFailure,
        ),
        (
            IdentityLifecycleError::from(build_custody_error(CustodyErrorOverrides {
                disposition: Some(CustodyDisposition::SettledPostEffectFailure),
                ..Default::default()
            })),
            IdentityStageDisposition::SettledPostEffectFailure,
        ),
        (
            IdentityLifecycleError::from(build_post_custody_member_pairing_stage_error(
                PairingPostCustodyMemberErrorParamsOverrides {
                    disposition: Some(PairingPostCustodyDisposition::AmbiguousInFlight),
                    ..Default::default()
                },
            )),
            IdentityStageDisposition::AmbiguousInFlightFailure,
        ),
        (
            IdentityLifecycleError::from(build_wallet_error(
                WalletErrorConstructorParamsOverrides {
                    disposition: Some(WalletDisposition::PreEffectFailure),
                    ..Default::default()
                },
            )),
            IdentityStageDisposition::PreEffectFailure,
        ),
        (
            IdentityLifecycleError::from(IdentityError::from_non_recoverable_member_source(
                build_identity_non_recoverable_member_source_error_params(
                    IdentityNonRecoverableMemberSourceErrorParamsOverrides {
                        disposition: Some(IdentityNonRecoverableDisposition::SettledPostEffect),
                        ..Default::default()
                    },
                ),
            )),
            IdentityStageDisposition::SettledPostEffectFailure,
        ),
        (
            IdentityLifecycleError::from(build_submission_error(SubmissionErrorOverrides {
                disposition: Some(SubmissionDisposition::AmbiguousInFlightFailure),
                unconsumed_signed_intent: Some(None),
                member_source: Some(Box::new(build_sample_submission_member_error(
                    Default::default(),
                ))),
                ..Default::default()
            })),
            IdentityStageDisposition::AmbiguousInFlightFailure,
        ),
    ];

    // Act
    let observed: Vec<IdentityStageDisposition> =
        cases.iter().map(|(err, _)| err.disposition()).collect();
    let expected: Vec<IdentityStageDisposition> = cases.iter().map(|(_, disp)| *disp).collect();

    // Assert
    assert_eq!(observed, expected);
} // inner_port_errors_project_dispositions_one_to_one

/// Covers: IW-05, LC-13, XA-04, X33, BRANCH-DISPOSITION-QUORUM-VIEW
/// Contract: QuorumViewError delegates Chain and Clock arms to their inner dispositions, maps BackwardClockRegression to PreEffectFailure, and maps all 6 read-only validation/ledger/invariant/declaration/idempotency/license-expiry arms to ValueRefusal.
/// Arrange: all 9 QuorumViewError variants wrapped in IdentityLifecycleError.
/// Act: evaluate disposition() on each variant.
/// Assert: Chain and Clock delegate accurately, BackwardClockRegression yields PreEffectFailure, and the remaining 6 arms yield ValueRefusal.
#[test]
fn quorum_view_error_projects_exact_dispositions_across_all_variants() {
    // Arrange
    let reference = build_settlement_reference(SettlementReferenceOverrides::default());
    let entitlement_id = build_entitlement_id(EntitlementIdConstructorParamsOverrides::default());
    let cases = [
        (
            QuorumViewError::Chain(Box::new(ChainError::from_valid(
                build_chain_valid_error_params(ChainValidErrorParamsOverrides::default()),
            ))),
            IdentityStageDisposition::PreEffectFailure,
        ),
        (
            QuorumViewError::Clock(Box::new(build_clock_error(
                ClockErrorConstructorParamsOverrides {
                    disposition: Some(ClockDisposition::SettledPostEffectFailure),
                    ..Default::default()
                },
            ))),
            IdentityStageDisposition::SettledPostEffectFailure,
        ),
        (
            QuorumViewError::BackwardClockRegression(Box::new(BackwardClockRegressionDetail {
                chain: ChainIdentifier::Base,
                operation: ChainOperation::CurrentSettlementReference,
                reference,
                reference_unix_millis: 2_000,
                evaluated_unix_millis: 1_000,
                backward_skew_millis: 1_000,
            })),
            IdentityStageDisposition::PreEffectFailure,
        ),
        (
            QuorumViewError::Validation(Box::new(
                QuorumViewValidationError::MissingStageIdempotencyKey,
            )),
            IdentityStageDisposition::ValueRefusal,
        ),
        (
            QuorumViewError::LedgerViews(Box::new(ChainLedgerViewError::UnknownWireCode {
                domain: ChainLedgerViewsDomain::ChainMember,
                wire_code: 0_u8,
            })),
            IdentityStageDisposition::ValueRefusal,
        ),
        (
            QuorumViewError::ChainInvariant(
                ChainErrorInvariantViolation::QuorumReferenceChainMismatch,
            ),
            IdentityStageDisposition::ValueRefusal,
        ),
        (
            QuorumViewError::ClockDeclaration(Box::new(ClockDeclarationError::ZeroFreshnessWindow)),
            IdentityStageDisposition::ValueRefusal,
        ),
        (
            QuorumViewError::IdempotencyPrimitives(IdempotencyPrimitiveError::ZeroCorrelationId),
            IdentityStageDisposition::ValueRefusal,
        ),
        (
            QuorumViewError::LicenseWindowClampedExpired(Box::new(
                LicenseWindowClampedExpiredDetail {
                    chain: ChainIdentifier::Base,
                    operation: ChainOperation::EvaluateAuthorization,
                    reference,
                    entitlement_id,
                    valid_until_unix_seconds: 100,
                    evaluated_unix_millis: 200_000,
                },
            )),
            IdentityStageDisposition::ValueRefusal,
        ),
    ];

    // Act
    let observed: Vec<IdentityStageDisposition> = cases
        .into_iter()
        .map(|(qv, _)| IdentityLifecycleError::from(qv).disposition())
        .collect();

    // Assert
    assert_eq!(
        observed,
        vec![
            IdentityStageDisposition::PreEffectFailure,
            IdentityStageDisposition::SettledPostEffectFailure,
            IdentityStageDisposition::PreEffectFailure,
            IdentityStageDisposition::ValueRefusal,
            IdentityStageDisposition::ValueRefusal,
            IdentityStageDisposition::ValueRefusal,
            IdentityStageDisposition::ValueRefusal,
            IdentityStageDisposition::ValueRefusal,
            IdentityStageDisposition::ValueRefusal,
        ]
    );
} // quorum_view_error_projects_exact_dispositions_across_all_variants

/// Covers: IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, LC-13, CR-07, XA-04, X33, BRANCH-DISPOSITION-DECLARATION-AND-POLICY, BRANCH-DISPOSITION-RECOVERY-BUNDLE, BRANCH-DISPOSITION-OFFLINE-KIT, BRANCH-DISPOSITION-RESTORE-FSM, BRANCH-DISPOSITION-LIFECYCLE-STAGE
/// Contract: Declaration, acceptance, backup-policy, recovery-bundle, offline-kit, restore-FSM, and lifecycle-stage variants map every refusal to its exact IdentityStageDisposition.
/// Arrange: representative and special-case variants across DeclarationPolicy, StageDeclaration, CompositionRefusal, BackupPolicy, RecoveryBundle, OfflineKit, RestoreFsm, and LifecycleStage.
/// Act: evaluate disposition() on each error.
/// Assert: every variant returns the exact documented IdentityStageDisposition.
#[test]
fn declaration_policy_and_local_refusals_classify_exact_dispositions() {
    // Arrange
    let cases = [
        (
            IdentityLifecycleError::from(
                AccountLifecycleDeclarationError::CustodyUpgradeTargetOutOfSettingsWindow {
                    target_version: 5,
                    min_version: 1,
                    max_target_version: 3,
                },
            ),
            IdentityStageDisposition::ValueRefusal,
        ),
        (
            IdentityLifecycleError::from(
                IdentityStageDeclarationError::EmptyRequiredCustodyCapabilities,
            ),
            IdentityStageDisposition::ValueRefusal,
        ),
        (
            IdentityLifecycleError::from(IdentityStageCompositionRefusal::OperationNotAccepted {
                operation: IdentityStageOperationKind::BindIdentity,
            }),
            IdentityStageDisposition::ValueRefusal,
        ),
        (
            IdentityLifecycleError::from(BackupPolicyRefusal::RoundTripVerificationFailed {
                phase: BackupVerificationPhase::ReceiptPersistence,
            }),
            IdentityStageDisposition::ValueRefusal,
        ),
        (
            IdentityLifecycleError::from(RecoveryBundleRefusal::Argon2idDerivationFailed),
            IdentityStageDisposition::PreEffectFailure,
        ),
        (
            IdentityLifecycleError::from(RecoveryBundleRefusal::AeadAuthenticationFailed),
            IdentityStageDisposition::ValueRefusal,
        ),
        (
            IdentityLifecycleError::from(OfflineKitRefusal::CompanionSheetRenderFailed),
            IdentityStageDisposition::PreEffectFailure,
        ),
        (
            IdentityLifecycleError::from(OfflineKitRefusal::InvalidBech32mEncoding),
            IdentityStageDisposition::ValueRefusal,
        ),
        (
            IdentityLifecycleError::from(RestoreFsmRefusal::QuorumPreflightHalted),
            IdentityStageDisposition::PreEffectFailure,
        ),
        (
            IdentityLifecycleError::from(RestoreFsmRefusal::OverflowBackfillInterrupted {
                chunk_index: 1,
                total_chunks: 4,
            }),
            IdentityStageDisposition::AmbiguousInFlightFailure,
        ),
        (
            IdentityLifecycleError::from(RestoreFsmRefusal::PreBindingGateRefused {
                chain_forms: SuiteChainFormsIdentifier::Evm,
            }),
            IdentityStageDisposition::ValueRefusal,
        ),
        (
            IdentityLifecycleError::from(LifecycleStageRefusal::CustodyUpgradeVerificationFailed {
                previous_version: 1,
                target_version: 2,
            }),
            IdentityStageDisposition::SettledPostEffectFailure,
        ),
        (
            IdentityLifecycleError::from(LifecycleStageRefusal::MissingInFlightCheckpoint),
            IdentityStageDisposition::ValueRefusal,
        ),
    ];

    // Act
    let observed: Vec<IdentityStageDisposition> =
        cases.iter().map(|(err, _)| err.disposition()).collect();
    let expected: Vec<IdentityStageDisposition> = cases.iter().map(|(_, disp)| *disp).collect();

    // Assert
    assert_eq!(observed, expected);
} // declaration_policy_and_local_refusals_classify_exact_dispositions
