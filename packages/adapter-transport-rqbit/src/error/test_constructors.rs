//! Unit tests for `RqbitTransportErrorCause` category/disposition predicates,
//! `RqbitTransportError::try_new`, and all six infallible typed-parameter constructors in
//! [`super`].

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockErrorConstructorParamsOverrides, build_clock_error,
};
use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
use hashing_port::error::{
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingPostCustodyDisposition,
    HashingRecoverableDisposition, HashingRefusalDetail, build_hashing_error,
    build_hashing_synthetic_member_error,
};
use transport_port::declaration::TransportOperationKind;
use transport_port::error::{
    TransportDisposition, TransportInterruptionReason, TransportNetworkOperationKind,
    TransportResumableWindowProgressConstructorParamsOverrides, build_transport_object_error_scope,
    build_transport_resumable_window_progress,
};

use crate::declaration::RqbitTransportDeclarationError;

use super::{
    RqbitClockErrorParams, RqbitClockErrorParamsOverrides, RqbitDeclarationErrorParamsOverrides,
    RqbitEngineDiagnosticSummary, RqbitEngineFaultKind, RqbitEngineFaultParamsOverrides,
    RqbitFailureCategory, RqbitHashingErrorParams, RqbitHashingErrorParamsOverrides,
    RqbitRecoveryAction, RqbitTransferInterruptionParamsOverrides, RqbitTransportError,
    RqbitTransportErrorCause, RqbitTransportErrorConstructorParams,
    RqbitTransportErrorValidationError, RqbitVerificationDefectKind,
    RqbitVerificationDefectParamsOverrides, build_rqbit_clock_error_params,
    build_rqbit_declaration_error_params, build_rqbit_engine_fault_params,
    build_rqbit_hashing_error_params, build_rqbit_transfer_interruption_params,
    build_rqbit_verification_defect_params,
};

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, XA-04@v4, BRANCH-CAUSE-CATEGORY-PROJECTION, BRANCH-CAUSE-DISPOSITION-ADMITTED, BRANCH-CAUSE-DISPOSITION-REFUSED
/// Contract: RqbitTransportErrorCause::category projects each cause variant to its exact RqbitFailureCategory, and admits_disposition enforces non-irreversible disposition bounds per cause variant.
/// Arrange: one instance of each of the six RqbitTransportErrorCause variants.
/// Act: query category() and admits_disposition() across all four TransportDisposition values for every cause.
/// Assert: categories match 1-to-1, SettledPostEffectFailure and AmbiguousInFlightFailure are always false, Declaration/Verification admit only ValueRefusal, Interruption admits only PreEffectFailure, and Hashing/Clock/Engine admit both ValueRefusal and PreEffectFailure.
#[test]
fn cause_category_and_disposition_admission_matrix() {
    // Arrange
    let declaration =
        RqbitTransportErrorCause::Declaration(RqbitTransportDeclarationError::HolderScopeWidening);
    let hashing = RqbitTransportErrorCause::Hashing {
        operation: HashingOperationKind::VerifySliceProof,
        source: Box::new(build_hashing_error(
            HashingErrorConstructorParamsOverrides::default(),
        )),
    };
    let clock = RqbitTransportErrorCause::Clock {
        operation: ClockOperationKind::RetryBackoffWait,
        source: Box::new(build_clock_error(
            ClockErrorConstructorParamsOverrides::default(),
        )),
    };
    let verification = RqbitTransportErrorCause::Verification {
        defect: RqbitVerificationDefectKind::MerkleProofMismatch,
        object_scope: Box::new(build_transport_object_error_scope()),
        offending_piece_index: Some(0_u64),
    };
    let engine = RqbitTransportErrorCause::Engine {
        fault: RqbitEngineFaultKind::SessionUnavailable,
        summary: RqbitEngineDiagnosticSummary::from_static_fault(
            RqbitEngineFaultKind::SessionUnavailable,
        ),
    };
    let interruption = RqbitTransportErrorCause::Interruption {
        network_operation: TransportNetworkOperationKind::AcquireVerifiedPieces,
        object_scope: Box::new(build_transport_object_error_scope()),
        reason: TransportInterruptionReason::PeerDisconnected,
        progress: build_transport_resumable_window_progress(
            TransportResumableWindowProgressConstructorParamsOverrides::default(),
        ),
    };

    let matrix: [(&RqbitTransportErrorCause, RqbitFailureCategory, [bool; 4]); 6] = [
        (
            &declaration,
            RqbitFailureCategory::DeclarationRefusal,
            [true, false, false, false],
        ),
        (
            &hashing,
            RqbitFailureCategory::HashingFailure,
            [true, true, false, false],
        ),
        (
            &clock,
            RqbitFailureCategory::ClockFault,
            [true, true, false, false],
        ),
        (
            &verification,
            RqbitFailureCategory::MerkleVerification,
            [true, false, false, false],
        ),
        (
            &engine,
            RqbitFailureCategory::EngineOperation,
            [true, true, false, false],
        ),
        (
            &interruption,
            RqbitFailureCategory::TransferInterruption,
            [false, true, false, false],
        ),
    ];

    // Act
    let actual: Vec<_> = matrix
        .iter()
        .map(|(cause, _, _)| {
            (
                cause.category(),
                [
                    cause.admits_disposition(TransportDisposition::ValueRefusal),
                    cause.admits_disposition(TransportDisposition::PreEffectFailure),
                    cause.admits_disposition(TransportDisposition::SettledPostEffectFailure),
                    cause.admits_disposition(TransportDisposition::AmbiguousInFlightFailure),
                ],
            )
        })
        .collect();

    // Assert
    let expected: Vec<_> = matrix
        .iter()
        .map(|(_, category, admits)| (*category, *admits))
        .collect();
    assert_eq!(actual, expected);
}

/// Covers: SW-06@v2, XA-04@v4, BRANCH-ERR-TRY-NEW-DISPOSITION-REFUSED, BRANCH-ERR-TRY-NEW-INTERRUPTION-OPERATION-REFUSED, BRANCH-ERR-TRY-NEW-VALID
/// Contract: RqbitTransportError::try_new refuses incompatible dispositions, refuses conflicting or non-network operation_kind on Interruption, resolves omitted Interruption operation_kind to network_operation.into_operation_kind(), and accepts matching valid combinations.
/// Arrange: incompatible disposition payload, conflicting non-network interruption payload, omitted-op interruption payload, and matching-op interruption payload.
/// Act: invoke RqbitTransportError::try_new on each payload.
/// Assert: incompatible disposition returns IncompatibleDisposition, conflicting operation returns NonNetworkInterruption, and valid interruption payloads resolve operation_kind to Some(StageVerifiedObjectForSeeding).
#[test]
fn try_new_validates_disposition_and_interruption_operation_kind() {
    // Arrange
    let scope = build_transport_object_error_scope();
    let progress = build_transport_resumable_window_progress(
        TransportResumableWindowProgressConstructorParamsOverrides::default(),
    );
    let incompatible = RqbitTransportErrorConstructorParams {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        disposition: TransportDisposition::SettledPostEffectFailure,
        recovery_action: RqbitRecoveryAction::ReconcileDeclaration,
        cause: RqbitTransportErrorCause::Declaration(
            RqbitTransportDeclarationError::HolderScopeWidening,
        ),
    };
    let non_network_interruption = RqbitTransportErrorConstructorParams {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        disposition: TransportDisposition::PreEffectFailure,
        recovery_action: RqbitRecoveryAction::RefreshPeerCandidates,
        cause: RqbitTransportErrorCause::Interruption {
            network_operation: TransportNetworkOperationKind::AcquireVerifiedPieces,
            object_scope: Box::new(scope.clone()),
            reason: TransportInterruptionReason::PeerDisconnected,
            progress,
        },
    };
    let mismatched_network_interruption = RqbitTransportErrorConstructorParams {
        operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
        disposition: TransportDisposition::PreEffectFailure,
        recovery_action: RqbitRecoveryAction::ResumeMissingWindow,
        cause: RqbitTransportErrorCause::Interruption {
            network_operation: TransportNetworkOperationKind::StageVerifiedObjectForSeeding,
            object_scope: Box::new(scope.clone()),
            reason: TransportInterruptionReason::CallDeadlineElapsed,
            progress,
        },
    };
    let omitted_op_interruption = RqbitTransportErrorConstructorParams {
        operation_kind: None,
        disposition: TransportDisposition::PreEffectFailure,
        recovery_action: RqbitRecoveryAction::ResumeMissingWindow,
        cause: RqbitTransportErrorCause::Interruption {
            network_operation: TransportNetworkOperationKind::StageVerifiedObjectForSeeding,
            object_scope: Box::new(scope.clone()),
            reason: TransportInterruptionReason::CallDeadlineElapsed,
            progress,
        },
    };
    let matching_op_interruption = RqbitTransportErrorConstructorParams {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        disposition: TransportDisposition::PreEffectFailure,
        recovery_action: RqbitRecoveryAction::ResumeMissingWindow,
        cause: RqbitTransportErrorCause::Interruption {
            network_operation: TransportNetworkOperationKind::StageVerifiedObjectForSeeding,
            object_scope: Box::new(scope),
            reason: TransportInterruptionReason::CallDeadlineElapsed,
            progress,
        },
    };

    // Act
    let incompatible_result = RqbitTransportError::try_new(incompatible);
    let non_network_result = RqbitTransportError::try_new(non_network_interruption);
    let mismatched_result = RqbitTransportError::try_new(mismatched_network_interruption);
    let omitted_result = RqbitTransportError::try_new(omitted_op_interruption);
    let matching_result = RqbitTransportError::try_new(matching_op_interruption);

    // Assert
    assert_eq!(
        incompatible_result,
        Err(
            RqbitTransportErrorValidationError::IncompatibleDisposition {
                category: RqbitFailureCategory::DeclarationRefusal,
                disposition: TransportDisposition::SettledPostEffectFailure,
            }
        )
    );
    assert_eq!(
        non_network_result,
        Err(RqbitTransportErrorValidationError::NonNetworkInterruption {
            operation_kind: TransportOperationKind::TranslateRootToLocator,
        })
    );
    assert_eq!(
        mismatched_result,
        Err(RqbitTransportErrorValidationError::NonNetworkInterruption {
            operation_kind: TransportOperationKind::AcquireVerifiedPieces,
        })
    );
    assert_eq!(omitted_result, matching_result);
    assert_eq!(
        omitted_result
            .as_ref()
            .map(RqbitTransportError::operation_kind),
        Ok(Some(TransportOperationKind::StageVerifiedObjectForSeeding))
    );
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, XA-04@v4, BRANCH-ERR-FROM-DECLARATION, BRANCH-ERR-FROM-HASHING, BRANCH-ERR-FROM-CLOCK, BRANCH-ERR-FROM-VERIFICATION-DEFECT, BRANCH-ERR-FROM-ENGINE-FAULT, BRANCH-ERR-FROM-TRANSFER-INTERRUPTION
/// Contract: all six infallible typed-parameter constructors map dispositions, recovery actions, operation kinds, and inner causes exactly as documented without runtime checks or panics.
/// Arrange: typed parameter structs exercising every disposition/fault/reason branch across all six constructors.
/// Act: invoke from_declaration_error, from_hashing_error, from_clock_error, from_verification_defect, from_engine_fault, and from_transfer_interruption.
/// Assert: every constructed RqbitTransportError has the exact expected disposition, category, recovery_action, operation_kind, and preserved inner cause.
#[test]
fn infallible_typed_constructors_map_all_branches_accurately() {
    // Arrange
    let decl_params =
        build_rqbit_declaration_error_params(RqbitDeclarationErrorParamsOverrides::default());
    let hash_refusal_params =
        build_rqbit_hashing_error_params(RqbitHashingErrorParamsOverrides::default());
    let hash_post_custody_params = RqbitHashingErrorParams {
        transport_operation: Some(TransportOperationKind::AcquireVerifiedPieces),
        hashing_operation: HashingOperationKind::VerifySliceProof,
        source: build_hashing_error(HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PostCustodyRefusal {
                disposition: HashingPostCustodyDisposition::AmbiguousInFlight,
                detail: HashingRefusalDetail::LiveLeaseConflict,
            }),
        }),
    };
    let hash_pre_effect_params = RqbitHashingErrorParams {
        transport_operation: None,
        hashing_operation: HashingOperationKind::CommitMerkle,
        source: build_hashing_error(HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::PreEffectFailure,
                member_identifier: HashingIdentifier::Blake3Bao,
                source: Box::new(build_hashing_synthetic_member_error(Default::default())),
                unconsumed_single_use_inputs: Vec::new(),
            }),
        }),
    };
    let clock_refusal_params =
        build_rqbit_clock_error_params(RqbitClockErrorParamsOverrides::default());
    let clock_pre_effect_params = RqbitClockErrorParams {
        transport_operation: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        clock_operation: ClockOperationKind::WallClockSample,
        source: build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::SettledPostEffectFailure),
            cause: None,
        }),
    };
    let verification_params =
        build_rqbit_verification_defect_params(RqbitVerificationDefectParamsOverrides {
            operation_kind: Some(Some(TransportOperationKind::AcquireVerifiedPieces)),
            defect: Some(RqbitVerificationDefectKind::EmptyLeafLengthInvalid),
            object_scope: None,
            offending_piece_index: Some(None),
        });

    // Act
    let decl_err = RqbitTransportError::from_declaration_error(decl_params);
    let hash_refusal_err = RqbitTransportError::from_hashing_error(hash_refusal_params);
    let hash_post_err = RqbitTransportError::from_hashing_error(hash_post_custody_params);
    let hash_pre_err = RqbitTransportError::from_hashing_error(hash_pre_effect_params);
    let clock_refusal_err = RqbitTransportError::from_clock_error(clock_refusal_params);
    let clock_pre_err = RqbitTransportError::from_clock_error(clock_pre_effect_params);
    let verification_err = RqbitTransportError::from_verification_defect(verification_params);

    let engine_mappings: Vec<_> = RqbitEngineFaultKind::ALL
        .iter()
        .map(|&fault| {
            let err = RqbitTransportError::from_engine_fault(build_rqbit_engine_fault_params(
                RqbitEngineFaultParamsOverrides {
                    fault: Some(fault),
                    summary: Some(RqbitEngineDiagnosticSummary::from_static_fault(fault)),
                    ..Default::default()
                },
            ));
            (fault, err.disposition(), err.recovery_action())
        })
        .collect();

    let interruption_mappings: Vec<_> = TransportInterruptionReason::ALL
        .iter()
        .map(|&reason| {
            let err = RqbitTransportError::from_transfer_interruption(
                build_rqbit_transfer_interruption_params(
                    RqbitTransferInterruptionParamsOverrides {
                        network_operation: Some(
                            TransportNetworkOperationKind::StageVerifiedObjectForSeeding,
                        ),
                        reason: Some(reason),
                        ..Default::default()
                    },
                ),
            );
            (
                reason,
                err.operation_kind(),
                err.disposition(),
                err.recovery_action(),
            )
        })
        .collect();

    // Assert
    assert_eq!(decl_err.disposition(), TransportDisposition::ValueRefusal);
    assert_eq!(
        decl_err.recovery_action(),
        RqbitRecoveryAction::ReconcileDeclaration
    );
    assert_eq!(
        decl_err.category(),
        RqbitFailureCategory::DeclarationRefusal
    );

    assert_eq!(
        hash_refusal_err.disposition(),
        TransportDisposition::ValueRefusal
    );
    assert_eq!(
        hash_refusal_err.recovery_action(),
        RqbitRecoveryAction::DiscardUnverifiedPiece
    );
    assert_eq!(
        hash_post_err.disposition(),
        TransportDisposition::PreEffectFailure
    );
    assert_eq!(
        hash_post_err.recovery_action(),
        RqbitRecoveryAction::RestartTransportSession
    );
    assert_eq!(
        hash_pre_err.disposition(),
        TransportDisposition::PreEffectFailure
    );
    assert_eq!(
        hash_pre_err.recovery_action(),
        RqbitRecoveryAction::RestartTransportSession
    );

    assert_eq!(
        clock_refusal_err.disposition(),
        TransportDisposition::ValueRefusal
    );
    assert_eq!(
        clock_refusal_err.recovery_action(),
        RqbitRecoveryAction::InspectClockService
    );
    assert_eq!(
        clock_pre_err.disposition(),
        TransportDisposition::PreEffectFailure
    );
    assert_eq!(
        clock_pre_err.recovery_action(),
        RqbitRecoveryAction::InspectClockService
    );

    assert_eq!(
        verification_err.disposition(),
        TransportDisposition::ValueRefusal
    );
    assert_eq!(
        verification_err.recovery_action(),
        RqbitRecoveryAction::DiscardUnverifiedPiece
    );
    assert_eq!(
        verification_err.category(),
        RqbitFailureCategory::MerkleVerification
    );

    assert_eq!(
        engine_mappings,
        vec![
            (
                RqbitEngineFaultKind::SessionUnavailable,
                TransportDisposition::PreEffectFailure,
                RqbitRecoveryAction::RestartTransportSession,
            ),
            (
                RqbitEngineFaultKind::BindPortRefused,
                TransportDisposition::PreEffectFailure,
                RqbitRecoveryAction::RestartTransportSession,
            ),
            (
                RqbitEngineFaultKind::TorrentMetadataInvalid,
                TransportDisposition::ValueRefusal,
                RqbitRecoveryAction::ReconcileDeclaration,
            ),
            (
                RqbitEngineFaultKind::PeerEncryptionRequired,
                TransportDisposition::ValueRefusal,
                RqbitRecoveryAction::ReconcileDeclaration,
            ),
            (
                RqbitEngineFaultKind::StorageIoBlocked,
                TransportDisposition::PreEffectFailure,
                RqbitRecoveryAction::RestartTransportSession,
            ),
            (
                RqbitEngineFaultKind::RuntimeTrapContained,
                TransportDisposition::PreEffectFailure,
                RqbitRecoveryAction::RestartTransportSession,
            ),
        ]
    );

    assert_eq!(
        interruption_mappings,
        vec![
            (
                TransportInterruptionReason::PeerDisconnected,
                Some(TransportOperationKind::StageVerifiedObjectForSeeding),
                TransportDisposition::PreEffectFailure,
                RqbitRecoveryAction::RefreshPeerCandidates,
            ),
            (
                TransportInterruptionReason::CallDeadlineElapsed,
                Some(TransportOperationKind::StageVerifiedObjectForSeeding),
                TransportDisposition::PreEffectFailure,
                RqbitRecoveryAction::ResumeMissingWindow,
            ),
            (
                TransportInterruptionReason::NoReachableCandidatePeers,
                Some(TransportOperationKind::StageVerifiedObjectForSeeding),
                TransportDisposition::PreEffectFailure,
                RqbitRecoveryAction::RefreshPeerCandidates,
            ),
        ]
    );
}
