//! Unit tests for `TransportError::try_new`, inspection, opaque member-source downcasting, and outer equality.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_observed_settlement_outcome, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    TransportCapabilityField, TransportIdentifier, TransportLocatorTranslationFormOverrides,
    TransportObjectKind, TransportObjectTargetFormOverrides, TransportOperationKind,
    TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
    build_transport_locator_translation_form, build_transport_object_target_form,
};

use super::{
    SyntheticTransportMemberError, SyntheticTransportMemberErrorOverrides, TransportDisposition,
    TransportError, TransportErrorCause, TransportErrorCauseView,
    TransportErrorConstructorParamsOverrides, TransportErrorValidationError,
    TransportInterruptionReason, TransportPieceVerificationFailureReason,
    TransportReceiptFormMismatch, TransportRefusalDetail,
    TransportResumableWindowProgressConstructorParamsOverrides,
    build_synthetic_transport_member_error, build_transport_error,
    build_transport_error_constructor_params, build_transport_object_error_scope,
    build_transport_resumable_window_progress,
};

/// Covers: SW-01@v2, SW-06@v3, BRANCH-TRANSPORT-ERROR-REFUSAL-INVARIANT-VIOLATION@v2
/// Contract: TransportError::try_new fails closed when a RefusalDetail carries identical expected/actual forms, scheme disagreement with object_root, non-network transfer interruption, or identical fingerprints on KeyPayloadMismatch.
/// Arrange: five invalid TransportErrorConstructorParams instances exercising each triggerable detail-level invariant violation.
/// Act: invoke TransportError::try_new on each invalid constructor parameter set.
/// Assert: each call returns the exact expected TransportErrorValidationError variant.
#[test]
fn transport_error_try_new_refuses_contradictory_refusal_detail_invariants() {
    // Arrange
    let target_form =
        build_transport_object_target_form(TransportObjectTargetFormOverrides::default());
    let same_input_form = TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form,
        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let same_output_form =
        TransportVerifiedOutputForm::LocatorTranslation(build_transport_locator_translation_form(
            TransportLocatorTranslationFormOverrides::default(),
        ));
    let same_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    let identical_input_params =
        build_transport_error_constructor_params(TransportErrorConstructorParamsOverrides {
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: None,
                detail: Box::new(TransportRefusalDetail::ReceiptFormRefusal {
                    mismatch: TransportReceiptFormMismatch::InputEnvelopeForm {
                        expected_form: same_input_form,
                        actual_form: same_input_form,
                    },
                }),
            }),
            ..Default::default()
        });
    let identical_output_params =
        build_transport_error_constructor_params(TransportErrorConstructorParamsOverrides {
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: None,
                detail: Box::new(TransportRefusalDetail::ReceiptFormRefusal {
                    mismatch: TransportReceiptFormMismatch::OutputEnvelopeForm {
                        expected_form: same_output_form,
                        actual_form: same_output_form,
                    },
                }),
            }),
            ..Default::default()
        });
    let scheme_disagreement_params =
        build_transport_error_constructor_params(TransportErrorConstructorParamsOverrides {
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: Some(TransportIdentifier::Rqbit),
                detail: Box::new(TransportRefusalDetail::PieceMerkleVerificationRefusal {
                    object_scope: build_transport_object_error_scope(),
                    commitment_scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    merkle_codec_kind: MerkleCodecKind::FieldFrame,
                    swarm_codec_kind: SwarmCodecKind::FieldFrame,
                    offending_piece_index: None,
                    reason: TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
                }),
            }),
            ..Default::default()
        });
    let non_network_interrupt_params =
        build_transport_error_constructor_params(TransportErrorConstructorParamsOverrides {
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: Some(TransportIdentifier::Rqbit),
                detail: Box::new(TransportRefusalDetail::ResumableTransferInterrupted {
                    operation_kind: TransportOperationKind::TranslateRootToLocator,
                    object_scope: build_transport_object_error_scope(),
                    locator_kind: SwarmLocatorKind::BitTorrentV1,
                    reason: TransportInterruptionReason::PeerDisconnected,
                    progress: build_transport_resumable_window_progress(
                        TransportResumableWindowProgressConstructorParamsOverrides::default(),
                    ),
                }),
            }),
            ..Default::default()
        });
    let identical_fp_params =
        build_transport_error_constructor_params(TransportErrorConstructorParamsOverrides {
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: None,
                detail: Box::new(TransportRefusalDetail::KeyPayloadMismatch {
                    idempotency_key: key,
                    expected_fingerprint: same_fp,
                    actual_fingerprint: same_fp,
                }),
            }),
            ..Default::default()
        });

    // Act
    let identical_input_res = TransportError::try_new(identical_input_params);
    let identical_output_res = TransportError::try_new(identical_output_params);
    let scheme_disagreement_res = TransportError::try_new(scheme_disagreement_params);
    let non_network_interrupt_res = TransportError::try_new(non_network_interrupt_params);
    let identical_fp_res = TransportError::try_new(identical_fp_params);

    // Assert
    assert_eq!(
        identical_input_res,
        Err(TransportErrorValidationError::IdenticalInputEnvelopeForms {
            form: same_input_form,
        })
    );
    assert_eq!(
        identical_output_res,
        Err(
            TransportErrorValidationError::IdenticalOutputEnvelopeForms {
                form: same_output_form,
            }
        )
    );
    assert_eq!(
        scheme_disagreement_res,
        Err(
            TransportErrorValidationError::PieceVerificationSchemeDisagreement {
                root_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                declared_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
    assert_eq!(
        non_network_interrupt_res,
        Err(
            TransportErrorValidationError::NonNetworkOperationCannotInterruptTransfer {
                operation_kind: TransportOperationKind::TranslateRootToLocator,
            }
        )
    );
    assert_eq!(
        identical_fp_res,
        Err(TransportErrorValidationError::IdenticalKeyPayloadFingerprints)
    );
} // transport_error_try_new_refuses_contradictory_refusal_detail_invariants

/// Covers: SW-01@v2, SW-06@v3, BRANCH-TRANSPORT-ERROR-DISPOSITION-OR-CONTEXT-CONFLICT
/// Contract: TransportError::try_new refuses dispositions disallowed by detail.admits_disposition and refuses explicit outer operation_kind or idempotency_key values contradicting detail.implied_operation_kind or detail.implied_idempotency_key.
/// Arrange: valid RefusalDetail payloads paired respectively with an incompatible TransportDisposition, a conflicting outer TransportOperationKind, and a conflicting outer StageIdempotencyKey.
/// Act: invoke TransportError::try_new on all three conflicting parameter sets.
/// Assert: returns IncompatibleRefusalDisposition, ConflictingOperationKindContext, and ConflictingIdempotencyKeyContext.
#[test]
fn transport_error_try_new_refuses_incompatible_disposition_and_conflicting_outer_context() {
    // Arrange
    let detail_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let outer_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x77_u8; 32]),
        ..Default::default()
    });
    let holder_detail = TransportRefusalDetail::HolderScopeRefusal {
        violated_field: TransportCapabilityField::AllowedOperations,
        operation_kind: TransportOperationKind::AcquireVerifiedPieces,
        object_kind: TransportObjectKind::DeploymentCiphertext,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        peer_dial_policy: Some(CandidatePeerPolicy::GlobalUnicastAdmitted),
    };
    let bad_disp_params =
        build_transport_error_constructor_params(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::AmbiguousInFlightFailure),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: None,
                detail: Box::new(holder_detail.clone()),
            }),
            ..Default::default()
        });
    let bad_op_params =
        build_transport_error_constructor_params(TransportErrorConstructorParamsOverrides {
            operation_kind: Some(Some(TransportOperationKind::TranslateRootToLocator)),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: None,
                detail: Box::new(holder_detail),
            }),
            ..Default::default()
        });
    let bad_key_params =
        build_transport_error_constructor_params(TransportErrorConstructorParamsOverrides {
            idempotency_key: Some(Some(outer_key)),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: None,
                detail: Box::new(TransportRefusalDetail::AlreadyClaimedSingleUseOutput {
                    idempotency_key: detail_key,
                }),
            }),
            ..Default::default()
        });

    // Act
    let bad_disp_res = TransportError::try_new(bad_disp_params);
    let bad_op_res = TransportError::try_new(bad_op_params);
    let bad_key_res = TransportError::try_new(bad_key_params);

    // Assert
    assert_eq!(
        bad_disp_res,
        Err(
            TransportErrorValidationError::IncompatibleRefusalDisposition {
                disposition: TransportDisposition::AmbiguousInFlightFailure,
                default_disposition: TransportDisposition::ValueRefusal,
            }
        )
    );
    assert_eq!(
        bad_op_res,
        Err(
            TransportErrorValidationError::ConflictingOperationKindContext {
                outer_operation_kind: TransportOperationKind::TranslateRootToLocator,
                detail_operation_kind: TransportOperationKind::AcquireVerifiedPieces,
            }
        )
    );
    assert_eq!(
        bad_key_res,
        Err(
            TransportErrorValidationError::ConflictingIdempotencyKeyContext {
                outer_key: Box::new(outer_key),
                detail_key: Box::new(detail_key),
            }
        )
    );
} // transport_error_try_new_refuses_incompatible_disposition_and_conflicting_outer_context

/// Covers: SW-01@v2, SW-06@v3, BRANCH-TRANSPORT-ERROR-MEMBER-SOURCE-VALID, BRANCH-TRANSPORT-ERROR-INSPECT-AND-DOWNCAST-MEMBER, BRANCH-TRANSPORT-ERROR-SOURCE-MEMBER
/// Contract: TransportError::try_new preserves an opaque MemberSource unchanged, exposes outer metadata and TransportErrorCauseView::MemberSource, downcasts to Some(&E) for matching member error types and None for mismatched error types, and returns Some(source) from std::error::Error::source.
/// Arrange: a SyntheticTransportMemberError wrapped in TransportErrorCause::MemberSource under PreEffectFailure, StageVerifiedObjectForSeeding, and a built StageIdempotencyKey.
/// Act: construct TransportError via try_new and query disposition, operation_kind, idempotency_key, member_identifier, cause, refusal_detail, member_source, downcast_member_source_ref, and Error::source.
/// Assert: outer fields match, refusal_detail is None, member_source is Some, cause yields TransportErrorCauseView::MemberSource downcasting to Some(&expected_member), downcast_member_source_ref::<SyntheticTransportMemberError>() and Error::source().downcast_ref yield Some(&expected_member), and downcasting to TransportErrorValidationError yields None.
#[test]
fn transport_error_member_source_constructs_inspects_and_downcasts_opaque_member_error() {
    // Arrange
    let expected_member =
        build_synthetic_transport_member_error(SyntheticTransportMemberErrorOverrides {
            label: Some("peer_wire_reset"),
            detail_code: Some(4042),
        });
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params =
        build_transport_error_constructor_params(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::PreEffectFailure),
            operation_kind: Some(Some(TransportOperationKind::StageVerifiedObjectForSeeding)),
            idempotency_key: Some(Some(key)),
            cause: Some(TransportErrorCause::MemberSource {
                member_identifier: TransportIdentifier::Rqbit,
                source: Box::new(expected_member.clone()),
            }),
        });

    // Act
    let err = TransportError::try_new(params).expect("opaque MemberSource constructs cleanly");
    let matched_downcast = err.downcast_member_source_ref::<SyntheticTransportMemberError>();
    let mismatched_downcast = err.downcast_member_source_ref::<TransportErrorValidationError>();
    let std_source_downcast = err
        .source()
        .and_then(|cause| cause.downcast_ref::<SyntheticTransportMemberError>());

    // Assert
    assert_eq!(err.disposition(), TransportDisposition::PreEffectFailure);
    assert_eq!(
        err.operation_kind(),
        Some(TransportOperationKind::StageVerifiedObjectForSeeding)
    );
    assert_eq!(err.idempotency_key(), Some(key));
    assert_eq!(err.member_identifier(), Some(TransportIdentifier::Rqbit));
    assert_eq!(err.refusal_detail(), None);
    assert!(err.member_source().is_some());
    assert_eq!(matched_downcast, Some(&expected_member));
    assert_eq!(mismatched_downcast, None);
    assert_eq!(std_source_downcast, Some(&expected_member));
    match err.cause() {
        TransportErrorCauseView::MemberSource {
            member_identifier,
            source,
        } => {
            assert_eq!(member_identifier, TransportIdentifier::Rqbit);
            assert_eq!(
                source.downcast_ref::<SyntheticTransportMemberError>(),
                Some(&expected_member)
            );
        }
        TransportErrorCauseView::RefusalDetail { .. } => {
            panic!("expected MemberSource cause view");
        }
    }
} // transport_error_member_source_constructs_inspects_and_downcasts_opaque_member_error

/// Covers: SW-01@v2, SW-06@v3, BRANCH-TRANSPORT-ERROR-REFUSAL-DETAIL-VALID, BRANCH-TRANSPORT-ERROR-INSPECT-REFUSAL-DETAIL
/// Contract: TransportError::try_new backfills operation_kind and idempotency_key from TransportRefusalDetail when omitted, projects member_identifier from UnselectedIdentifier or outer RefusalDetail context, projects ReplayedFailure over ObservedSettlementOutcome, and returns None on member-source queries.
/// Arrange: a ResumableTransferInterrupted RefusalDetail with omitted operation_kind, a LiveLeaseConflict RefusalDetail with omitted idempotency_key, a ReplayedFailure RefusalDetail carrying ObservedSettlementOutcome with omitted idempotency_key, and an UnselectedIdentifier RefusalDetail with outer member_identifier None.
/// Act: construct all four TransportError instances via try_new and inspect their accessors and TransportErrorCauseView::RefusalDetail.
/// Assert: omitted operation_kind and idempotency_key are backfilled, member_identifier projects outer context (Some(TransportIdentifier::Rqbit) or None) and Some(TransportIdentifier::Rqbit) on UnselectedIdentifier, refusal_detail and TransportErrorCauseView::RefusalDetail expose each exact detail (including ReplayedFailure over ObservedSettlementOutcome), and member_source and downcast_member_source_ref return None.
#[test]
fn transport_error_refusal_detail_backfills_implied_context_and_inspects_all_accessors() {
    // Arrange
    let interrupted_detail = TransportRefusalDetail::ResumableTransferInterrupted {
        operation_kind: TransportOperationKind::AcquireVerifiedPieces,
        object_scope: build_transport_object_error_scope(),
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        reason: TransportInterruptionReason::NoReachableCandidatePeers,
        progress: build_transport_resumable_window_progress(
            TransportResumableWindowProgressConstructorParamsOverrides::default(),
        ),
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let lease_detail = TransportRefusalDetail::LiveLeaseConflict {
        idempotency_key: key,
        active_fencing_token: build_fencing_token(FencingTokenConstructorParamsOverrides::default()),
    };
    let replayed_detail = TransportRefusalDetail::ReplayedFailure {
        idempotency_key: key,
        outcome: build_observed_settlement_outcome(
            ObservedSettlementOutcomeConstructorParamsOverrides::default(),
        ),
    };
    let unselected_detail = TransportRefusalDetail::UnselectedIdentifier {
        identifier: TransportIdentifier::Rqbit,
    };
    let interrupted_params =
        build_transport_error_constructor_params(TransportErrorConstructorParamsOverrides {
            operation_kind: Some(None),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: Some(TransportIdentifier::Rqbit),
                detail: Box::new(interrupted_detail.clone()),
            }),
            ..Default::default()
        });
    let lease_params =
        build_transport_error_constructor_params(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::AmbiguousInFlightFailure),
            idempotency_key: Some(None),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: None,
                detail: Box::new(lease_detail.clone()),
            }),
            ..Default::default()
        });
    let replayed_params =
        build_transport_error_constructor_params(TransportErrorConstructorParamsOverrides {
            idempotency_key: Some(None),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: None,
                detail: Box::new(replayed_detail.clone()),
            }),
            ..Default::default()
        });
    let unselected_params =
        build_transport_error_constructor_params(TransportErrorConstructorParamsOverrides {
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: None,
                detail: Box::new(unselected_detail.clone()),
            }),
            ..Default::default()
        });

    // Act
    let interrupted_err = TransportError::try_new(interrupted_params)
        .expect("valid interrupted detail constructs cleanly");
    let lease_err = TransportError::try_new(lease_params)
        .expect("valid lease conflict detail constructs cleanly");
    let replayed_err = TransportError::try_new(replayed_params)
        .expect("valid replayed failure detail over ObservedSettlementOutcome constructs cleanly");
    let unselected_err = TransportError::try_new(unselected_params)
        .expect("valid unselected identifier detail constructs cleanly");

    // Assert
    assert_eq!(
        interrupted_err.operation_kind(),
        Some(TransportOperationKind::AcquireVerifiedPieces)
    );
    assert_eq!(interrupted_err.idempotency_key(), None);
    assert_eq!(
        interrupted_err.member_identifier(),
        Some(TransportIdentifier::Rqbit)
    );
    assert_eq!(interrupted_err.refusal_detail(), Some(&interrupted_detail));
    assert!(interrupted_err.member_source().is_none());
    assert_eq!(
        interrupted_err.downcast_member_source_ref::<SyntheticTransportMemberError>(),
        None
    );

    assert_eq!(lease_err.idempotency_key(), Some(key));
    assert_eq!(lease_err.member_identifier(), None);
    assert_eq!(lease_err.refusal_detail(), Some(&lease_detail));

    assert_eq!(
        replayed_err.disposition(),
        TransportDisposition::SettledPostEffectFailure
    );
    assert_eq!(replayed_err.idempotency_key(), Some(key));
    assert_eq!(replayed_err.refusal_detail(), Some(&replayed_detail));

    assert_eq!(
        unselected_err.member_identifier(),
        Some(TransportIdentifier::Rqbit)
    );
    assert_eq!(unselected_err.refusal_detail(), Some(&unselected_detail));
    match unselected_err.cause() {
        TransportErrorCauseView::RefusalDetail {
            member_identifier,
            detail,
        } => {
            assert_eq!(member_identifier, None);
            assert_eq!(detail, &unselected_detail);
        }
        TransportErrorCauseView::MemberSource { .. } => {
            panic!("expected RefusalDetail cause view");
        }
    }
} // transport_error_refusal_detail_backfills_implied_context_and_inspects_all_accessors

/// Covers: SW-01@v2, SW-06@v3, BRANCH-TRANSPORT-ERROR-OUTER-EQUALITY
/// Contract: PartialEq on TransportError compares disposition, operation_kind, idempotency_key, cause arm, owned member_identifier, and TransportRefusalDetail while omitting opaque OpaqueTransportMemberError payloads.
/// Arrange: two MemberSource errors differing only in SyntheticTransportMemberError payload, a MemberSource error with a different disposition, RefusalDetail errors with identical and distinct details, and two UnselectedIdentifier RefusalDetail errors differing only in owned outer member_identifier (None versus Some).
/// Act: compare the TransportError pairs with == and !=.
/// Assert: MemberSource errors with distinct inner opaque errors and identical outer fields compare equal; differing outer metadata, cause arm, owned outer member_identifier, or refusal detail compares unequal.
#[test]
fn transport_error_outer_equality_omits_opaque_member_payload_and_compares_outer_and_refusal_fields()
 {
    // Arrange
    let member_a = build_transport_error(TransportErrorConstructorParamsOverrides {
        cause: Some(TransportErrorCause::MemberSource {
            member_identifier: TransportIdentifier::Rqbit,
            source: Box::new(build_synthetic_transport_member_error(
                SyntheticTransportMemberErrorOverrides {
                    label: Some("alpha"),
                    detail_code: Some(1),
                },
            )),
        }),
        ..Default::default()
    });
    let member_b = build_transport_error(TransportErrorConstructorParamsOverrides {
        cause: Some(TransportErrorCause::MemberSource {
            member_identifier: TransportIdentifier::Rqbit,
            source: Box::new(build_synthetic_transport_member_error(
                SyntheticTransportMemberErrorOverrides {
                    label: Some("beta"),
                    detail_code: Some(2),
                },
            )),
        }),
        ..Default::default()
    });
    let member_different_disp = build_transport_error(TransportErrorConstructorParamsOverrides {
        disposition: Some(TransportDisposition::ValueRefusal),
        cause: Some(TransportErrorCause::MemberSource {
            member_identifier: TransportIdentifier::Rqbit,
            source: Box::new(build_synthetic_transport_member_error(
                SyntheticTransportMemberErrorOverrides::default(),
            )),
        }),
        ..Default::default()
    });
    let refusal_a = build_transport_error(TransportErrorConstructorParamsOverrides {
        cause: Some(TransportErrorCause::RefusalDetail {
            member_identifier: Some(TransportIdentifier::Rqbit),
            detail: Box::new(super::build_transport_refusal_detail()),
        }),
        ..Default::default()
    });
    let refusal_a_copy = build_transport_error(TransportErrorConstructorParamsOverrides {
        cause: Some(TransportErrorCause::RefusalDetail {
            member_identifier: Some(TransportIdentifier::Rqbit),
            detail: Box::new(super::build_transport_refusal_detail()),
        }),
        ..Default::default()
    });
    let refusal_b = build_transport_error(TransportErrorConstructorParamsOverrides {
        cause: Some(TransportErrorCause::RefusalDetail {
            member_identifier: None,
            detail: Box::new(TransportRefusalDetail::UnselectedIdentifier {
                identifier: TransportIdentifier::Rqbit,
            }),
        }),
        ..Default::default()
    });
    let unselected_with_outer_member =
        build_transport_error(TransportErrorConstructorParamsOverrides {
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: Some(TransportIdentifier::Rqbit),
                detail: Box::new(TransportRefusalDetail::UnselectedIdentifier {
                    identifier: TransportIdentifier::Rqbit,
                }),
            }),
            ..Default::default()
        });

    // Act
    let same_member_diff_source = member_a == member_b;
    let diff_disposition = member_a != member_different_disp;
    let diff_cause_arm = member_a != refusal_a;
    let same_refusal = refusal_a == refusal_a_copy;
    let diff_refusal = refusal_a != refusal_b;
    let diff_outer_member_on_unselected = refusal_b != unselected_with_outer_member;

    // Assert
    assert!(same_member_diff_source);
    assert!(diff_disposition);
    assert!(diff_cause_arm);
    assert!(same_refusal);
    assert!(diff_refusal);
    assert!(diff_outer_member_on_unselected);
} // transport_error_outer_equality_omits_opaque_member_payload_and_compares_outer_and_refusal_fields
