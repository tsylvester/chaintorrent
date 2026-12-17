//! Unit tests for all fourteen infallible `TransportError` constructors (`from_member_source` and the thirteen family-refusal constructors).

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::declaration::{TransportDeclarationError, TransportIdentifier, TransportOperationKind};

use super::{
    SyntheticTransportMemberError, SyntheticTransportMemberErrorOverrides,
    TransportAlreadyClaimedDisposition, TransportAlreadyClaimedOutputErrorParamsOverrides,
    TransportDeclarationValidationRefusalParamsOverrides, TransportDisposition, TransportError,
    TransportErrorCause, TransportErrorCauseView, TransportErrorConstructorParamsOverrides,
    TransportHolderScopeRefusalParamsOverrides, TransportInputEnvelopeFormRefusalParamsOverrides,
    TransportInputSlotCapabilityRefusalParamsOverrides,
    TransportKeyPayloadMismatchErrorParamsOverrides,
    TransportLiveLeaseConflictErrorParamsOverrides, TransportLiveLeaseDisposition,
    TransportMemberSourceErrorParamsOverrides, TransportNetworkOperationKind,
    TransportObjectErrorScope, TransportOutputEnvelopeFormRefusalParamsOverrides,
    TransportPieceMerkleVerificationRefusalParamsOverrides, TransportReceiptFormMismatch,
    TransportRefusalDetail, TransportReplayedFailureDisposition,
    TransportReplayedFailureErrorParamsOverrides,
    TransportResumableTransferInterruptedParamsOverrides,
    TransportSlotRelationRefusalParamsOverrides, TransportUnselectedIdentifierDisposition,
    TransportUnselectedIdentifierErrorParamsOverrides, build_synthetic_transport_member_error,
    build_transport_already_claimed_output_error_params,
    build_transport_declaration_validation_refusal_params, build_transport_error,
    build_transport_holder_scope_refusal_params,
    build_transport_input_envelope_form_refusal_params,
    build_transport_input_slot_capability_refusal_params,
    build_transport_key_payload_mismatch_error_params,
    build_transport_live_lease_conflict_error_params, build_transport_member_source_error_params,
    build_transport_output_envelope_form_refusal_params,
    build_transport_piece_merkle_verification_refusal_params,
    build_transport_replayed_failure_error_params,
    build_transport_resumable_transfer_interrupted_params,
    build_transport_slot_relation_refusal_params,
    build_transport_unselected_identifier_error_params,
};

/// Covers: SW-01@v2, SW-06@v3, BRANCH-TRANSPORT-ERROR-INFALLIBLE-MEMBER-SOURCE
/// Contract: TransportError::from_member_source wraps a uniquely owned OpaqueTransportMemberError infallibly under the exact outer metadata and preserves reference downcasting via downcast_member_source_ref and std::error::Error::source.
/// Arrange: a SyntheticTransportMemberError wrapped via build_transport_member_source_error_params under AmbiguousInFlightFailure, StageVerifiedObjectForSeeding, and a built StageIdempotencyKey.
/// Act: construct TransportError via TransportError::from_member_source and downcast its opaque member source.
/// Assert: equals the whole expected TransportError from try_new and downcasts both downcast_member_source_ref and Error::source to Some(&expected_member).
#[test]
fn transport_error_from_member_source_constructs_infallibly_and_preserves_opaque_downcast() {
    // Arrange
    let expected_member =
        build_synthetic_transport_member_error(SyntheticTransportMemberErrorOverrides {
            label: Some("infallible_peer_timeout"),
            detail_code: Some(9001),
        });
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params =
        build_transport_member_source_error_params(TransportMemberSourceErrorParamsOverrides {
            disposition: Some(TransportDisposition::AmbiguousInFlightFailure),
            member_identifier: Some(TransportIdentifier::Rqbit),
            operation_kind: Some(Some(TransportOperationKind::StageVerifiedObjectForSeeding)),
            idempotency_key: Some(Some(key)),
            source: Some(Box::new(expected_member.clone())),
        });
    let expected_outer = build_transport_error(TransportErrorConstructorParamsOverrides {
        disposition: Some(TransportDisposition::AmbiguousInFlightFailure),
        operation_kind: Some(Some(TransportOperationKind::StageVerifiedObjectForSeeding)),
        idempotency_key: Some(Some(key)),
        cause: Some(TransportErrorCause::MemberSource {
            member_identifier: TransportIdentifier::Rqbit,
            source: Box::new(expected_member.clone()),
        }),
    });

    // Act
    let actual = TransportError::from_member_source(params);
    let downcast = actual.downcast_member_source_ref::<SyntheticTransportMemberError>();
    let std_source = actual
        .source()
        .and_then(|cause| cause.downcast_ref::<SyntheticTransportMemberError>());

    // Assert
    assert_eq!(actual, expected_outer);
    assert_eq!(downcast, Some(&expected_member));
    assert_eq!(std_source, Some(&expected_member));
} // transport_error_from_member_source_constructs_infallibly_and_preserves_opaque_downcast

/// Covers: SW-01@v2, SW-06@v3, BRANCH-TRANSPORT-ERROR-INFALLIBLE-REFUSAL-CONSTRUCTORS@v2
/// Contract: all thirteen infallible family-refusal TransportError constructors produce TransportError values identical to TransportError::try_new over the same narrowed disposition, metadata, and TransportRefusalDetail without runtime checks or field backfilling.
/// Arrange: built typed *Params records for unselected_identifier, input_envelope_form_refusal, output_envelope_form_refusal, input_slot_capability_refusal, slot_relation_refusal, holder_scope_refusal, declaration_validation_refusal, piece_merkle_verification_refusal (both CtMerkle512_4kV1 and Blake3Bao1k roots), resumable_transfer_interrupted, live_lease_conflict, key_payload_mismatch, already_claimed_single_use_output, and replayed_failure.
/// Act: invoke each infallible TransportError refusal constructor on its typed *Params struct.
/// Assert: every returned TransportError equals the whole expected outer TransportError constructed via try_new, unselected_identifier stores outer member_identifier None while projecting Some(identifier), declaration_validation_refusal exposes Error::source, and piece_merkle_verification_refusal derives commitment_scheme_id from object_scope.object_root().scheme_id().
#[test]
fn transport_error_infallible_refusal_constructors_match_validated_try_new_outcomes() {
    // Arrange
    let unselected_params = build_transport_unselected_identifier_error_params(
        TransportUnselectedIdentifierErrorParamsOverrides {
            disposition: Some(TransportUnselectedIdentifierDisposition::PreEffectFailure),
            operation_kind: Some(Some(TransportOperationKind::AcquireVerifiedPieces)),
            ..Default::default()
        },
    );
    let input_form_params = build_transport_input_envelope_form_refusal_params(
        TransportInputEnvelopeFormRefusalParamsOverrides::default(),
    );
    let output_form_params = build_transport_output_envelope_form_refusal_params(
        TransportOutputEnvelopeFormRefusalParamsOverrides::default(),
    );
    let slot_cap_params = build_transport_input_slot_capability_refusal_params(
        TransportInputSlotCapabilityRefusalParamsOverrides::default(),
    );
    let slot_rel_params = build_transport_slot_relation_refusal_params(
        TransportSlotRelationRefusalParamsOverrides::default(),
    );
    let holder_params = build_transport_holder_scope_refusal_params(
        TransportHolderScopeRefusalParamsOverrides::default(),
    );
    let decl_params = build_transport_declaration_validation_refusal_params(
        TransportDeclarationValidationRefusalParamsOverrides::default(),
    );
    let piece_ct_params = build_transport_piece_merkle_verification_refusal_params(
        TransportPieceMerkleVerificationRefusalParamsOverrides::default(),
    );
    let blake3_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        ..Default::default()
    });
    let piece_bao_params = build_transport_piece_merkle_verification_refusal_params(
        TransportPieceMerkleVerificationRefusalParamsOverrides {
            object_scope: Some(TransportObjectErrorScope::RootScopedCiphertext {
                object_root: blake3_root,
            }),
            ..Default::default()
        },
    );
    let interrupted_params = build_transport_resumable_transfer_interrupted_params(
        TransportResumableTransferInterruptedParamsOverrides {
            network_operation_kind: Some(
                TransportNetworkOperationKind::StageVerifiedObjectForSeeding,
            ),
            ..Default::default()
        },
    );
    let lease_params = build_transport_live_lease_conflict_error_params(
        TransportLiveLeaseConflictErrorParamsOverrides {
            disposition: Some(TransportLiveLeaseDisposition::AmbiguousInFlightFailure),
            ..Default::default()
        },
    );
    let key_mismatch_params = build_transport_key_payload_mismatch_error_params(
        TransportKeyPayloadMismatchErrorParamsOverrides::default(),
    );
    let claimed_params = build_transport_already_claimed_output_error_params(
        TransportAlreadyClaimedOutputErrorParamsOverrides {
            disposition: Some(TransportAlreadyClaimedDisposition::SettledPostEffectFailure),
            ..Default::default()
        },
    );
    let replayed_params = build_transport_replayed_failure_error_params(
        TransportReplayedFailureErrorParamsOverrides {
            disposition: Some(TransportReplayedFailureDisposition::ValueRefusal),
            ..Default::default()
        },
    );

    // Act
    let actual_unselected = TransportError::unselected_identifier(unselected_params);
    let actual_input_form = TransportError::input_envelope_form_refusal(input_form_params);
    let actual_output_form = TransportError::output_envelope_form_refusal(output_form_params);
    let actual_slot_cap = TransportError::input_slot_capability_refusal(slot_cap_params);
    let actual_slot_rel = TransportError::slot_relation_refusal(slot_rel_params);
    let actual_holder = TransportError::holder_scope_refusal(holder_params);
    let actual_decl = TransportError::declaration_validation_refusal(decl_params.clone());
    let actual_piece_ct =
        TransportError::piece_merkle_verification_refusal(piece_ct_params.clone());
    let actual_piece_bao =
        TransportError::piece_merkle_verification_refusal(piece_bao_params.clone());
    let actual_interrupted =
        TransportError::resumable_transfer_interrupted(interrupted_params.clone());
    let actual_lease = TransportError::live_lease_conflict(lease_params);
    let actual_key_mismatch = TransportError::key_payload_mismatch(key_mismatch_params);
    let actual_claimed = TransportError::already_claimed_single_use_output(claimed_params);
    let actual_replayed = TransportError::replayed_failure(replayed_params.clone());

    // Assert
    assert_eq!(
        actual_unselected,
        build_transport_error(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::PreEffectFailure),
            operation_kind: Some(Some(TransportOperationKind::AcquireVerifiedPieces)),
            idempotency_key: Some(None),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: None,
                detail: Box::new(TransportRefusalDetail::UnselectedIdentifier {
                    identifier: unselected_params.identifier,
                }),
            }),
        })
    );
    assert_eq!(
        actual_unselected.member_identifier(),
        Some(unselected_params.identifier)
    );
    match actual_unselected.cause() {
        TransportErrorCauseView::RefusalDetail {
            member_identifier, ..
        } => assert_eq!(member_identifier, None),
        TransportErrorCauseView::MemberSource { .. } => panic!("expected RefusalDetail"),
    }

    assert_eq!(
        actual_input_form,
        build_transport_error(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::ValueRefusal),
            operation_kind: Some(Some(
                input_form_params.forms.expected_form().operation_kind()
            )),
            idempotency_key: Some(input_form_params.idempotency_key),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: input_form_params.member_identifier,
                detail: Box::new(TransportRefusalDetail::ReceiptFormRefusal {
                    mismatch: TransportReceiptFormMismatch::InputEnvelopeForm {
                        expected_form: input_form_params.forms.expected_form(),
                        actual_form: input_form_params.forms.actual_form(),
                    },
                }),
            }),
        })
    );
    assert_eq!(
        actual_output_form,
        build_transport_error(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::ValueRefusal),
            operation_kind: Some(Some(
                output_form_params.forms.expected_form().operation_kind()
            )),
            idempotency_key: Some(output_form_params.idempotency_key),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: output_form_params.member_identifier,
                detail: Box::new(TransportRefusalDetail::ReceiptFormRefusal {
                    mismatch: TransportReceiptFormMismatch::OutputEnvelopeForm {
                        expected_form: output_form_params.forms.expected_form(),
                        actual_form: output_form_params.forms.actual_form(),
                    },
                }),
            }),
        })
    );
    assert_eq!(
        actual_slot_cap,
        build_transport_error(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::ValueRefusal),
            operation_kind: Some(slot_cap_params.operation_kind),
            idempotency_key: Some(slot_cap_params.idempotency_key),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: slot_cap_params.member_identifier,
                detail: Box::new(TransportRefusalDetail::ReceiptFormRefusal {
                    mismatch: TransportReceiptFormMismatch::InputSlotCapability {
                        slot: slot_cap_params.slot,
                        capability_field: slot_cap_params.capability_field,
                    },
                }),
            }),
        })
    );
    assert_eq!(
        actual_slot_rel,
        build_transport_error(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::ValueRefusal),
            operation_kind: Some(slot_rel_params.operation_kind),
            idempotency_key: Some(slot_rel_params.idempotency_key),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: slot_rel_params.member_identifier,
                detail: Box::new(TransportRefusalDetail::ReceiptFormRefusal {
                    mismatch: TransportReceiptFormMismatch::SlotRelation {
                        violated_relation: slot_rel_params.violated_relation,
                    },
                }),
            }),
        })
    );
    assert_eq!(
        actual_holder,
        build_transport_error(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::ValueRefusal),
            operation_kind: Some(Some(holder_params.operation_kind)),
            idempotency_key: Some(holder_params.idempotency_key),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: holder_params.member_identifier,
                detail: Box::new(TransportRefusalDetail::HolderScopeRefusal {
                    violated_field: holder_params.violated_field,
                    operation_kind: holder_params.operation_kind,
                    object_kind: holder_params.object_kind,
                    locator_kind: holder_params.locator_kind,
                    peer_dial_policy: holder_params.peer_dial_policy,
                }),
            }),
        })
    );
    assert_eq!(
        actual_decl,
        build_transport_error(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::ValueRefusal),
            operation_kind: Some(decl_params.operation_kind),
            idempotency_key: Some(decl_params.idempotency_key),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: decl_params.member_identifier,
                detail: Box::new(TransportRefusalDetail::DeclarationValidation {
                    boundary: decl_params.boundary,
                    error: decl_params.error.clone(),
                }),
            }),
        })
    );
    assert_eq!(
        actual_decl
            .source()
            .and_then(|cause| cause.downcast_ref::<TransportDeclarationError>()),
        Some(&decl_params.error)
    );
    assert_eq!(
        actual_piece_ct,
        build_transport_error(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::ValueRefusal),
            operation_kind: Some(piece_ct_params.operation_kind),
            idempotency_key: Some(piece_ct_params.idempotency_key),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: piece_ct_params.member_identifier,
                detail: Box::new(TransportRefusalDetail::PieceMerkleVerificationRefusal {
                    object_scope: piece_ct_params.object_scope,
                    commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    merkle_codec_kind: piece_ct_params.merkle_codec_kind,
                    swarm_codec_kind: piece_ct_params.swarm_codec_kind,
                    offending_piece_index: piece_ct_params.offending_piece_index,
                    reason: piece_ct_params.reason,
                }),
            }),
        })
    );
    assert_eq!(
        actual_piece_bao,
        build_transport_error(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::ValueRefusal),
            operation_kind: Some(piece_bao_params.operation_kind),
            idempotency_key: Some(piece_bao_params.idempotency_key),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: piece_bao_params.member_identifier,
                detail: Box::new(TransportRefusalDetail::PieceMerkleVerificationRefusal {
                    object_scope: piece_bao_params.object_scope,
                    commitment_scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    merkle_codec_kind: piece_bao_params.merkle_codec_kind,
                    swarm_codec_kind: piece_bao_params.swarm_codec_kind,
                    offending_piece_index: piece_bao_params.offending_piece_index,
                    reason: piece_bao_params.reason,
                }),
            }),
        })
    );
    assert_eq!(
        actual_interrupted,
        build_transport_error(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::PreEffectFailure),
            operation_kind: Some(Some(TransportOperationKind::StageVerifiedObjectForSeeding)),
            idempotency_key: Some(interrupted_params.idempotency_key),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: interrupted_params.member_identifier,
                detail: Box::new(TransportRefusalDetail::ResumableTransferInterrupted {
                    operation_kind: TransportOperationKind::StageVerifiedObjectForSeeding,
                    object_scope: interrupted_params.object_scope,
                    locator_kind: interrupted_params.locator_kind,
                    reason: interrupted_params.reason,
                    progress: interrupted_params.progress,
                }),
            }),
        })
    );
    assert_eq!(
        actual_lease,
        build_transport_error(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::AmbiguousInFlightFailure),
            operation_kind: Some(lease_params.operation_kind),
            idempotency_key: Some(Some(lease_params.idempotency_key)),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: lease_params.member_identifier,
                detail: Box::new(TransportRefusalDetail::LiveLeaseConflict {
                    idempotency_key: lease_params.idempotency_key,
                    active_fencing_token: lease_params.active_fencing_token,
                }),
            }),
        })
    );
    assert_eq!(
        actual_key_mismatch,
        build_transport_error(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::ValueRefusal),
            operation_kind: Some(key_mismatch_params.operation_kind),
            idempotency_key: Some(Some(key_mismatch_params.idempotency_key)),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: key_mismatch_params.member_identifier,
                detail: Box::new(TransportRefusalDetail::KeyPayloadMismatch {
                    idempotency_key: key_mismatch_params.idempotency_key,
                    expected_fingerprint: key_mismatch_params.fingerprints.expected_fingerprint(),
                    actual_fingerprint: key_mismatch_params.fingerprints.actual_fingerprint(),
                }),
            }),
        })
    );
    assert_eq!(
        actual_claimed,
        build_transport_error(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::SettledPostEffectFailure),
            operation_kind: Some(claimed_params.operation_kind),
            idempotency_key: Some(Some(claimed_params.idempotency_key)),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: claimed_params.member_identifier,
                detail: Box::new(TransportRefusalDetail::AlreadyClaimedSingleUseOutput {
                    idempotency_key: claimed_params.idempotency_key,
                }),
            }),
        })
    );
    assert_eq!(
        actual_replayed,
        build_transport_error(TransportErrorConstructorParamsOverrides {
            disposition: Some(TransportDisposition::ValueRefusal),
            operation_kind: Some(replayed_params.operation_kind),
            idempotency_key: Some(Some(replayed_params.idempotency_key)),
            cause: Some(TransportErrorCause::RefusalDetail {
                member_identifier: replayed_params.member_identifier,
                detail: Box::new(TransportRefusalDetail::ReplayedFailure {
                    idempotency_key: replayed_params.idempotency_key,
                    outcome: replayed_params.outcome,
                }),
            }),
        })
    );
} // transport_error_infallible_refusal_constructors_match_validated_try_new_outcomes
