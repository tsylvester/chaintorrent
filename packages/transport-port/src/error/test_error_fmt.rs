//! Unit tests for `TransportError` and `TransportErrorValidationError` secret-free `Display` formatting and `std::error::Error::source` chaining.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_observed_service_settlement, build_settlement_outcome_envelope,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::{PieceIndexConstructorParamsOverrides, build_piece_index};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    TransportCapabilityField, TransportDeclarationError, TransportDomain, TransportIdentifier,
    TransportInputSlot, TransportLocatorTranslationFormOverrides, TransportObjectKind,
    TransportObjectTargetFormOverrides, TransportOperationKind, TransportSlotRelation,
    TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
    build_transport_locator_translation_form, build_transport_object_target_form,
};

use super::{
    TransportDisposition, TransportErrorCause, TransportErrorConstructorParamsOverrides,
    TransportErrorDomain, TransportErrorValidationError, TransportInterruptionReason,
    TransportPieceVerificationFailureReason, TransportReceiptBoundary,
    TransportReceiptFormMismatch, TransportRefusalDetail,
    TransportResumableWindowProgressConstructorParamsOverrides, build_transport_error,
    build_transport_object_error_scope, build_transport_resumable_window_progress,
};

struct FormattedOutcome {
    rendered: String,
    expected_text: &'static str,
    source_is_none: bool,
}

/// Covers: SW-01, SW-06, BRANCH-TRANSPORT-ERROR-DISPLAY-SECRET-FREE, BRANCH-TRANSPORT-ERROR-SOURCE-DECLARATION, BRANCH-TRANSPORT-ERROR-SOURCE-NONE, BRANCH-VALIDATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: Display formats secret-free canonical diagnostics across TransportError and TransportErrorValidationError, while Error::source exposes Some(&TransportDeclarationError) on DeclarationValidation and None on all other RefusalDetail variants and on TransportErrorValidationError.
/// Arrange: MemberSource and all ten TransportRefusalDetail variants wrapped in TransportError plus all sixteen TransportErrorValidationError variants.
/// Act: format every error via to_string() and inspect Error::source() and downcast_ref.
/// Assert: MemberSource, DeclarationValidation, every non-declaration RefusalDetail TransportError, and every TransportErrorValidationError render their expected canonical secret-free Display diagnostics (omitting "SECRET_SHOULD_NOT_ECHO"), DeclarationValidation downcasts Error::source() to Some(&expected_decl_err), and non-declaration RefusalDetail variants and TransportErrorValidationError return None from Error::source().
#[test]
fn transport_error_and_validation_error_format_secret_free_diagnostics_and_expose_error_sources() {
    // Arrange
    let target_form =
        build_transport_object_target_form(TransportObjectTargetFormOverrides::default());
    let expected_decl_err = TransportDeclarationError::UnknownWireCode {
        domain: TransportDomain::ObjectKind,
        wire_code: 0_u8,
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let observed_outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
    let fp_a = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let fp_b = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0xCD_u8; 64]),
        })),
    });
    let piece_two = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(2) });

    let member_err = build_transport_error(TransportErrorConstructorParamsOverrides::default());
    let decl_transport_err = build_transport_error(TransportErrorConstructorParamsOverrides {
        cause: Some(TransportErrorCause::RefusalDetail {
            member_identifier: None,
            detail: Box::new(TransportRefusalDetail::DeclarationValidation {
                boundary: TransportReceiptBoundary::InputEnvelope,
                error: expected_decl_err.clone(),
            }),
        }),
        ..Default::default()
    });
    let non_decl_details = [
        (
            TransportRefusalDetail::ReceiptFormRefusal {
                mismatch: TransportReceiptFormMismatch::InputEnvelopeForm {
                    expected_form: TransportTransferEnvelopeForm::AcquireVerifiedPieces {
                        target_form,
                        accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
                        swarm_codec_kind: SwarmCodecKind::FieldFrame,
                        candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
                    },
                    actual_form: TransportTransferEnvelopeForm::TranslateRootToLocator {
                        target_form,
                        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
                        emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
                    },
                },
            },
            "input envelope form refusal (expected acquire_verified_pieces, actual translate_root_to_locator)",
        ),
        (
            TransportRefusalDetail::ReceiptFormRefusal {
                mismatch: TransportReceiptFormMismatch::InputSlotCapability {
                    slot: TransportInputSlot::ObjectTarget,
                    capability_field: TransportCapabilityField::AcceptedObjectKinds,
                },
            },
            "input slot object_target capability refusal on accepted_object_kinds",
        ),
        (
            TransportRefusalDetail::ReceiptFormRefusal {
                mismatch: TransportReceiptFormMismatch::SlotRelation {
                    violated_relation: TransportSlotRelation::TargetAndOutboardShareSchemeAndRoot,
                },
            },
            "input slot relation refusal (target_and_outboard_share_scheme_and_root)",
        ),
        (
            TransportRefusalDetail::ReceiptFormRefusal {
                mismatch: TransportReceiptFormMismatch::OutputEnvelopeForm {
                    expected_form: TransportVerifiedOutputForm::StagedSeedReceipt {
                        target_form,
                        locator_kind: SwarmLocatorKind::BitTorrentV1,
                        swarm_codec_kind: SwarmCodecKind::FieldFrame,
                    },
                    actual_form: TransportVerifiedOutputForm::LocatorTranslation(
                        build_transport_locator_translation_form(
                            TransportLocatorTranslationFormOverrides::default(),
                        ),
                    ),
                },
            },
            "emitted output form refusal (expected stage_verified_object_for_seeding, actual translate_root_to_locator)",
        ),
        (
            TransportRefusalDetail::HolderScopeRefusal {
                violated_field: TransportCapabilityField::AllowedOperations,
                operation_kind: TransportOperationKind::AcquireVerifiedPieces,
                object_kind: TransportObjectKind::DeploymentCiphertext,
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                peer_dial_policy: Some(CandidatePeerPolicy::GlobalUnicastAdmitted),
            },
            "holder scope refusal on allowed_operations (operation acquire_verified_pieces, object deployment_ciphertext, locator bittorrent_v1, policy global_unicast_admitted)",
        ),
        (
            TransportRefusalDetail::HolderScopeRefusal {
                violated_field: TransportCapabilityField::AllowedOperations,
                operation_kind: TransportOperationKind::TranslateRootToLocator,
                object_kind: TransportObjectKind::DeploymentCiphertext,
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                peer_dial_policy: None,
            },
            "holder scope refusal on allowed_operations (operation translate_root_to_locator, object deployment_ciphertext, locator bittorrent_v1, policy none)",
        ),
        (
            TransportRefusalDetail::PieceMerkleVerificationRefusal {
                object_scope: build_transport_object_error_scope(),
                commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                merkle_codec_kind: MerkleCodecKind::FieldFrame,
                swarm_codec_kind: SwarmCodecKind::FieldFrame,
                offending_piece_index: Some(piece_two),
                reason: TransportPieceVerificationFailureReason::PieceSpanCoverageMismatch,
            },
            "streaming Merkle verification refusal (piece_span_coverage_mismatch) on deployment_ciphertext piece 2 under ct_merkle_512_4k_v1/field_frame/field_frame",
        ),
        (
            TransportRefusalDetail::PieceMerkleVerificationRefusal {
                object_scope: build_transport_object_error_scope(),
                commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                merkle_codec_kind: MerkleCodecKind::FieldFrame,
                swarm_codec_kind: SwarmCodecKind::FieldFrame,
                offending_piece_index: None,
                reason: TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
            },
            "streaming Merkle verification refusal (streaming_merkle_path_mismatch) on deployment_ciphertext empty root leaf under ct_merkle_512_4k_v1/field_frame/field_frame",
        ),
        (
            TransportRefusalDetail::ResumableTransferInterrupted {
                operation_kind: TransportOperationKind::AcquireVerifiedPieces,
                object_scope: build_transport_object_error_scope(),
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                reason: TransportInterruptionReason::PeerDisconnected,
                progress: build_transport_resumable_window_progress(
                    TransportResumableWindowProgressConstructorParamsOverrides::default(),
                ),
            },
            "resumable transfer interrupted (peer_disconnected) during acquire_verified_pieces on deployment_ciphertext via bittorrent_v1 (2/4 pieces verified, 2 remaining)",
        ),
        (
            TransportRefusalDetail::UnselectedIdentifier {
                identifier: TransportIdentifier::Rqbit,
            },
            "unselected transport member identifier rqbit",
        ),
        (
            TransportRefusalDetail::ReplayedFailure {
                idempotency_key: key,
                outcome: observed_outcome,
            },
            "replayed settled failure (v1, token 1)",
        ),
        (
            TransportRefusalDetail::LiveLeaseConflict {
                idempotency_key: key,
                active_fencing_token: build_fencing_token(
                    FencingTokenConstructorParamsOverrides::default(),
                ),
            },
            "live in-flight lease conflict under active fencing token 1",
        ),
        (
            TransportRefusalDetail::KeyPayloadMismatch {
                idempotency_key: key,
                expected_fingerprint: fp_a,
                actual_fingerprint: fp_b,
            },
            "stage idempotency key reused with mismatched payload fingerprint",
        ),
        (
            TransportRefusalDetail::AlreadyClaimedSingleUseOutput {
                idempotency_key: key,
            },
            "repeat claim against already-claimed single-use output slot",
        ),
    ];

    let validation_errors = [
        (
            TransportErrorValidationError::UnknownIdentifierName {
                domain: TransportErrorDomain::Disposition,
                unrecognized_name: String::from("SECRET_SHOULD_NOT_ECHO"),
            },
            "unrecognized disposition identifier spelling (22 bytes)",
        ),
        (
            TransportErrorValidationError::UnknownWireCode {
                domain: TransportErrorDomain::ReceiptBoundary,
                wire_code: 0_u8,
            },
            "unrecognized receipt_boundary wire code 0",
        ),
        (
            TransportErrorValidationError::VerifiedPieceCountExceedsTotal {
                verified_piece_count: 5,
                total_piece_count: 4,
            },
            "verified piece count 5 exceeds total piece count 4",
        ),
        (
            TransportErrorValidationError::UnexpectedMissingPieceWhenComplete {
                next_missing_piece_index: piece_two,
                total_piece_count: 4,
            },
            "unexpected next_missing_piece_index 2 on completed window of 4 pieces",
        ),
        (
            TransportErrorValidationError::MissingNextPieceIndexForIncompleteWindow {
                verified_piece_count: 1,
                total_piece_count: 4,
            },
            "missing next_missing_piece_index for incomplete window (1/4 pieces verified)",
        ),
        (
            TransportErrorValidationError::NextMissingPieceIndexOutOfRange {
                next_missing_piece_index: piece_two,
                total_piece_count: 2,
            },
            "next_missing_piece_index 2 is out of range for total piece count 2",
        ),
        (
            TransportErrorValidationError::IdenticalInputEnvelopeForms {
                form: TransportTransferEnvelopeForm::TranslateRootToLocator {
                    target_form,
                    emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
                    emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
                },
            },
            "input envelope form refusal carried identical expected and actual form for translate_root_to_locator",
        ),
        (
            TransportErrorValidationError::IdenticalOutputEnvelopeForms {
                form: TransportVerifiedOutputForm::LocatorTranslation(
                    build_transport_locator_translation_form(
                        TransportLocatorTranslationFormOverrides::default(),
                    ),
                ),
            },
            "output envelope form refusal carried identical expected and actual form for translate_root_to_locator",
        ),
        (
            TransportErrorValidationError::PieceVerificationSchemeDisagreement {
                root_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                declared_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
            "piece verification scheme disagreement (object root ct_merkle_512_4k_v1, declared blake3_bao_1k)",
        ),
        (
            TransportErrorValidationError::NonNetworkOperationCannotInterruptTransfer {
                operation_kind: TransportOperationKind::TranslateRootToLocator,
            },
            "non-network operation translate_root_to_locator cannot raise ResumableTransferInterrupted",
        ),
        (
            TransportErrorValidationError::ConflictingMemberIdentifierContext {
                outer_identifier: TransportIdentifier::Rqbit,
                detail_identifier: TransportIdentifier::Rqbit,
            },
            "outer member_identifier rqbit conflicted with UnselectedIdentifier rqbit",
        ),
        (
            TransportErrorValidationError::ReplayedFailureCarriesOutputProducts,
            "ReplayedFailure outcome envelope must carry ObservedSettlement rather than OutputProducts",
        ),
        (
            TransportErrorValidationError::IdenticalKeyPayloadFingerprints,
            "KeyPayloadMismatch carried identical expected and actual input fingerprints",
        ),
        (
            TransportErrorValidationError::IncompatibleRefusalDisposition {
                disposition: TransportDisposition::AmbiguousInFlightFailure,
                default_disposition: TransportDisposition::ValueRefusal,
            },
            "disposition ambiguous_in_flight_failure is incompatible with refusal detail (default value_refusal)",
        ),
        (
            TransportErrorValidationError::ConflictingOperationKindContext {
                outer_operation_kind: TransportOperationKind::TranslateRootToLocator,
                detail_operation_kind: TransportOperationKind::AcquireVerifiedPieces,
            },
            "outer operation_kind translate_root_to_locator conflicted with detail operation_kind acquire_verified_pieces",
        ),
        (
            TransportErrorValidationError::ConflictingIdempotencyKeyContext {
                outer_key: Box::new(key),
                detail_key: Box::new(key),
            },
            "outer idempotency_key conflicted with detail idempotency_key",
        ),
    ];

    // Act
    let member_rendered = member_err.to_string();
    let decl_rendered = decl_transport_err.to_string();
    let decl_source_downcast = decl_transport_err
        .source()
        .and_then(|cause| cause.downcast_ref::<TransportDeclarationError>())
        .cloned();
    let non_decl_outcomes: Vec<FormattedOutcome> = non_decl_details
        .into_iter()
        .map(|(detail, expected_text)| {
            let err = build_transport_error(TransportErrorConstructorParamsOverrides {
                cause: Some(TransportErrorCause::RefusalDetail {
                    member_identifier: None,
                    detail: Box::new(detail),
                }),
                ..Default::default()
            });
            FormattedOutcome {
                rendered: err.to_string(),
                expected_text,
                source_is_none: err.source().is_none(),
            }
        })
        .collect();
    let validation_outcomes: Vec<FormattedOutcome> = validation_errors
        .into_iter()
        .map(|(validation_err, expected_text)| FormattedOutcome {
            rendered: validation_err.to_string(),
            expected_text,
            source_is_none: validation_err.source().is_none(),
        })
        .collect();

    // Assert
    assert_eq!(
        member_rendered,
        "transport error (pre_effect_failure, operation acquire_verified_pieces, member rqbit): synthetic transport member error synthetic_peer_stream_reset (code 1001)"
    );
    assert!(
        decl_rendered
            .starts_with("transport error (value_refusal): declaration receipt validation refusal at input_envelope: ")
    );
    assert_eq!(decl_source_downcast, Some(expected_decl_err));

    for outcome in non_decl_outcomes {
        assert!(
            outcome.rendered.contains(outcome.expected_text),
            "rendered {:?} did not contain {:?}",
            outcome.rendered,
            outcome.expected_text
        );
        assert!(outcome.source_is_none);
    }

    for outcome in validation_outcomes {
        assert_eq!(outcome.rendered, outcome.expected_text);
        assert!(!outcome.rendered.contains("SECRET_SHOULD_NOT_ECHO"));
        assert!(outcome.source_is_none);
    }
} // transport_error_and_validation_error_format_secret_free_diagnostics_and_expose_error_sources
