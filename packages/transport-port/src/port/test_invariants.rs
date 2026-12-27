//! Unit tests for `transport-port::port` cohesive operation coverage, holder-scope and pre-decode receipt gating, and post-transport streaming Merkle piece verification (`SW-01@v2`, `SW-06@v2`).

use std::collections::BTreeSet;

use protocol_products::piece_geometry::{
    PieceIndex, PieceIndexConstructorParamsOverrides, build_piece_index,
};

use crate::declaration::{
    ObjectSeedingTransferEnvelopeOverrides, PieceAcquisitionSelection,
    PieceAcquisitionTransferEnvelopeOverrides, RootToLocatorTranslationEnvelopeOverrides,
    SwarmObjectIdentity, SwarmObjectTarget, TransportCapabilityField, TransportFamilyOutput,
    TransportHolderScope, TransportHolderScopeOverrides, TransportIdentifier,
    TransportLocatorTranslationForm, TransportLocatorTranslationProductOverrides,
    TransportObjectKind, TransportObjectTargetFormOverrides, TransportOperationKind,
    TransportStagePlanParamsOverrides, TransportTransferEnvelope,
    ValidateTransportFamilyOutputParams, ValidateTransportTransferEnvelopeParams,
    VerifiedPieceAcquisitionOutputOverrides, VerifiedPieceBatchPayload,
    VerifiedSeedStagingOutputOverrides, VerifiedTransportPieceOverrides,
    build_object_seeding_transfer_envelope, build_piece_acquisition_transfer_envelope,
    build_root_to_locator_translation_envelope, build_transport_holder_scope,
    build_transport_locator_translation_product, build_transport_object_target_form,
    build_transport_stage_plan_params, build_verified_piece_acquisition_output,
    build_verified_seed_staging_output, build_verified_transport_piece,
};
use crate::error::{
    CompareInputEnvelopeFormsParams, DistinctInputEnvelopeForms, InputEnvelopeFormComparison,
    SyntheticTransportMemberError, TransportDeclarationValidationRefusalParams,
    TransportDisposition, TransportError, TransportHolderScopeRefusalParams,
    TransportInputEnvelopeFormRefusalParams, TransportInterruptionReason,
    TransportMemberSourceErrorParams, TransportNetworkOperationKind, TransportObjectErrorScope,
    TransportPieceMerkleVerificationRefusalParams, TransportPieceVerificationFailureReason,
    TransportReceiptBoundary, TransportResumableTransferInterruptedParams,
    TransportResumableWindowProgress, TransportWindowProgressParams, TransportWindowProgressState,
    VerifiedWindowPieceCount,
};

use super::test::drive_bounded_future;
use super::{
    BorrowedTransportPort, ITransportPort, SharedTransportPort, TransportPortCallFuture,
    TransportPortParams, TransportPortParamsOverrides, TransportPortPayload,
    TransportPortPayloadOverrides, build_transport_port_params, build_transport_port_payload,
};

pub(super) enum SimulatedFailureMode {
    None,
    CorruptedPieceAt(PieceIndex),
    InterruptedAfter {
        verified_count: u32,
        next_missing: PieceIndex,
        additional_beyond_floor: u64,
    },
    OpaqueMemberSource(SyntheticTransportMemberError),
}

pub(super) struct InvariantCheckingPort {
    pub(super) holder_scope: TransportHolderScope,
    pub(super) failure_mode: SimulatedFailureMode,
}

pub(super) fn error_scope_for_target(target: &SwarmObjectTarget) -> TransportObjectErrorScope {
    match target.identity() {
        SwarmObjectIdentity::DeploymentCiphertext { deployment_id } => {
            TransportObjectErrorScope::DeploymentCiphertext {
                deployment_id: deployment_id.clone(),
                object_root: target.decoded_root(),
            }
        }
        SwarmObjectIdentity::HeaderSidecar {
            deployment_id,
            parameter_set_digest,
        } => TransportObjectErrorScope::HeaderSidecar {
            deployment_id: deployment_id.clone(),
            parameter_set_digest: parameter_set_digest.clone(),
            object_root: target.decoded_root(),
        },
        SwarmObjectIdentity::RootScopedCiphertext => {
            TransportObjectErrorScope::RootScopedCiphertext {
                object_root: target.decoded_root(),
            }
        }
    }
}

impl ITransportPort for InvariantCheckingPort {
    fn invoke<'a>(
        &'a self,
        params: TransportPortParams,
        payload: TransportPortPayload,
    ) -> TransportPortCallFuture<'a> {
        Box::pin(async move {
            let plan = params.plan_params;
            let key = payload.execution_context.idempotency_key;
            if !self.holder_scope.permits_stage_plan_params(plan) {
                let violated_field = if !self.holder_scope.permits_operation(plan.operation_kind())
                {
                    TransportCapabilityField::AllowedOperations
                } else if !self
                    .holder_scope
                    .allowed_object_kinds()
                    .contains(&plan.target_form().object_kind)
                {
                    TransportCapabilityField::AllowedObjectKinds
                } else if !self
                    .holder_scope
                    .allowed_locator_kinds()
                    .contains(&plan.locator_kind())
                {
                    TransportCapabilityField::AllowedLocatorKinds
                } else {
                    TransportCapabilityField::AllowedPeerDialPolicies
                };
                return Err(TransportError::holder_scope_refusal(
                    TransportHolderScopeRefusalParams {
                        member_identifier: Some(TransportIdentifier::Rqbit),
                        idempotency_key: Some(key),
                        violated_field,
                        operation_kind: plan.operation_kind(),
                        object_kind: plan.target_form().object_kind,
                        locator_kind: plan.locator_kind(),
                        peer_dial_policy: plan.peer_dial_policy(),
                    },
                ));
            }

            if let InputEnvelopeFormComparison::Distinct(forms) =
                DistinctInputEnvelopeForms::compare(CompareInputEnvelopeFormsParams {
                    expected_form: plan.expected_input_form(),
                    actual_form: payload.envelope.form(),
                })
            {
                return Err(TransportError::input_envelope_form_refusal(
                    TransportInputEnvelopeFormRefusalParams {
                        member_identifier: Some(TransportIdentifier::Rqbit),
                        idempotency_key: Some(key),
                        forms,
                    },
                ));
            }

            let _validated_input = payload
                .envelope
                .validate_receipt(ValidateTransportTransferEnvelopeParams {
                    accepted_form: plan.expected_input_form(),
                })
                .map_err(|error| {
                    TransportError::declaration_validation_refusal(
                        TransportDeclarationValidationRefusalParams {
                            member_identifier: Some(TransportIdentifier::Rqbit),
                            operation_kind: Some(plan.operation_kind()),
                            idempotency_key: Some(key),
                            boundary: TransportReceiptBoundary::InputEnvelope,
                            error,
                        },
                    )
                })?;

            let target = payload.envelope.target();
            match &self.failure_mode {
                SimulatedFailureMode::None => {}
                SimulatedFailureMode::CorruptedPieceAt(offending_piece) => {
                    return Err(TransportError::piece_merkle_verification_refusal(
                        TransportPieceMerkleVerificationRefusalParams {
                            member_identifier: Some(TransportIdentifier::Rqbit),
                            operation_kind: Some(plan.operation_kind()),
                            idempotency_key: Some(key),
                            object_scope: error_scope_for_target(target),
                            merkle_codec_kind: plan.target_form().merkle_codec_kind,
                            swarm_codec_kind: plan.swarm_codec_kind(),
                            offending_piece_index: Some(*offending_piece),
                            reason:
                                TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
                        },
                    ));
                }
                SimulatedFailureMode::InterruptedAfter {
                    verified_count,
                    next_missing,
                    additional_beyond_floor,
                } => {
                    let progress = TransportResumableWindowProgress::from_window_state(
                        TransportWindowProgressParams {
                            geometry_form: plan.target_form().geometry_form,
                            state: TransportWindowProgressState::MissingPiecesRemain {
                                verified_pieces: VerifiedWindowPieceCount::WindowCount(
                                    *verified_count,
                                ),
                                next_missing_piece_index: *next_missing,
                                additional_pieces_beyond_floor: *additional_beyond_floor,
                            },
                        },
                    );
                    return Err(TransportError::resumable_transfer_interrupted(
                        TransportResumableTransferInterruptedParams {
                            member_identifier: Some(TransportIdentifier::Rqbit),
                            idempotency_key: Some(key),
                            network_operation_kind:
                                TransportNetworkOperationKind::AcquireVerifiedPieces,
                            object_scope: error_scope_for_target(target),
                            locator_kind: plan.locator_kind(),
                            reason: TransportInterruptionReason::PeerDisconnected,
                            progress,
                        },
                    ));
                }
                SimulatedFailureMode::OpaqueMemberSource(member_err) => {
                    return Err(TransportError::from_member_source(
                        TransportMemberSourceErrorParams {
                            disposition: TransportDisposition::PreEffectFailure,
                            member_identifier: TransportIdentifier::Rqbit,
                            operation_kind: Some(plan.operation_kind()),
                            idempotency_key: Some(key),
                            source: Box::new(member_err.clone()),
                        },
                    ));
                }
            }

            match &payload.envelope {
                TransportTransferEnvelope::TranslateRootToLocator(env) => {
                    let translation = build_transport_locator_translation_product(
                        TransportLocatorTranslationProductOverrides {
                            form: Some(TransportLocatorTranslationForm {
                                target_form: plan.target_form(),
                                locator_kind: plan.locator_kind(),
                                swarm_codec_kind: plan.swarm_codec_kind(),
                            }),
                            target: Some(env.target().clone()),
                            locator: None,
                        },
                    );
                    Ok(TransportFamilyOutput::LocatorTranslated(translation))
                }
                TransportTransferEnvelope::AcquireVerifiedPieces(env) => {
                    let verified_payload = match env.selection() {
                        PieceAcquisitionSelection::EmptyObjectRootLeaf => None,
                        PieceAcquisitionSelection::MissingPieces { piece_indices } => {
                            let pieces = piece_indices
                                .iter()
                                .map(|&piece_index| {
                                    build_verified_transport_piece(
                                        VerifiedTransportPieceOverrides {
                                            expected_target_form: Some(env.target().form()),
                                            target: Some(env.target().clone()),
                                            piece_index: Some(piece_index),
                                            verified_slices: None,
                                        },
                                    )
                                })
                                .collect();
                            Some(VerifiedPieceBatchPayload::Pieces { pieces })
                        }
                    };
                    let output = build_verified_piece_acquisition_output(
                        VerifiedPieceAcquisitionOutputOverrides {
                            form: Some(plan.computed_output_form()),
                            target: Some(env.target().clone()),
                            active_locator: env.locators().first().cloned(),
                            verified_payload,
                            remaining_unfetched_piece_count: Some(0),
                        },
                    );
                    Ok(TransportFamilyOutput::VerifiedPiecesAcquired(output))
                }
                TransportTransferEnvelope::StageVerifiedObjectForSeeding(env) => {
                    let output =
                        build_verified_seed_staging_output(VerifiedSeedStagingOutputOverrides {
                            form: Some(plan.computed_output_form()),
                            target: Some(env.target().clone()),
                            registered_locators: Some(env.locators().to_vec()),
                            staged_piece_count: Some(env.target().piece_count()),
                            complete_object_staged: Some(true),
                        });
                    Ok(TransportFamilyOutput::ObjectStagedForSeeding(output))
                }
            }
        })
    }
}

/// Covers: SW-01@v2, SW-06@v2
/// Contract: a cohesive ITransportPort implementer serves all TransportOperationKind::ALL variants whole through invoke, preserving independent HeaderSidecar (DeploymentId, ParameterSetDigest) addressing alongside DeploymentCiphertext transfers.
/// Arrange: an InvariantCheckingPort with full holder scope behind SharedTransportPort, a HeaderSidecar TranslateRootToLocator call, a DeploymentCiphertext AcquireVerifiedPieces call, and a DeploymentCiphertext StageVerifiedObjectForSeeding call.
/// Act: invoke all three TransportOperationKind::ALL operations through the same SharedTransportPort handle and validate each emitted TransportFamilyOutput against computed_output_form.
/// Assert: every operation succeeds and validates against computed_output_form, the HeaderSidecar LocatorTranslated view preserves both DeploymentId and ParameterSetDigest views, the acquisition output validates as VerifiedPiecesAcquired, and the staged seeding view reports complete_object_staged == true.
#[test]
fn cohesive_port_executes_all_transport_operation_kinds_and_isolates_header_sidecar_targets() {
    // Arrange
    let port: SharedTransportPort = std::sync::Arc::new(InvariantCheckingPort {
        holder_scope: build_transport_holder_scope(TransportHolderScopeOverrides::default()),
        failure_mode: SimulatedFailureMode::None,
    });
    let sidecar_target_form =
        build_transport_object_target_form(TransportObjectTargetFormOverrides {
            object_kind: Some(TransportObjectKind::HeaderSidecar),
            ..Default::default()
        });
    let translate_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        target_form: Some(sidecar_target_form),
        ..Default::default()
    });
    let translate_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(translate_plan),
    });
    let translate_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: None,
        envelope: Some(TransportTransferEnvelope::TranslateRootToLocator(
            build_root_to_locator_translation_envelope(RootToLocatorTranslationEnvelopeOverrides {
                form: Some(translate_plan.expected_input_form()),
                ..Default::default()
            }),
        )),
    });

    let acquire_params = build_transport_port_params(TransportPortParamsOverrides::default());
    let acquire_payload = build_transport_port_payload(TransportPortPayloadOverrides::default());

    let seed_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        ..Default::default()
    });
    let seed_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(seed_plan),
    });
    let seed_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: None,
        envelope: Some(TransportTransferEnvelope::StageVerifiedObjectForSeeding(
            build_object_seeding_transfer_envelope(ObjectSeedingTransferEnvelopeOverrides {
                form: Some(seed_plan.expected_input_form()),
                ..Default::default()
            }),
        )),
    });

    // Act
    let translate_res = drive_bounded_future(port.invoke(translate_params, translate_payload));
    let acquire_res = drive_bounded_future(port.invoke(acquire_params, acquire_payload));
    let seed_res = drive_bounded_future(port.invoke(seed_params, seed_payload));

    // Assert
    let translated_view = translate_res.and_then(Result::ok).and_then(|out| {
        out.validate_receipt(ValidateTransportFamilyOutputParams {
            accepted_form: translate_params.plan_params.computed_output_form(),
        })
        .ok()
    });
    let acquired_view = acquire_res.and_then(Result::ok).and_then(|out| {
        out.validate_receipt(ValidateTransportFamilyOutputParams {
            accepted_form: acquire_params.plan_params.computed_output_form(),
        })
        .ok()
    });
    let seeded_view = seed_res.and_then(Result::ok).and_then(|out| {
        out.validate_receipt(ValidateTransportFamilyOutputParams {
            accepted_form: seed_params.plan_params.computed_output_form(),
        })
        .ok()
    });

    assert!(matches!(
        translated_view,
        Some(crate::declaration::TransportFamilyOutputView::LocatorTranslated(ref view))
            if view.target.deployment_id.is_some() && view.target.parameter_set_digest.is_some()
    ));
    assert!(matches!(
        acquired_view,
        Some(crate::declaration::TransportFamilyOutputView::VerifiedPiecesAcquired(_))
    ));
    assert!(matches!(
        seeded_view,
        Some(crate::declaration::TransportFamilyOutputView::ObjectStagedForSeeding(ref view))
            if view.complete_object_staged
    ));
} // cohesive_port_executes_all_transport_operation_kinds_and_isolates_header_sidecar_targets

/// Covers: SW-01@v2, SW-06@v2
/// Contract: pre-decode holder-scope and input-envelope form checks return whole ValueRefusal TransportError values (HolderScopeRefusal and ReceiptFormRefusal) preserving resumable pre-effect state.
/// Arrange: a translation-only InvariantCheckingPort, a full-scope InvariantCheckingPort, default AcquireVerifiedPieces TransportPortParams and payload, and a mismatched TranslateRootToLocator payload.
/// Act: invoke the translation-only port with AcquireVerifiedPieces and invoke the full-scope port with AcquireVerifiedPieces params paired with a TranslateRootToLocator payload.
/// Assert: both calls return whole-equal TransportError ValueRefusal outcomes matching holder_scope_refusal and input_envelope_form_refusal with preserves_resumable_pre_effect_state() == true.
#[test]
fn port_surfaces_holder_scope_and_pre_decode_receipt_refusals_as_resumable_value_refusals() {
    // Arrange
    let translation_only_scope = build_transport_holder_scope(TransportHolderScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            TransportOperationKind::TranslateRootToLocator,
        ])),
        allowed_peer_dial_policies: Some(BTreeSet::new()),
        ..Default::default()
    });
    let scoped_adapter = InvariantCheckingPort {
        holder_scope: translation_only_scope,
        failure_mode: SimulatedFailureMode::None,
    };
    let full_adapter = InvariantCheckingPort {
        holder_scope: build_transport_holder_scope(TransportHolderScopeOverrides::default()),
        failure_mode: SimulatedFailureMode::None,
    };
    let scoped_port: BorrowedTransportPort<'_> = &scoped_adapter;
    let full_port: BorrowedTransportPort<'_> = &full_adapter;

    let acquire_params = build_transport_port_params(TransportPortParamsOverrides::default());
    let acquire_payload = build_transport_port_payload(TransportPortPayloadOverrides::default());
    let shared_context = acquire_payload.execution_context;
    let mismatched_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: Some(shared_context),
        envelope: Some(TransportTransferEnvelope::TranslateRootToLocator(
            build_root_to_locator_translation_envelope(Default::default()),
        )),
    });

    let expected_scope_error =
        TransportError::holder_scope_refusal(TransportHolderScopeRefusalParams {
            member_identifier: Some(TransportIdentifier::Rqbit),
            idempotency_key: Some(shared_context.idempotency_key),
            violated_field: TransportCapabilityField::AllowedOperations,
            operation_kind: acquire_params.plan_params.operation_kind(),
            object_kind: acquire_params.plan_params.target_form().object_kind,
            locator_kind: acquire_params.plan_params.locator_kind(),
            peer_dial_policy: acquire_params.plan_params.peer_dial_policy(),
        });
    let expected_form_comparison =
        DistinctInputEnvelopeForms::compare(CompareInputEnvelopeFormsParams {
            expected_form: acquire_params.plan_params.expected_input_form(),
            actual_form: mismatched_payload.envelope.form(),
        });

    // Act
    let scope_outcome = drive_bounded_future(scoped_port.invoke(acquire_params, acquire_payload));
    let form_outcome = drive_bounded_future(full_port.invoke(acquire_params, mismatched_payload));

    // Assert
    assert_eq!(scope_outcome, Some(Err(expected_scope_error)));
    assert!(TransportDisposition::ValueRefusal.preserves_resumable_pre_effect_state());
    assert!(matches!(
        expected_form_comparison,
        InputEnvelopeFormComparison::Distinct(_)
    ));
    if let InputEnvelopeFormComparison::Distinct(forms) = expected_form_comparison {
        let expected_form_error =
            TransportError::input_envelope_form_refusal(TransportInputEnvelopeFormRefusalParams {
                member_identifier: Some(TransportIdentifier::Rqbit),
                idempotency_key: Some(shared_context.idempotency_key),
                forms,
            });
        assert_eq!(form_outcome, Some(Err(expected_form_error)));
    }
} // port_surfaces_holder_scope_and_pre_decode_receipt_refusals_as_resumable_value_refusals

/// Covers: SW-01@v2
/// Contract: any piece failing post-transport streaming Merkle verification against the authenticated bytes64 MerkleRoot is refused before storage as TransportError (ValueRefusal, PieceMerkleVerificationRefusal).
/// Arrange: default 2-piece AcquireVerifiedPieces TransportPortParams and payload requesting [PieceIndex(0), PieceIndex(1)], and an InvariantCheckingPort rejecting PieceIndex(1) under StreamingMerklePathMismatch.
/// Act: invoke the BorrowedTransportPort handle and drive its TransportPortCallFuture to completion.
/// Assert: the call returns whole-equal Err(TransportError) carrying ValueRefusal and PieceMerkleVerificationRefusal at PieceIndex(1) with preserves_resumable_pre_effect_state() == true.
#[test]
fn port_rejects_corrupted_piece_failing_streaming_merkle_verification_before_storage() {
    // Arrange
    let piece_zero = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let piece_one = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });
    let params = build_transport_port_params(TransportPortParamsOverrides::default());
    let acq_envelope =
        build_piece_acquisition_transfer_envelope(PieceAcquisitionTransferEnvelopeOverrides {
            selection: Some(PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![piece_zero, piece_one],
            }),
            ..Default::default()
        });
    let target_scope = error_scope_for_target(acq_envelope.target());
    let payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: None,
        envelope: Some(TransportTransferEnvelope::AcquireVerifiedPieces(
            acq_envelope,
        )),
    });
    let expected_error = TransportError::piece_merkle_verification_refusal(
        TransportPieceMerkleVerificationRefusalParams {
            member_identifier: Some(TransportIdentifier::Rqbit),
            operation_kind: Some(params.plan_params.operation_kind()),
            idempotency_key: Some(payload.execution_context.idempotency_key),
            object_scope: target_scope,
            merkle_codec_kind: params.plan_params.target_form().merkle_codec_kind,
            swarm_codec_kind: params.plan_params.swarm_codec_kind(),
            offending_piece_index: Some(piece_one),
            reason: TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
        },
    );
    let adapter = InvariantCheckingPort {
        holder_scope: build_transport_holder_scope(TransportHolderScopeOverrides::default()),
        failure_mode: SimulatedFailureMode::CorruptedPieceAt(piece_one),
    };
    let port: BorrowedTransportPort<'_> = &adapter;

    // Act
    let outcome = drive_bounded_future(port.invoke(params, payload));

    // Assert
    assert!(
        expected_error
            .disposition()
            .preserves_resumable_pre_effect_state()
    );
    assert_eq!(outcome, Some(Err(expected_error)));
} // port_rejects_corrupted_piece_failing_streaming_merkle_verification_before_storage
