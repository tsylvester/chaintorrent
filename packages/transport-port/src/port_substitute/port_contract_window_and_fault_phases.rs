//! Incremental piece-window staging/acquisition, direct `ITransportPort::invoke` least-authority holder-scope and receipt gating, post-transport streaming Merkle corrupted-piece refusal, and interrupted-window resumption phases for [`super::run_transport_port_contract`] (`SW-01`, `EC-02`).

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use protocol_products::piece_geometry::{
    MIN_PIECE_SIZE_BYTES, PieceIndex, PieceIndexConstructorParams,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    AdmittedTransportStagePlanParams, ObjectSeedingEnvelopeConstructorParams,
    ObjectSeedingTransferEnvelope, PieceAcquisitionEnvelopeConstructorParams,
    PieceAcquisitionSelection, PieceAcquisitionTransferEnvelope, RootToLocatorTranslationEnvelope,
    RootToLocatorTranslationEnvelopeConstructorParams, SwarmObjectTarget,
    TransportDeclarationError, TransportDialingOperationKind, TransportExecutionContext,
    TransportOperationKind, TransportPeerDialPolicy, TransportStageOperationPlan,
    TransportStagePlanParams, TransportTransferEnvelope,
};
use crate::error::{TransportDisposition, TransportReceiptBoundary, TransportRefusalDetail};
use crate::port::{TransportPortParams, TransportPortPayload};

use super::interface::{
    InternalEnvelopeReturn, InternalPortContractCountReturn, TransportPortContractPhase,
};
use super::interface_violation::TransportPortContractViolation;
use super::port_contract_helpers::{
    SeedInvokeInput, increment_phase_counter, invoke_seeder_or_subject_seed,
};
use super::port_contract_phases::{
    MatchedNetworkStagePlanPair, PortPhaseContext, draw_malformed_for_plan,
    extract_reassembled_piece_bytes, invoke_verified_acquire,
};
use super::port_contract_synthesis::{
    build_contract_locator, encode_contract_seed_peers, synthesize_contract_outboard,
    synthesize_contract_payload, synthesize_contract_target,
};

pub(super) async fn verify_incremental_staging_and_window_acquisition(
    ctx: &PortPhaseContext<'_>,
    primary: MatchedNetworkStagePlanPair,
) -> InternalPortContractCountReturn {
    let phase = TransportPortContractPhase::IncrementalStagingAndWindowAcquisition;
    let mut verified_count: usize = 0;

    let mk_idx = |index: u64| {
        PieceIndex::try_new(PieceIndexConstructorParams { index }).map_err(|err| {
            TransportPortContractViolation::PortOutputValidationFailed {
                phase,
                error: Box::new(TransportDeclarationError::PieceGeometry(err)),
            }
        })
    };
    let p0 = mk_idx(0)?;
    let p1 = mk_idx(1)?;
    let p2 = mk_idx(2)?;

    let target =
        synthesize_contract_target(primary.seed_plan.target_form(), 0xD1_u8, 0x52_u8, 3, phase)?;
    let locator = build_contract_locator(
        &target,
        primary.seed_plan.locator_kind(),
        primary.seed_plan.swarm_codec_kind(),
        0x44_u8,
        Some(String::from("https://incremental-window.example.org:8443")),
        phase,
    )?;
    let seed_peers = encode_contract_seed_peers(
        &target,
        primary.seed_plan.peer_dial_policy(),
        primary.seed_plan.swarm_codec_kind(),
        &ctx.payload.seed_peer_endpoints,
    );
    let acq_peers = encode_contract_seed_peers(
        &target,
        primary.acquire_plan.peer_dial_policy(),
        primary.acquire_plan.swarm_codec_kind(),
        &ctx.payload.seed_peer_endpoints,
    );

    // Window 1 seed staging: piece [0] of 3.
    let staged_one = invoke_seeder_or_subject_seed(SeedInvokeInput {
        call_deps: &ctx.deps.call_deps,
        peer_seed_port: ctx.deps.peer_seed_port.as_ref(),
        identifier: ctx.params.identifier,
        execution_context: ctx.payload.execution_context,
        seed_plan: primary.seed_plan,
        target: &target,
        locators: vec![locator.clone()],
        selected_indices: Some(&[p0]),
        payload_fill_seed: 0x64_u8,
        candidate_peers: seed_peers.clone(),
        phase,
    })
    .await?;
    if staged_one.staged_piece_count() != 1 || staged_one.complete_object_staged() {
        return Err(
            TransportPortContractViolation::IncrementalStagingProgressInconsistent {
                identifier: ctx.params.identifier,
                expected_staged_count: 1,
                actual_staged_count: staged_one.staged_piece_count(),
                complete_object_staged: staged_one.complete_object_staged(),
            },
        );
    }

    // Window 2 seed staging: pieces [1, 2] completing all 3 pieces.
    let staged_two = invoke_seeder_or_subject_seed(SeedInvokeInput {
        call_deps: &ctx.deps.call_deps,
        peer_seed_port: ctx.deps.peer_seed_port.as_ref(),
        identifier: ctx.params.identifier,
        execution_context: ctx.payload.execution_context,
        seed_plan: primary.seed_plan,
        target: &target,
        locators: vec![locator.clone()],
        selected_indices: Some(&[p1, p2]),
        payload_fill_seed: 0x64_u8,
        candidate_peers: seed_peers,
        phase,
    })
    .await?;
    if staged_two.staged_piece_count() != 3 || !staged_two.complete_object_staged() {
        return Err(
            TransportPortContractViolation::IncrementalStagingProgressInconsistent {
                identifier: ctx.params.identifier,
                expected_staged_count: 3,
                actual_staged_count: staged_two.staged_piece_count(),
                complete_object_staged: staged_two.complete_object_staged(),
            },
        );
    }
    verified_count = increment_phase_counter(verified_count, phase)?;

    // Sequential MissingPieces acquisition window 1: pieces [0, 1] -> remaining == 1.
    let acq_req_w1 =
        PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
            form: primary.acquire_plan.expected_input_form(),
            target: target.clone(),
            locators: vec![locator.clone()],
            selection: PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![p0, p1],
            },
            candidate_peers: acq_peers.clone(),
        })
        .map_err(
            |error| TransportPortContractViolation::PortOutputValidationFailed {
                phase,
                error: Box::new(error),
            },
        )?;
    let acq_w1 = invoke_verified_acquire(ctx, primary.acquire_plan, acq_req_w1, phase).await?;
    if acq_w1.remaining_unfetched_piece_count() != 1 {
        return Err(
            TransportPortContractViolation::IncrementalAcquisitionRemainingCountInvalid {
                identifier: ctx.params.identifier,
                expected_remaining: 1,
                actual_remaining: acq_w1.remaining_unfetched_piece_count(),
            },
        );
    }
    let w1_bytes = extract_reassembled_piece_bytes(&acq_w1, phase)?;
    let piece_len = usize::try_from(MIN_PIECE_SIZE_BYTES).unwrap_or(16_384);
    if w1_bytes.len() != 2
        || !bool::from(w1_bytes[0].as_slice().ct_eq(&vec![0x64_u8; piece_len]))
        || !bool::from(w1_bytes[1].as_slice().ct_eq(&vec![0x65_u8; piece_len]))
    {
        return Err(TransportPortContractViolation::PortOutputValidationFailed {
            phase,
            error: Box::new(TransportDeclarationError::DeliveredPiecesDoNotMatchRequestedSelection),
        });
    }

    // Sequential MissingPieces acquisition window 2: piece [2] -> remaining == 0.
    let acq_req_w2 =
        PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
            form: primary.acquire_plan.expected_input_form(),
            target,
            locators: vec![locator],
            selection: PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![p2],
            },
            candidate_peers: acq_peers,
        })
        .map_err(
            |error| TransportPortContractViolation::PortOutputValidationFailed {
                phase,
                error: Box::new(error),
            },
        )?;
    let acq_w2 = invoke_verified_acquire(ctx, primary.acquire_plan, acq_req_w2, phase).await?;
    if acq_w2.remaining_unfetched_piece_count() != 0 {
        return Err(
            TransportPortContractViolation::IncrementalAcquisitionRemainingCountInvalid {
                identifier: ctx.params.identifier,
                expected_remaining: 0,
                actual_remaining: acq_w2.remaining_unfetched_piece_count(),
            },
        );
    }
    let w2_bytes = extract_reassembled_piece_bytes(&acq_w2, phase)?;
    if w2_bytes.len() != 1 || !bool::from(w2_bytes[0].as_slice().ct_eq(&vec![0x66_u8; piece_len])) {
        return Err(TransportPortContractViolation::PortOutputValidationFailed {
            phase,
            error: Box::new(TransportDeclarationError::DeliveredPiecesDoNotMatchRequestedSelection),
        });
    }
    verified_count = increment_phase_counter(verified_count, phase)?;

    Ok(verified_count)
}

pub(super) async fn verify_holder_scope_and_direct_port_gate(
    ctx: &PortPhaseContext<'_>,
    primary: MatchedNetworkStagePlanPair,
    disallowed_by_narrowed: &[TransportStagePlanParams],
) -> InternalPortContractCountReturn {
    let phase = TransportPortContractPhase::HolderScopeAndDirectPortGate;
    let mut verified_count: usize = 0;

    // 1. Direct least-authority HolderScopeRefusal on deps.narrowed_scope_port.invoke.
    for &disallowed_plan in disallowed_by_narrowed.iter().take(3) {
        let probe_target =
            synthesize_contract_target(disallowed_plan.target_form(), 0xE1_u8, 0x61_u8, 0, phase)?;
        if disallowed_plan.operation_kind() == TransportOperationKind::AcquireVerifiedPieces {
            let dial_policy = match disallowed_plan.peer_dial_policy() {
                Some(
                    protocol_products::swarm_locators::CandidatePeerPolicy::LocalNetworkAdmitted,
                ) => TransportPeerDialPolicy::LocalNetworkAdmitted,
                Some(
                    protocol_products::swarm_locators::CandidatePeerPolicy::GlobalUnicastAdmitted
                    | protocol_products::swarm_locators::CandidatePeerPolicy::ObservedUnfiltered,
                )
                | None => TransportPeerDialPolicy::GlobalUnicastAdmitted,
            };
            let matching_seed_plan =
                TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
                    operation_plan: TransportStageOperationPlan::Dialing {
                        operation_kind:
                            TransportDialingOperationKind::StageVerifiedObjectForSeeding,
                        peer_dial_policy: dial_policy,
                    },
                    target_form: disallowed_plan.target_form(),
                    locator_kind: disallowed_plan.locator_kind(),
                    swarm_codec_kind: disallowed_plan.swarm_codec_kind(),
                });
            if ctx.deps.peer_seed_port.is_some() || ctx.admitted_plans.contains(&matching_seed_plan)
            {
                let probe_locator = build_contract_locator(
                    &probe_target,
                    disallowed_plan.locator_kind(),
                    disallowed_plan.swarm_codec_kind(),
                    0x37_u8,
                    Some(String::from("https://gate-probe.example.org:8443")),
                    phase,
                )?;
                let probe_peers = encode_contract_seed_peers(
                    &probe_target,
                    matching_seed_plan.peer_dial_policy(),
                    matching_seed_plan.swarm_codec_kind(),
                    &ctx.payload.seed_peer_endpoints,
                );
                let _ = invoke_seeder_or_subject_seed(SeedInvokeInput {
                    call_deps: &ctx.deps.call_deps,
                    peer_seed_port: ctx.deps.peer_seed_port.as_ref(),
                    identifier: ctx.params.identifier,
                    execution_context: ctx.payload.execution_context,
                    seed_plan: matching_seed_plan,
                    target: &probe_target,
                    locators: vec![probe_locator],
                    selected_indices: None,
                    payload_fill_seed: 0x20_u8,
                    candidate_peers: probe_peers,
                    phase,
                })
                .await?;
            }
        }
        let probe_envelope = build_valid_empty_envelope_for_plan(
            disallowed_plan,
            &probe_target,
            &ctx.payload.seed_peer_endpoints,
            phase,
        )?;
        match ctx
            .deps
            .narrowed_scope_port
            .invoke(
                TransportPortParams {
                    plan_params: disallowed_plan,
                },
                TransportPortPayload {
                    execution_context: ctx.payload.execution_context,
                    envelope: probe_envelope,
                },
            )
            .await
        {
            Ok(out) => {
                return Err(
                    TransportPortContractViolation::ExpectedPortRefusalAccepted {
                        phase,
                        stage_plan_params: Box::new(disallowed_plan),
                        output_form: out.form(),
                    },
                );
            }
            Err(error) => {
                let valid_shape = error.disposition() == TransportDisposition::ValueRefusal
                    && matches!(
                        error.refusal_detail(),
                        Some(TransportRefusalDetail::HolderScopeRefusal { .. })
                    );
                if !valid_shape {
                    return Err(TransportPortContractViolation::UnexpectedPortRefusalShape {
                        phase,
                        expected_disposition: TransportDisposition::ValueRefusal,
                        actual_disposition: error.disposition(),
                        error: Box::new(error),
                    });
                }
            }
        }
        verified_count = increment_phase_counter(verified_count, phase)?;
    }

    // 2. Direct pre-decode ReceiptFormRefusal on subject_port.invoke (mismatched envelope form + SagaRun scope).
    let mismatch_target = synthesize_contract_target(
        primary.acquire_plan.target_form(),
        0xE2_u8,
        0x62_u8,
        0,
        phase,
    )?;
    let translate_plan_for_mismatch =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
            target_form: mismatch_target.form(),
            locator_kind: primary.acquire_plan.locator_kind(),
            swarm_codec_kind: primary.acquire_plan.swarm_codec_kind(),
        });
    let mismatched_translate_env = build_valid_empty_envelope_for_plan(
        translate_plan_for_mismatch,
        &mismatch_target,
        &ctx.payload.seed_peer_endpoints,
        phase,
    )?;
    match ctx
        .subject_port
        .invoke(
            TransportPortParams {
                plan_params: primary.acquire_plan,
            },
            TransportPortPayload {
                execution_context: ctx.payload.execution_context,
                envelope: mismatched_translate_env,
            },
        )
        .await
    {
        Ok(out) => {
            return Err(
                TransportPortContractViolation::ExpectedPortRefusalAccepted {
                    phase,
                    stage_plan_params: Box::new(primary.acquire_plan),
                    output_form: out.form(),
                },
            );
        }
        Err(error) => {
            let valid_shape = error.disposition() == TransportDisposition::ValueRefusal
                && matches!(
                    error.refusal_detail(),
                    Some(TransportRefusalDetail::ReceiptFormRefusal { .. })
                );
            if !valid_shape {
                return Err(TransportPortContractViolation::UnexpectedPortRefusalShape {
                    phase,
                    expected_disposition: TransportDisposition::ValueRefusal,
                    actual_disposition: error.disposition(),
                    error: Box::new(error),
                });
            }
        }
    }
    verified_count = increment_phase_counter(verified_count, phase)?;

    if let Ok(saga_key) = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::SagaRun,
        correlation_id: [0x51_u8; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [0x52_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000,
    }) {
        let valid_acq_env = build_valid_empty_envelope_for_plan(
            primary.acquire_plan,
            &mismatch_target,
            &ctx.payload.seed_peer_endpoints,
            phase,
        )?;
        match ctx
            .subject_port
            .invoke(
                TransportPortParams {
                    plan_params: primary.acquire_plan,
                },
                TransportPortPayload {
                    execution_context: TransportExecutionContext {
                        idempotency_key: saga_key,
                    },
                    envelope: valid_acq_env,
                },
            )
            .await
        {
            Ok(out) => {
                return Err(
                    TransportPortContractViolation::ExpectedPortRefusalAccepted {
                        phase,
                        stage_plan_params: Box::new(primary.acquire_plan),
                        output_form: out.form(),
                    },
                );
            }
            Err(error) => {
                let valid_shape = error.disposition() == TransportDisposition::ValueRefusal
                    && matches!(
                        error.refusal_detail(),
                        Some(TransportRefusalDetail::ReceiptFormRefusal { .. })
                    );
                if !valid_shape {
                    return Err(TransportPortContractViolation::UnexpectedPortRefusalShape {
                        phase,
                        expected_disposition: TransportDisposition::ValueRefusal,
                        actual_disposition: error.disposition(),
                        error: Box::new(error),
                    });
                }
            }
        }
        verified_count = increment_phase_counter(verified_count, phase)?;
    }

    // 3. Direct DeclarationValidation at InputEnvelope on subject_port.invoke.
    if let Some(malformed_env) =
        draw_malformed_for_plan(primary.acquire_plan, ctx.params.sample_params.seed, 0x7A_u8)
    {
        match ctx
            .subject_port
            .invoke(
                TransportPortParams {
                    plan_params: primary.acquire_plan,
                },
                TransportPortPayload {
                    execution_context: ctx.payload.execution_context,
                    envelope: malformed_env,
                },
            )
            .await
        {
            Ok(out) => {
                return Err(
                    TransportPortContractViolation::ExpectedPortRefusalAccepted {
                        phase,
                        stage_plan_params: Box::new(primary.acquire_plan),
                        output_form: out.form(),
                    },
                );
            }
            Err(error) => {
                let valid_shape = error.disposition() == TransportDisposition::ValueRefusal
                    && matches!(
                        error.refusal_detail(),
                        Some(TransportRefusalDetail::DeclarationValidation {
                            boundary: TransportReceiptBoundary::InputEnvelope,
                            ..
                        })
                    );
                if !valid_shape {
                    return Err(TransportPortContractViolation::UnexpectedPortRefusalShape {
                        phase,
                        expected_disposition: TransportDisposition::ValueRefusal,
                        actual_disposition: error.disposition(),
                        error: Box::new(error),
                    });
                }
            }
        }
        verified_count = increment_phase_counter(verified_count, phase)?;
    }

    Ok(verified_count)
}

fn build_valid_empty_envelope_for_plan(
    plan: TransportStagePlanParams,
    empty_target: &SwarmObjectTarget,
    seed_endpoints: &[protocol_products::swarm_locators::CandidatePeerEndpoint],
    phase: TransportPortContractPhase,
) -> InternalEnvelopeReturn {
    let map_decl = |error: TransportDeclarationError| {
        TransportPortContractViolation::PortOutputValidationFailed {
            phase,
            error: Box::new(error),
        }
    };
    let verified_payload = synthesize_contract_payload(empty_target, None, 0x20_u8, phase)?;
    match plan.operation_kind() {
        TransportOperationKind::TranslateRootToLocator => {
            let outboard = synthesize_contract_outboard(empty_target, phase)?;
            let req = RootToLocatorTranslationEnvelope::try_new(
                RootToLocatorTranslationEnvelopeConstructorParams {
                    form: plan.expected_input_form(),
                    target: empty_target.clone(),
                    outboard,
                    verified_payload,
                    relay_hint_uri: None,
                },
            )
            .map_err(map_decl)?;
            Ok(TransportTransferEnvelope::TranslateRootToLocator(req))
        }
        TransportOperationKind::AcquireVerifiedPieces => {
            let locator = build_contract_locator(
                empty_target,
                plan.locator_kind(),
                plan.swarm_codec_kind(),
                0x37_u8,
                Some(String::from("https://gate-probe.example.org:8443")),
                phase,
            )?;
            let candidate_peers = encode_contract_seed_peers(
                empty_target,
                plan.peer_dial_policy(),
                plan.swarm_codec_kind(),
                seed_endpoints,
            );
            let req = PieceAcquisitionTransferEnvelope::try_new(
                PieceAcquisitionEnvelopeConstructorParams {
                    form: plan.expected_input_form(),
                    target: empty_target.clone(),
                    locators: vec![locator],
                    selection: PieceAcquisitionSelection::EmptyObjectRootLeaf,
                    candidate_peers,
                },
            )
            .map_err(map_decl)?;
            Ok(TransportTransferEnvelope::AcquireVerifiedPieces(req))
        }
        TransportOperationKind::StageVerifiedObjectForSeeding => {
            let outboard = synthesize_contract_outboard(empty_target, phase)?;
            let locator = build_contract_locator(
                empty_target,
                plan.locator_kind(),
                plan.swarm_codec_kind(),
                0x38_u8,
                Some(String::from("https://gate-seed.example.org:8443")),
                phase,
            )?;
            let candidate_peers = encode_contract_seed_peers(
                empty_target,
                plan.peer_dial_policy(),
                plan.swarm_codec_kind(),
                seed_endpoints,
            );
            let req =
                ObjectSeedingTransferEnvelope::try_new(ObjectSeedingEnvelopeConstructorParams {
                    form: plan.expected_input_form(),
                    target: empty_target.clone(),
                    locators: vec![locator],
                    outboard,
                    verified_payload,
                    candidate_peers,
                })
                .map_err(map_decl)?;
            Ok(TransportTransferEnvelope::StageVerifiedObjectForSeeding(
                req,
            ))
        }
    }
}
