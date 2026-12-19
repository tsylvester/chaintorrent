//! Post-transport Option C1 streaming Merkle corrupted-piece refusal and mid-window `PreEffectFailure` interruption/resumption phases for [`super::run_transport_port_contract`] (`SW-01`, `EC-02`).

use protocol_products::piece_geometry::{
    MIN_PIECE_SIZE_BYTES, PieceIndex, PieceIndexConstructorParams,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    AdmittedTransportStagePlanParams, PieceAcquisitionEnvelopeConstructorParams,
    PieceAcquisitionSelection, PieceAcquisitionTransferEnvelope, TransportDeclarationError,
    TransportStageOperationPlan, TransportStagePlanParams, TransportTransferEnvelope,
};
use crate::error::{TransportDisposition, TransportErrorCauseView, TransportRefusalDetail};
use crate::port::{TransportPortParams, TransportPortPayload};

use super::interface::{InternalPortContractCountReturn, TransportPortContractPhase};
use super::interface_violation::TransportPortContractViolation;
use super::port_contract_helpers::{
    SeedInvokeInput, TranslateInvokeInput, increment_phase_counter, invoke_seeder_or_subject_seed,
    invoke_seeder_or_subject_translate,
};
use super::port_contract_phases::{
    MatchedNetworkStagePlanPair, PortPhaseContext, extract_reassembled_piece_bytes,
    invoke_verified_acquire,
};
use super::port_contract_synthesis::{
    build_contract_locator, encode_contract_seed_peers, synthesize_contract_target,
};

pub(super) async fn verify_corrupted_piece_merkle_refusal(
    ctx: &PortPhaseContext<'_>,
    primary: MatchedNetworkStagePlanPair,
) -> InternalPortContractCountReturn {
    let phase = TransportPortContractPhase::CorruptedPieceMerkleRefusal;
    let mut verified_count: usize = 0;

    let p0 = PieceIndex::try_new(PieceIndexConstructorParams { index: 0 }).map_err(|err| {
        TransportPortContractViolation::PortOutputValidationFailed {
            phase,
            error: Box::new(TransportDeclarationError::PieceGeometry(err)),
        }
    })?;
    let p1 = PieceIndex::try_new(PieceIndexConstructorParams { index: 1 }).map_err(|err| {
        TransportPortContractViolation::PortOutputValidationFailed {
            phase,
            error: Box::new(TransportDeclarationError::PieceGeometry(err)),
        }
    })?;

    let target =
        synthesize_contract_target(primary.seed_plan.target_form(), 0xF1_u8, 0x71_u8, 2, phase)?;
    let translate_plan =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
            target_form: target.form(),
            locator_kind: primary.seed_plan.locator_kind(),
            swarm_codec_kind: primary.seed_plan.swarm_codec_kind(),
        });
    let locator =
        if ctx.deps.peer_seed_port.is_some() || ctx.admitted_plans.contains(&translate_plan) {
            invoke_seeder_or_subject_translate(TranslateInvokeInput {
                call_deps: &ctx.deps.call_deps,
                peer_seed_port: ctx.deps.peer_seed_port.as_ref(),
                identifier: ctx.params.identifier,
                execution_context: ctx.payload.execution_context,
                translate_plan,
                target: &target,
                payload_fill_seed: 0x72_u8,
                relay_hint_uri: None,
                phase,
            })
            .await?
        } else {
            build_contract_locator(
                &target,
                primary.seed_plan.locator_kind(),
                primary.seed_plan.swarm_codec_kind(),
                0x72_u8,
                Some(String::from("https://corrupt-probe.example.org:8443")),
                phase,
            )?
        };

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

    let _ = invoke_seeder_or_subject_seed(SeedInvokeInput {
        call_deps: &ctx.deps.call_deps,
        peer_seed_port: ctx.deps.peer_seed_port.as_ref(),
        identifier: ctx.params.identifier,
        execution_context: ctx.payload.execution_context,
        seed_plan: primary.seed_plan,
        target: &target,
        locators: vec![locator.clone()],
        selected_indices: None,
        payload_fill_seed: 0x72_u8,
        candidate_peers: seed_peers,
        phase,
    })
    .await?;

    let acq_req =
        PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
            form: primary.acquire_plan.expected_input_form(),
            target,
            locators: vec![locator],
            selection: PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![p0, p1],
            },
            candidate_peers: acq_peers,
        })
        .map_err(
            |error| TransportPortContractViolation::PortOutputValidationFailed {
                phase,
                error: Box::new(error),
            },
        )?;

    match ctx
        .deps
        .corrupted_piece_port
        .invoke(
            TransportPortParams {
                plan_params: primary.acquire_plan,
            },
            TransportPortPayload {
                execution_context: ctx.payload.execution_context,
                envelope: TransportTransferEnvelope::AcquireVerifiedPieces(acq_req),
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
                && error.disposition().preserves_resumable_pre_effect_state()
                && matches!(
                    error.refusal_detail(),
                    Some(TransportRefusalDetail::PieceMerkleVerificationRefusal { .. })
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
    Ok(verified_count)
}

pub(super) async fn verify_interruption_and_missing_window_resume(
    ctx: &PortPhaseContext<'_>,
    primary: MatchedNetworkStagePlanPair,
) -> InternalPortContractCountReturn {
    let phase = TransportPortContractPhase::InterruptionAndMissingWindowResume;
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
        synthesize_contract_target(primary.seed_plan.target_form(), 0xF5_u8, 0x75_u8, 3, phase)?;
    let locator = build_contract_locator(
        &target,
        primary.seed_plan.locator_kind(),
        primary.seed_plan.swarm_codec_kind(),
        0x75_u8,
        Some(String::from("https://interrupt-resume.example.org:8443")),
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

    let _ = invoke_seeder_or_subject_seed(SeedInvokeInput {
        call_deps: &ctx.deps.call_deps,
        peer_seed_port: ctx.deps.peer_seed_port.as_ref(),
        identifier: ctx.params.identifier,
        execution_context: ctx.payload.execution_context,
        seed_plan: primary.seed_plan,
        target: &target,
        locators: vec![locator.clone()],
        selected_indices: None,
        payload_fill_seed: 0x80_u8,
        candidate_peers: seed_peers,
        phase,
    })
    .await?;

    let initial_acq_req =
        PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
            form: primary.acquire_plan.expected_input_form(),
            target: target.clone(),
            locators: vec![locator.clone()],
            selection: PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![p0, p1, p2],
            },
            candidate_peers: acq_peers.clone(),
        })
        .map_err(
            |error| TransportPortContractViolation::PortOutputValidationFailed {
                phase,
                error: Box::new(error),
            },
        )?;

    let resume_indices: Vec<PieceIndex> = match ctx
        .deps
        .interrupted_transfer_port
        .invoke(
            TransportPortParams {
                plan_params: primary.acquire_plan,
            },
            TransportPortPayload {
                execution_context: ctx.payload.execution_context,
                envelope: TransportTransferEnvelope::AcquireVerifiedPieces(initial_acq_req),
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
            if error.disposition() != TransportDisposition::PreEffectFailure
                || !error.disposition().preserves_resumable_pre_effect_state()
            {
                return Err(TransportPortContractViolation::UnexpectedPortRefusalShape {
                    phase,
                    expected_disposition: TransportDisposition::PreEffectFailure,
                    actual_disposition: error.disposition(),
                    error: Box::new(error),
                });
            }
            match error.cause() {
                TransportErrorCauseView::RefusalDetail {
                    detail: TransportRefusalDetail::ResumableTransferInterrupted { progress, .. },
                    ..
                } => {
                    let progress_val = *progress;
                    let sum_matches = progress_val
                        .verified_piece_count()
                        .checked_add(progress_val.remaining_piece_count())
                        == Some(progress_val.total_piece_count());
                    let Some(cursor) = progress_val.next_missing_piece_index() else {
                        return Err(
                            TransportPortContractViolation::InterruptedWindowProgressInvalid {
                                identifier: ctx.params.identifier,
                                progress: progress_val,
                            },
                        );
                    };
                    if progress_val.geometry_form() != target.form().geometry_form
                        || progress_val.total_piece_count() != target.piece_count()
                        || progress_val.verified_piece_count() >= target.piece_count()
                        || progress_val.remaining_piece_count() == 0
                        || !sum_matches
                        || cursor.index() >= target.piece_count()
                    {
                        return Err(
                            TransportPortContractViolation::InterruptedWindowProgressInvalid {
                                identifier: ctx.params.identifier,
                                progress: progress_val,
                            },
                        );
                    }
                    let mut remaining = Vec::new();
                    let mut idx_u64 = cursor.index();
                    while idx_u64 < target.piece_count() {
                        remaining.push(mk_idx(idx_u64)?);
                        idx_u64 = idx_u64.checked_add(1).ok_or_else(|| {
                            TransportPortContractViolation::PortOutputValidationFailed {
                                phase,
                                error: Box::new(
                                    TransportDeclarationError::CheckedArithmeticOverflow,
                                ),
                            }
                        })?;
                    }
                    remaining
                }
                TransportErrorCauseView::MemberSource { .. } => vec![p0, p1, p2],
                TransportErrorCauseView::RefusalDetail {
                    detail:
                        TransportRefusalDetail::ReceiptFormRefusal { .. }
                        | TransportRefusalDetail::HolderScopeRefusal { .. }
                        | TransportRefusalDetail::DeclarationValidation { .. }
                        | TransportRefusalDetail::PieceMerkleVerificationRefusal { .. }
                        | TransportRefusalDetail::UnselectedIdentifier { .. }
                        | TransportRefusalDetail::ReplayedFailure { .. }
                        | TransportRefusalDetail::LiveLeaseConflict { .. }
                        | TransportRefusalDetail::KeyPayloadMismatch { .. }
                        | TransportRefusalDetail::AlreadyClaimedSingleUseOutput { .. },
                    ..
                } => {
                    return Err(TransportPortContractViolation::UnexpectedPortRefusalShape {
                        phase,
                        expected_disposition: TransportDisposition::PreEffectFailure,
                        actual_disposition: error.disposition(),
                        error: Box::new(error),
                    });
                }
            }
        }
    };

    let resume_req =
        PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
            form: primary.acquire_plan.expected_input_form(),
            target,
            locators: vec![locator],
            selection: PieceAcquisitionSelection::MissingPieces {
                piece_indices: resume_indices.clone(),
            },
            candidate_peers: acq_peers,
        })
        .map_err(
            |error| TransportPortContractViolation::PortOutputValidationFailed {
                phase,
                error: Box::new(error),
            },
        )?;
    let resumed_acq = invoke_verified_acquire(ctx, primary.acquire_plan, resume_req, phase).await?;
    let resumed_bytes = extract_reassembled_piece_bytes(&resumed_acq, phase)?;
    let piece_len = usize::try_from(MIN_PIECE_SIZE_BYTES).unwrap_or(16_384);
    for (piece_idx, buf) in resume_indices.iter().zip(resumed_bytes.iter()) {
        let expected_fill =
            0x80_u8.wrapping_add(u8::try_from(piece_idx.index() & 0xFF_u64).unwrap_or(0_u8));
        if !bool::from(buf.as_slice().ct_eq(&vec![expected_fill; piece_len])) {
            return Err(TransportPortContractViolation::PortOutputValidationFailed {
                phase,
                error: Box::new(
                    TransportDeclarationError::DeliveredPiecesDoNotMatchRequestedSelection,
                ),
            });
        }
    }

    verified_count = increment_phase_counter(verified_count, phase)?;
    Ok(verified_count)
}
