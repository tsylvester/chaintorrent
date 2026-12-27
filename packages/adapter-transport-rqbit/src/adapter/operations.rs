//! Private execution of `TranslateRootToLocator`, `StageVerifiedObjectForSeeding`, and shared
//! retry/interruption helpers for [`super::RqbitTransportAdapter`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use clock_port::declaration::RetryBackoffDelayParams;
use protocol_products::piece_geometry::{
    DecodePieceGeometryReceiptParams, PieceGeometry, PieceIndex,
};
use transport_port::declaration::{
    ObjectSeedingTransferEnvelope, RootToLocatorTranslationEnvelope, SwarmObjectTarget,
    TransportFamilyOutput, TransportLocatorTranslationConstructorParams,
    TransportLocatorTranslationForm, TransportLocatorTranslationProduct, TransportOperationKind,
    TransportStagePlanParams, VerifiedPieceBatchPayload, VerifiedSeedStagingOutput,
    VerifiedSeedStagingOutputConstructorParams,
};
use transport_port::error::{
    TransportError, TransportInterruptionReason, TransportNetworkOperationKind,
    TransportResumableWindowProgress, TransportWindowProgressParams, TransportWindowProgressState,
    VerifiedWindowPieceCount,
};

use crate::error::{
    RqbitEngineDiagnosticSummary, RqbitEngineFaultKind, RqbitEngineFaultParams,
    RqbitTransferInterruptionParams, RqbitTransportError, RqbitVerificationDefectKind,
    RqbitVerificationDefectParams,
};
use crate::settings::RqbitSettingField;

use super::clock_ops::{read_monotonic_millis, wait_backoff_retry};
#[cfg(test)]
use super::engine::EngineTestFault;
use super::engine::{PeerBoundReport, SwarmObjectKey};
use super::gates::project_object_error_scope;
use super::interface::{InternalAdapterReturn, RqbitTransportAdapter};
use super::telemetry;
use super::verify::verify_piece_batch;

pub(super) struct RetryAttemptContext<'a> {
    pub(super) network_op: TransportNetworkOperationKind,
    pub(super) target: &'a SwarmObjectTarget,
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) elapsed: u64,
    pub(super) attempt: u32,
    pub(super) verified_piece_count: u64,
    pub(super) next_missing: Option<PieceIndex>,
    pub(super) exhausted_reason: TransportInterruptionReason,
}

pub(super) async fn wait_retry_or_interrupt(
    adapter: &RqbitTransportAdapter,
    ctx: RetryAttemptContext<'_>,
) -> InternalAdapterReturn<()> {
    let op = ctx.network_op.into_operation_kind();
    let max_attempts = u32::from(adapter.settings.max_retry_attempts());
    let deadline_millis = adapter.settings.call_deadline_millis();
    if let Some(bounds) = adapter.retry_bounds
        && ctx.attempt < max_attempts
    {
        let next_delay = bounds
            .compute_backoff_delay(RetryBackoffDelayParams {
                attempt_index: ctx.attempt,
                jitter_millis: 0_u64,
            })
            .unwrap_or(deadline_millis);
        if ctx.elapsed.saturating_add(next_delay) > deadline_millis {
            telemetry::emit_deadline_elapsed_event(op, deadline_millis, ctx.verified_piece_count);
            return Err(build_interruption_error(
                ctx.network_op,
                ctx.target,
                TransportInterruptionReason::CallDeadlineElapsed,
                ctx.verified_piece_count,
                ctx.next_missing,
            ));
        }
        telemetry::emit_retry_backoff_event(
            op,
            ctx.attempt,
            next_delay,
            adapter.settings.retry_initial_backoff_millis(),
            adapter.settings.retry_backoff_ceiling_millis(),
            adapter.settings.max_retry_attempts(),
        );
        wait_backoff_retry(
            &adapter.clock_deps,
            op,
            ctx.idempotency_key,
            bounds,
            ctx.attempt,
        )
        .await?;
        return Ok(());
    }
    Err(build_interruption_error(
        ctx.network_op,
        ctx.target,
        ctx.exhausted_reason,
        ctx.verified_piece_count,
        ctx.next_missing,
    ))
}

pub(super) fn decode_target_geometry(
    operation_kind: TransportOperationKind,
    target: &SwarmObjectTarget,
) -> InternalAdapterReturn<PieceGeometry> {
    target
        .piece_geometry_product()
        .decode_receipt(DecodePieceGeometryReceiptParams {
            accepted_form: target.form().geometry_form,
        })
        .map(|decoded| decoded.geometry)
        .map_err(|_| {
            Box::new(
                RqbitTransportError::from_verification_defect(RqbitVerificationDefectParams {
                    operation_kind: Some(operation_kind),
                    defect: RqbitVerificationDefectKind::OutboardHeaderDisagreement,
                    object_scope: project_object_error_scope(target),
                    offending_piece_index: None,
                })
                .into_transport_error(),
            )
        })
}

pub(super) fn emit_peer_bounds_if_reached(
    operation_kind: TransportOperationKind,
    adapter: &RqbitTransportAdapter,
    report: &PeerBoundReport,
) {
    if report.per_object_cap_reached {
        telemetry::emit_peer_bound_reached(
            operation_kind,
            RqbitSettingField::MaxPeerConnectionsPerObject,
            adapter.settings.max_peer_connections_per_object(),
            report.attempted_peers,
        );
    }
    if report.total_cap_reached {
        telemetry::emit_peer_bound_reached(
            operation_kind,
            RqbitSettingField::MaxTotalPeerConnections,
            adapter.settings.max_total_peer_connections(),
            report.attempted_peers,
        );
    }
}

pub(super) fn build_interruption_error(
    network_operation: TransportNetworkOperationKind,
    target: &SwarmObjectTarget,
    reason: TransportInterruptionReason,
    verified_piece_count: u64,
    next_missing_piece_index: Option<PieceIndex>,
) -> Box<TransportError> {
    let total_piece_count = target.piece_count();
    let progress = match next_missing_piece_index {
        None => {
            TransportResumableWindowProgress::from_window_state(TransportWindowProgressParams {
                geometry_form: target.form().geometry_form,
                state: TransportWindowProgressState::AllPiecesVerified {
                    verified_piece_count: 0_u64,
                },
            })
        }
        Some(next_missing) => {
            let floor = verified_piece_count.max(next_missing.index());
            let additional = total_piece_count
                .saturating_sub(floor)
                .saturating_sub(1_u64);
            let verified_pieces = VerifiedWindowPieceCount::WindowCount(
                u32::try_from(verified_piece_count).unwrap_or(u32::MAX),
            );
            TransportResumableWindowProgress::from_window_state(TransportWindowProgressParams {
                geometry_form: target.form().geometry_form,
                state: TransportWindowProgressState::MissingPiecesRemain {
                    verified_pieces,
                    next_missing_piece_index: next_missing,
                    additional_pieces_beyond_floor: additional,
                },
            })
        }
    };
    Box::new(
        RqbitTransportError::from_transfer_interruption(RqbitTransferInterruptionParams {
            network_operation,
            object_scope: project_object_error_scope(target),
            reason,
            progress,
        })
        .into_transport_error(),
    )
}

pub(super) fn session_unavailable_error(
    operation_kind: TransportOperationKind,
) -> Box<TransportError> {
    Box::new(
        RqbitTransportError::from_engine_fault(RqbitEngineFaultParams {
            operation_kind: Some(operation_kind),
            fault: RqbitEngineFaultKind::SessionUnavailable,
            summary: RqbitEngineDiagnosticSummary::from_static_fault(
                RqbitEngineFaultKind::SessionUnavailable,
            ),
        })
        .into_transport_error(),
    )
}

pub(super) fn execute_translate(
    adapter: &RqbitTransportAdapter,
    plan_params: TransportStagePlanParams,
    idempotency_key: StageIdempotencyKey,
    req: RootToLocatorTranslationEnvelope,
) -> InternalAdapterReturn<TransportFamilyOutput> {
    let op = TransportOperationKind::TranslateRootToLocator;
    let target = req.target();
    let geometry = decode_target_geometry(op, target)?;
    verify_piece_batch(
        adapter,
        op,
        idempotency_key,
        target,
        &geometry,
        req.verified_payload(),
    )?;
    let expected_locator_form = plan_params
        .target_form()
        .expected_swarm_locator_form(plan_params.locator_kind(), plan_params.swarm_codec_kind());
    let locator = adapter
        .engine
        .inner
        .derive_bittorrent_v1_locator(target, expected_locator_form)
        .map_err(|err| Box::new(err.into_transport_error()))?;
    let product =
        TransportLocatorTranslationProduct::try_new(TransportLocatorTranslationConstructorParams {
            form: TransportLocatorTranslationForm {
                target_form: plan_params.target_form(),
                locator_kind: plan_params.locator_kind(),
                swarm_codec_kind: plan_params.swarm_codec_kind(),
            },
            target: target.clone(),
            locator,
        })
        .map_err(|_| {
            Box::new(
                RqbitTransportError::from_engine_fault(RqbitEngineFaultParams {
                    operation_kind: Some(op),
                    fault: RqbitEngineFaultKind::TorrentMetadataInvalid,
                    summary: RqbitEngineDiagnosticSummary::from_static_fault(
                        RqbitEngineFaultKind::TorrentMetadataInvalid,
                    ),
                })
                .into_transport_error(),
            )
        })?;
    telemetry::emit_success_outcome(op, "locator_translated");
    Ok(TransportFamilyOutput::LocatorTranslated(product))
}

pub(super) async fn execute_stage(
    adapter: &RqbitTransportAdapter,
    plan_params: TransportStagePlanParams,
    idempotency_key: StageIdempotencyKey,
    req: ObjectSeedingTransferEnvelope,
) -> InternalAdapterReturn<TransportFamilyOutput> {
    let op = TransportOperationKind::StageVerifiedObjectForSeeding;
    let target = req.target();
    let geometry = decode_target_geometry(op, target)?;

    verify_piece_batch(
        adapter,
        op,
        idempotency_key,
        target,
        &geometry,
        req.verified_payload(),
    )?;

    let key = SwarmObjectKey::from_target(target);
    let bound_report =
        adapter
            .engine
            .inner
            .inject_candidate_peers(&key, req.candidate_peers(), &adapter.settings);
    emit_peer_bounds_if_reached(op, adapter, &bound_report);

    let start_monotonic = read_monotonic_millis(&adapter.clock_deps, op, idempotency_key)?;

    #[cfg(test)]
    {
        let mut attempt: u32 = 0_u32;
        let deadline_millis = adapter.settings.call_deadline_millis();
        while matches!(
            adapter.engine.inner.current_test_fault(),
            EngineTestFault::ForceStageEngineInterruption
        ) {
            let now_monotonic = read_monotonic_millis(&adapter.clock_deps, op, idempotency_key)?;
            let elapsed = now_monotonic.saturating_sub(start_monotonic);
            let first_piece = match req.verified_payload() {
                VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => None,
                VerifiedPieceBatchPayload::Pieces { pieces } => {
                    pieces.first().map(|p| p.piece_index())
                }
            };
            if elapsed >= deadline_millis {
                telemetry::emit_deadline_elapsed_event(op, deadline_millis, 0_u64);
                return Err(build_interruption_error(
                    TransportNetworkOperationKind::StageVerifiedObjectForSeeding,
                    target,
                    TransportInterruptionReason::CallDeadlineElapsed,
                    0_u64,
                    first_piece,
                ));
            }
            wait_retry_or_interrupt(
                adapter,
                RetryAttemptContext {
                    network_op: TransportNetworkOperationKind::StageVerifiedObjectForSeeding,
                    target,
                    idempotency_key,
                    elapsed,
                    attempt,
                    verified_piece_count: 0_u64,
                    next_missing: first_piece,
                    exhausted_reason: TransportInterruptionReason::PeerDisconnected,
                },
            )
            .await?;
            attempt = attempt.saturating_add(1_u32);
        }
    }

    let _ = start_monotonic;
    let (registered_locators, staged_piece_count, complete_object_staged) =
        match req.verified_payload() {
            VerifiedPieceBatchPayload::EmptyObjectRootLeaf { root_leaf_slice } => adapter
                .engine
                .inner
                .stage_verified_empty_leaf(&key, req.locators(), root_leaf_slice.clone()),
            VerifiedPieceBatchPayload::Pieces { pieces } => adapter
                .engine
                .inner
                .stage_verified_pieces(&key, req.locators(), pieces.clone(), target.piece_count()),
        };

    let output = VerifiedSeedStagingOutput::try_new(VerifiedSeedStagingOutputConstructorParams {
        form: plan_params.computed_output_form(),
        target: target.clone(),
        registered_locators,
        staged_piece_count,
        complete_object_staged,
    })
    .map_err(|_| session_unavailable_error(op))?;
    telemetry::emit_success_outcome(op, "object_staged_for_seeding");
    Ok(TransportFamilyOutput::ObjectStagedForSeeding(output))
}
