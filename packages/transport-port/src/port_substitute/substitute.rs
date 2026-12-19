//! Stateful in-memory [`ITransportPort`] substitute [`TransportPortSubstitute`] simulating peer transfers, post-transport streaming Merkle corrupted-piece refusals, and verified-boundary disconnects (`SW-01`, `EC-02`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Formatter};
use std::future::ready;
use std::mem::replace;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::piece_geometry::PieceIndex;

use crate::acceptance::{
    AcceptTransportCompositionDeps, AcceptTransportCompositionParams, accept_transport_composition,
};
use crate::declaration::{
    PieceAcquisitionSelection, SwarmObjectTarget, TransportDeclaration, TransportHolderScope,
    TransportTransferEnvelope, ValidateTransportTransferEnvelopeParams,
};
use crate::error::{
    TransportDeclarationValidationRefusalParams, TransportError, TransportNetworkOperationKind,
    TransportOperationKindNarrowing, TransportPieceMerkleVerificationRefusalParams,
    TransportReceiptBoundary, TransportResumableTransferInterruptedParams,
};
use crate::port::{
    ITransportPort, TransportPortCallFuture, TransportPortParams, TransportPortPayload,
};

use super::interface::{
    InspectSubstituteTargetParams, InspectSubstituteTargetPayload, InternalBoxedPortReturn,
    SetSubstituteServiceStateParams, SetSubstituteServiceStatePayload, SimulatedSwarmObjectKey,
    SubstituteTargetInspection, TransportDisconnectRule, TransportPortSubstituteConstructorParams,
    TransportSubstituteServiceState,
};
use super::simulated_swarm::{SwarmAcquireEvaluation, TransportSimulatedSwarm};
use super::substitute_faults::{
    PendingFaultAction, build_interrupted_window_progress, evaluate_pending_fault_action,
    project_object_error_scope, service_state_label, service_state_persistence,
    translate_envelope_to_output,
};
use super::substitute_helpers::{
    build_pre_decode_acceptance_payload, map_composition_refusal_to_transport_error,
};
use super::substitute_swarm_ops::{
    BuildAcquisitionOutputInput, build_missing_or_unseeded_error, build_seed_disconnect_progress,
    build_verified_acquisition_output, check_holder_scope_gate, emit_substitute_outcome_event,
    execute_seed_staging_on_swarm,
};

#[derive(Default)]
struct LocalVerifiedTargetProgress {
    verified_piece_indices: BTreeSet<PieceIndex>,
    verified_empty_root_leaf: bool,
}

struct SubstituteRuntimeState {
    active_state: TransportSubstituteServiceState,
    local_verified_targets: BTreeMap<SimulatedSwarmObjectKey, LocalVerifiedTargetProgress>,
    recorded_invocation_count: u64,
}

/// Stateful in-memory [`ITransportPort`] substitute backed by [`TransportSimulatedSwarm`] (`SW-01`, `EC-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v2, EC-02@v2, BRANCH-SUBSTITUTE-NEW-EXPLICIT-STATE, BRANCH-INVOKE-TRANSLATE-ROOT-TO-LOCATOR
/// // Contract: TransportPortSubstitute::new constructs an explicit-state ITransportPort substitute that translates an authenticated 0-byte SwarmObjectTarget into a canonical BitTorrentV1 SwarmLocatorProduct.
/// // Arrange: HealthySwarm TransportPortSubstituteConstructorParams, a TranslateRootToLocator TransportPortParams, and a 0-byte translation TransportPortPayload.
/// // Act: construct TransportPortSubstitute::new and poll ITransportPort::invoke.
/// // Assert: invoke resolves immediately to Ok(TransportFamilyOutput::LocatorTranslated) and inspect_target_state records 1 invocation.
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
/// use transport_port::declaration::{
///     TransportFamilyOutput, TransportOperationKind, TransportStagePlanParamsOverrides,
///     TransportTransferEnvelope, build_root_to_locator_translation_envelope,
///     build_transport_stage_plan_params,
/// };
/// use transport_port::port::{
///     ITransportPort, TransportPortParamsOverrides, TransportPortPayloadOverrides,
///     build_transport_port_params, build_transport_port_payload,
/// };
/// use transport_port::port_substitute::{
///     InspectSubstituteTargetParamsOverrides, InspectSubstituteTargetPayloadOverrides,
///     TransportPortSubstitute, TransportPortSubstituteConstructorParamsOverrides,
///     build_inspect_substitute_target_params, build_inspect_substitute_target_payload,
///     build_transport_port_substitute_constructor_params,
/// };
///
/// // Arrange
/// let translation_env = build_root_to_locator_translation_envelope(Default::default());
/// let target = translation_env.target().clone();
/// let plan_params = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
///     operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
///     target_form: Some(target.form()),
///     locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
///     swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
///     peer_dial_policy: Some(None),
/// });
/// let substitute = TransportPortSubstitute::new(
///     build_transport_port_substitute_constructor_params(
///         TransportPortSubstituteConstructorParamsOverrides::default(),
///     ),
/// );
/// let port_params = build_transport_port_params(TransportPortParamsOverrides {
///     plan_params: Some(plan_params),
/// });
/// let port_payload = build_transport_port_payload(TransportPortPayloadOverrides {
///     execution_context: None,
///     envelope: Some(TransportTransferEnvelope::TranslateRootToLocator(
///         translation_env,
///     )),
/// });
///
/// // Act
/// let mut fut = substitute.invoke(port_params, port_payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) else {
///     panic!("in-memory substitute resolves immediately");
/// };
/// let inspection = substitute.inspect_target_state(
///     build_inspect_substitute_target_params(InspectSubstituteTargetParamsOverrides),
///     build_inspect_substitute_target_payload(InspectSubstituteTargetPayloadOverrides {
///         target: Some(target),
///     }),
/// );
///
/// // Assert
/// assert!(matches!(outcome, Ok(TransportFamilyOutput::LocatorTranslated(_))));
/// assert_eq!(inspection.recorded_invocation_count, 1);
/// ```
pub struct TransportPortSubstitute {
    declaration: TransportDeclaration,
    holder_scope: Option<TransportHolderScope>,
    simulated_swarm: TransportSimulatedSwarm,
    runtime_state: Mutex<SubstituteRuntimeState>,
}

impl Debug for TransportPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let (state_label, state_persistence, tracked_targets, invocation_count) = {
            let guard = self
                .runtime_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (
                service_state_label(&guard.active_state),
                service_state_persistence(&guard.active_state),
                guard.local_verified_targets.len(),
                guard.recorded_invocation_count,
            )
        };
        f.debug_struct("TransportPortSubstitute")
            .field("member_identifier", &self.declaration.identifier().name())
            .field("has_holder_scope", &self.holder_scope.is_some())
            .field("active_state", &state_label)
            .field("active_state_persistence", &state_persistence)
            .field("locally_tracked_target_count", &tracked_targets)
            .field("recorded_invocation_count", &invocation_count)
            .field("simulated_swarm", &self.simulated_swarm)
            .finish()
    }
}

impl TransportPortSubstitute {
    /// Constructs a [`TransportPortSubstitute`] in an explicit initial service state with zero hidden defaults.
    #[must_use]
    pub fn new(params: TransportPortSubstituteConstructorParams) -> Self {
        Self {
            declaration: params.declaration,
            holder_scope: params.holder_scope,
            simulated_swarm: params.simulated_swarm,
            runtime_state: Mutex::new(SubstituteRuntimeState {
                active_state: params.initial_state,
                local_verified_targets: BTreeMap::new(),
                recorded_invocation_count: 0_u64,
            }),
        }
    }

    /// Replaces the active [`TransportSubstituteServiceState`] atomically and returns the prior state.
    #[must_use]
    pub fn set_service_state(
        &self,
        params: SetSubstituteServiceStateParams,
        payload: SetSubstituteServiceStatePayload,
    ) -> TransportSubstituteServiceState {
        let _ = params;
        let mut guard = self
            .runtime_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        replace(&mut guard.active_state, payload.next_state)
    }

    /// Projects shared [`TransportSimulatedSwarm`] and per-handle local verified-piece state for `payload.target` in separate non-overlapping mutex blocks.
    #[must_use]
    pub fn inspect_target_state(
        &self,
        params: InspectSubstituteTargetParams,
        payload: InspectSubstituteTargetPayload,
    ) -> SubstituteTargetInspection {
        let _ = params;
        let object_key = SimulatedSwarmObjectKey::from_target(&payload.target);
        let max_piece_count = payload.target.piece_count();
        let (locally_verified_piece_indices, locally_verified_empty_root_leaf, invocation_count) = {
            let guard = self
                .runtime_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let (indices, empty_leaf) = match guard.local_verified_targets.get(&object_key) {
                Some(progress) => {
                    let filtered: BTreeSet<PieceIndex> = progress
                        .verified_piece_indices
                        .iter()
                        .copied()
                        .filter(|idx| idx.index() < max_piece_count)
                        .collect();
                    (filtered, progress.verified_empty_root_leaf)
                }
                None => (BTreeSet::new(), false),
            };
            (indices, empty_leaf, guard.recorded_invocation_count)
        };
        let swarm_snapshot = self.simulated_swarm.inspect_target(&payload.target);
        SubstituteTargetInspection {
            object_key,
            staged_in_swarm: swarm_snapshot.staged_in_swarm,
            staged_piece_count: swarm_snapshot.staged_piece_count,
            complete_object_staged: swarm_snapshot.complete_object_staged,
            registered_locators: swarm_snapshot.registered_locators,
            locally_verified_piece_indices,
            locally_verified_empty_root_leaf,
            recorded_invocation_count: invocation_count,
        }
    }

    fn record_local_verified_pieces(
        &self,
        object_key: SimulatedSwarmObjectKey,
        verified_indices: &[PieceIndex],
        verified_empty_root_leaf: bool,
    ) -> u64 {
        let mut guard = self
            .runtime_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = guard.local_verified_targets.entry(object_key).or_default();
        for &piece_index in verified_indices {
            entry.verified_piece_indices.insert(piece_index);
        }
        if verified_empty_root_leaf {
            entry.verified_empty_root_leaf = true;
        }
        u64::try_from(entry.verified_piece_indices.len()).unwrap_or(u64::MAX)
    }

    fn read_local_verified_count(&self, object_key: SimulatedSwarmObjectKey) -> u64 {
        let guard = self
            .runtime_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .local_verified_targets
            .get(&object_key)
            .map_or(0_u64, |entry| {
                u64::try_from(entry.verified_piece_indices.len()).unwrap_or(u64::MAX)
            })
    }

    fn handle_disconnect_fault(
        &self,
        rule: TransportDisconnectRule,
        params: TransportPortParams,
        idempotency_key: StageIdempotencyKey,
        envelope: &TransportTransferEnvelope,
    ) -> TransportError {
        let plan = params.plan_params;
        let network_operation_kind =
            match TransportNetworkOperationKind::narrow(plan.operation_kind()) {
                TransportOperationKindNarrowing::Network(net_op) => net_op,
                TransportOperationKindNarrowing::NonNetwork(_) => {
                    TransportNetworkOperationKind::AcquireVerifiedPieces
                }
            };
        let target = envelope.target();
        let object_scope = project_object_error_scope(target);
        let requested_cap =
            usize::try_from(rule.verified_pieces_before_interruption).unwrap_or(usize::MAX);

        let progress = match envelope {
            TransportTransferEnvelope::TranslateRootToLocator(_) => {
                build_interrupted_window_progress(target.form().geometry_form, 0, 0, None)
            }
            TransportTransferEnvelope::StageVerifiedObjectForSeeding(seed_env) => {
                build_seed_disconnect_progress(&self.simulated_swarm, seed_env, requested_cap)
            }
            TransportTransferEnvelope::AcquireVerifiedPieces(acq_env) => {
                let object_key = SimulatedSwarmObjectKey::from_target(target);
                match acq_env.selection() {
                    PieceAcquisitionSelection::EmptyObjectRootLeaf => {
                        build_interrupted_window_progress(target.form().geometry_form, 0, 0, None)
                    }
                    PieceAcquisitionSelection::MissingPieces { piece_indices } => {
                        let max_commit = requested_cap.min(piece_indices.len().saturating_sub(1));
                        let verified_prefix =
                            self.simulated_swarm.verified_leading_prefix_for_disconnect(
                                target,
                                acq_env.locators(),
                                &piece_indices[..max_commit],
                            );
                        let cumulative_local = if verified_prefix.is_empty() {
                            self.read_local_verified_count(object_key)
                        } else {
                            self.record_local_verified_pieces(object_key, &verified_prefix, false)
                        };
                        let next_missing = piece_indices.get(verified_prefix.len()).copied();
                        build_interrupted_window_progress(
                            target.form().geometry_form,
                            target.piece_count(),
                            cumulative_local,
                            next_missing,
                        )
                    }
                }
            }
        };

        tracing::warn!(
            member_identifier = self.declaration.identifier().name(),
            operation_kind = plan.operation_kind().name(),
            interruption_reason = rule.reason.name(),
            verified_piece_count = progress.verified_piece_count(),
            remaining_piece_count = progress.remaining_piece_count(),
            "transport port substitute interrupted transfer at verified piece boundary"
        );

        TransportError::resumable_transfer_interrupted(
            TransportResumableTransferInterruptedParams {
                member_identifier: Some(self.declaration.identifier()),
                idempotency_key: Some(idempotency_key),
                network_operation_kind,
                object_scope,
                locator_kind: plan.locator_kind(),
                reason: rule.reason,
                progress,
            },
        )
    }

    fn execute_healthy_swarm_operation(
        &self,
        params: TransportPortParams,
        idempotency_key: StageIdempotencyKey,
        envelope: &TransportTransferEnvelope,
    ) -> InternalBoxedPortReturn {
        let member = self.declaration.identifier();
        let plan = params.plan_params;
        match envelope {
            TransportTransferEnvelope::TranslateRootToLocator(translation_env) => {
                translate_envelope_to_output(
                    member,
                    plan,
                    idempotency_key,
                    envelope,
                    translation_env,
                )
            }
            TransportTransferEnvelope::StageVerifiedObjectForSeeding(seed_env) => {
                execute_seed_staging_on_swarm(
                    &self.simulated_swarm,
                    member,
                    plan,
                    idempotency_key,
                    seed_env,
                )
            }
            TransportTransferEnvelope::AcquireVerifiedPieces(acq_env) => {
                let target = acq_env.target();
                let object_key = SimulatedSwarmObjectKey::from_target(target);
                match self.simulated_swarm.evaluate_acquire(
                    target,
                    acq_env.locators(),
                    acq_env.selection(),
                    !acq_env.candidate_peers().is_empty(),
                ) {
                    SwarmAcquireEvaluation::Ready {
                        active_locator,
                        verified_payload,
                        verified_indices,
                        verified_empty_root_leaf,
                    } => {
                        let cumulative_verified_count = self.record_local_verified_pieces(
                            object_key,
                            &verified_indices,
                            verified_empty_root_leaf,
                        );
                        build_verified_acquisition_output(BuildAcquisitionOutputInput {
                            member,
                            plan,
                            idempotency_key,
                            target,
                            active_locator,
                            verified_payload,
                            cumulative_verified_count,
                        })
                    }
                    SwarmAcquireEvaluation::MissingOrUnseeded {
                        verified_prefix_indices,
                        earliest_missing_piece_index,
                    } => {
                        let cumulative_local = if verified_prefix_indices.is_empty() {
                            self.read_local_verified_count(object_key)
                        } else {
                            self.record_local_verified_pieces(
                                object_key,
                                &verified_prefix_indices,
                                false,
                            )
                        };
                        build_missing_or_unseeded_error(
                            member,
                            plan,
                            idempotency_key,
                            target,
                            cumulative_local,
                            earliest_missing_piece_index,
                        )
                    }
                    SwarmAcquireEvaluation::ValidationError(error) => {
                        Err(Box::new(TransportError::declaration_validation_refusal(
                            TransportDeclarationValidationRefusalParams {
                                member_identifier: Some(member),
                                operation_kind: Some(plan.operation_kind()),
                                idempotency_key: Some(idempotency_key),
                                boundary: TransportReceiptBoundary::EmittedOutput,
                                error,
                            },
                        )))
                    }
                }
            }
        }
    }

    fn invoke_synchronously(
        &self,
        params: TransportPortParams,
        payload: TransportPortPayload,
    ) -> InternalBoxedPortReturn {
        {
            let mut guard = self
                .runtime_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.recorded_invocation_count = guard.recorded_invocation_count.saturating_add(1_u64);
        }

        let idempotency_key = payload.execution_context.idempotency_key;
        let member = self.declaration.identifier();
        let op = params.plan_params.operation_kind();

        if let Some(scope_err) =
            check_holder_scope_gate(self.holder_scope.as_ref(), member, params, idempotency_key)
        {
            return Err(Box::new(scope_err));
        }

        let acceptance_payload = build_pre_decode_acceptance_payload(&payload.envelope);
        if let Err(refusal) = accept_transport_composition(
            &AcceptTransportCompositionDeps,
            AcceptTransportCompositionParams {
                declaration: self.declaration.clone(),
                holder_scope: self.holder_scope.clone(),
                stage_plan_params: params.plan_params,
                execution_scope: idempotency_key.scope_kind(),
            },
            acceptance_payload,
        ) {
            return Err(Box::new(map_composition_refusal_to_transport_error(
                member,
                params.plan_params,
                idempotency_key,
                refusal,
            )));
        }

        if let Err(declaration_error) =
            payload
                .envelope
                .validate_receipt(ValidateTransportTransferEnvelopeParams {
                    accepted_form: params.plan_params.expected_input_form(),
                })
        {
            return Err(Box::new(TransportError::declaration_validation_refusal(
                TransportDeclarationValidationRefusalParams {
                    member_identifier: Some(member),
                    operation_kind: Some(op),
                    idempotency_key: Some(idempotency_key),
                    boundary: TransportReceiptBoundary::InputEnvelope,
                    error: declaration_error,
                },
            )));
        }

        let fault_action = {
            let mut guard = self
                .runtime_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            evaluate_pending_fault_action(
                &mut guard.active_state,
                member,
                op,
                idempotency_key,
                &payload.envelope,
            )
        };

        match fault_action {
            PendingFaultAction::OuterEdge(err) => Err(err),
            PendingFaultAction::CorruptedPiece {
                rule,
                offending_piece_index,
            } => {
                let target: &SwarmObjectTarget = payload.envelope.target();
                tracing::warn!(
                    member_identifier = member.name(),
                    operation_kind = op.name(),
                    wire_framing = rule.wire_framing.name(),
                    verification_authority = self.declaration.verification_authority().name(),
                    failure_reason = rule.failure_reason.name(),
                    "transport port substitute rejected corrupted piece via post-transport streaming Merkle check"
                );
                Err(Box::new(TransportError::piece_merkle_verification_refusal(
                    TransportPieceMerkleVerificationRefusalParams {
                        member_identifier: Some(member),
                        operation_kind: Some(op),
                        idempotency_key: Some(idempotency_key),
                        object_scope: project_object_error_scope(target),
                        merkle_codec_kind: target.form().merkle_codec_kind,
                        swarm_codec_kind: params.plan_params.swarm_codec_kind(),
                        offending_piece_index,
                        reason: rule.failure_reason,
                    },
                )))
            }
            PendingFaultAction::Disconnect(rule) => Err(Box::new(self.handle_disconnect_fault(
                rule,
                params,
                idempotency_key,
                &payload.envelope,
            ))),
            PendingFaultAction::None => {
                self.execute_healthy_swarm_operation(params, idempotency_key, &payload.envelope)
            }
        }
    }
}

impl ITransportPort for TransportPortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: TransportPortParams,
        payload: TransportPortPayload,
    ) -> TransportPortCallFuture<'a> {
        let started_at = Instant::now();
        let member_name = self.declaration.identifier().name();
        let op_name = params.plan_params.operation_kind().name();
        let scope_name = payload
            .execution_context
            .idempotency_key
            .scope_kind()
            .name();
        let span = tracing::info_span!(
            "transport_port_substitute_invoke",
            member_identifier = member_name,
            stage_operation = op_name,
            execution_scope = scope_name
        );
        let outcome = {
            let _entered = span.enter();
            let result = self.invoke_synchronously(params, payload);
            let elapsed_micros =
                u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
            emit_substitute_outcome_event(elapsed_micros, member_name, op_name, &result);
            result.map_err(|boxed| *boxed)
        };
        Box::pin(ready(outcome))
    }
}
