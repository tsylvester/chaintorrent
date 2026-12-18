//! Per-operation stateful custody lifecycle execution for [`super::test_contract_harness_support::ReferenceSeedHostHarness`].

#![allow(clippy::expect_used)]

use std::sync::Mutex;

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, ParameterSetDigestReceiptParams,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleOutboardParams, DecodeMerkleRootParams, DecodeMerkleVerifiedSliceParams,
    MerkleRoot, MerkleRootProduct, MerkleRootView,
};
use protocol_products::piece_geometry::DecodePieceGeometryReceiptParams;
use protocol_products::swarm_locators::DecodeSwarmLocatorParams;

use crate::acceptance::{
    SeedHostAcceptanceDeps, SeedHostAcceptanceParams, SeedHostAcceptancePayload, accept_seed_host,
};
use crate::declaration::{
    ObjectSeedingDirective, SeedHostCustodyAuditStatus, SeedHostCustodyState, SeedHostDeclaration,
    SeedHostEvictionPolicy, SeedHostFinalityMode, SeedHostIdentifier, SeedHostInput,
    SeedHostInputSlot, SeedHostInvocationEnvelope, SeedHostOperationKind, SeedHostOperationPayload,
    SeedHostOutput, SeedHostOutputConstructorParams, SeedHostOutputOverrides,
    SeedHostOutputPayload, SeedHostPinCustodyRequest, SeedHostPlanParams,
    SeedHostQuotaAdditionParams, SeedHostSingleUseTicket, build_seed_host_output,
};
use crate::error::{
    SeedHostBoundaryError, SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause,
    SeedHostPreEffectDisposition, SeedHostPreEffectRefusal, SeedHostRecoverableValueRefusal,
    SeedHostSlotBoundary,
};
use crate::port::{SeedHostPortParams, SeedHostPortPayload, SeedHostPortReturn};

use super::interface::{OptionalTicketCommitOutcome, OptionalTicketCommitReturn, StoredHoldingKey};

use super::test_contract_harness_queries::{
    execute_challenge_custody, execute_inspect_archive, execute_settlement,
    prepare_evict_voluntary, prepare_update_policy,
};
use super::test_contract_harness_support::{
    HarnessFaultMode, ReferencePortState, StoredHolding, compute_snapshot, encode_holding_record,
    map_refusal_with_fault,
};

pub(super) fn decode_verified_merkle_root(
    product: &MerkleRootProduct,
) -> Result<MerkleRoot, SeedHostBoundaryError> {
    let decoded = product
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: product.form(),
        })
        .map_err(SeedHostBoundaryError::MerkleCommitment)?;
    match decoded.view {
        MerkleRootView::Ciphertext { root, .. }
        | MerkleRootView::Sidecar { root, .. }
        | MerkleRootView::PlaintextPublic { root }
        | MerkleRootView::PlaintextKeyed { root, .. }
        | MerkleRootView::ClaimSet { root } => Ok(root),
        MerkleRootView::PlaintextAbsent => Err(SeedHostBoundaryError::Declaration(
            crate::declaration::SeedHostDeclarationError::ZeroDeduplicationIdentity,
        )),
    }
}

pub(super) fn execute_reference_port_call(
    declaration: &SeedHostDeclaration,
    fault_mode: HarnessFaultMode,
    state_lock: &Mutex<ReferencePortState>,
    params: SeedHostPortParams,
    payload: SeedHostPortPayload,
) -> SeedHostPortReturn {
    let member_id = declaration.member_id();
    let plan_params = params.plan_params;
    let operation = plan_params.operation();

    {
        let state = state_lock.lock().expect("reference state lock unpoisoned");
        if let Some(settled) = state.settled_stages.get(&payload.idempotency_key) {
            return Ok(settled.clone());
        }
    }

    if fault_mode == HarnessFaultMode::RefuseAllPortCalls {
        return Err(map_refusal_with_fault(
            fault_mode,
            member_id,
            operation,
            None,
            None,
            None,
            payload.envelope.into_single_use_ticket(),
        ));
    }

    if fault_mode == HarnessFaultMode::AcceptAllWithoutValidation {
        return Ok(build_seed_host_output(SeedHostOutputOverrides::default()));
    }

    let input = match payload.envelope {
        SeedHostInvocationEnvelope::Fresh(input) => input,
        SeedHostInvocationEnvelope::ResumeByKey => {
            return Err(SeedHostError::new(SeedHostErrorParams {
                operation: Some(operation),
                cause: SeedHostInfallibleCause::PreEffectRefusal {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    member_id: Some(member_id),
                    refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound {
                        stage_key: payload.idempotency_key,
                    },
                    unconsumed_single_use_ticket: None,
                },
            }));
        }
    };

    if input.operation_kind() != operation {
        return Err(map_refusal_with_fault(
            fault_mode,
            member_id,
            operation,
            None,
            None,
            None,
            input.into_single_use_ticket(),
        ));
    }

    if let Err(comp_refusal) = accept_seed_host(
        &SeedHostAcceptanceDeps,
        SeedHostAcceptanceParams {
            declaration: declaration.clone(),
            plan_params,
        },
        SeedHostAcceptancePayload {
            input_form: input.input_form(),
        },
    ) {
        return Err(map_refusal_with_fault(
            fault_mode,
            member_id,
            operation,
            None,
            None,
            Some(comp_refusal),
            input.into_single_use_ticket(),
        ));
    }

    if fault_mode == HarnessFaultMode::EmitMismatchedOutputOperation {
        let state = state_lock.lock().expect("reference state lock unpoisoned");
        let snapshot = compute_snapshot(&state, &plan_params).expect("valid snapshot");
        return Ok(SeedHostOutput::try_new(SeedHostOutputConstructorParams {
            payload: SeedHostOutputPayload::ArchiveSnapshot {
                holdings: Vec::new(),
            },
            capacity_snapshot: snapshot,
        })
        .expect("valid archive output"));
    }

    let mut state = state_lock.lock().expect("reference state lock unpoisoned");
    let result = dispatch_borrowed_input(&mut state, member_id, fault_mode, &plan_params, input);
    if let Ok(ref output) = result {
        state
            .settled_stages
            .insert(payload.idempotency_key, output.clone());
    }
    result
}

fn dispatch_borrowed_input(
    state: &mut ReferencePortState,
    member_id: SeedHostIdentifier,
    fault_mode: HarnessFaultMode,
    plan_params: &SeedHostPlanParams,
    input: SeedHostInput,
) -> SeedHostPortReturn {
    let operation = plan_params.operation();
    let decoded_outcome = match input.payload() {
        SeedHostOperationPayload::PinCustody(req) => {
            prepare_pin_custody(state, member_id, plan_params, req)
        }
        SeedHostOperationPayload::Settlement(req) => {
            execute_settlement(state, member_id, plan_params, req).map(PreparedStep::Completed)
        }
        SeedHostOperationPayload::UpdateHoldingPolicy(req) => {
            prepare_update_policy(state, plan_params, req)
        }
        SeedHostOperationPayload::EvictVoluntary(req) => {
            prepare_evict_voluntary(state, member_id, plan_params, req)
        }
        SeedHostOperationPayload::ChallengeCustody(req) => {
            execute_challenge_custody(state, member_id, plan_params, req)
                .map(PreparedStep::Completed)
        }
        SeedHostOperationPayload::InspectArchive(req) => {
            execute_inspect_archive(state, plan_params, req).map(PreparedStep::Completed)
        }
    };

    match decoded_outcome {
        Err(PreCommitFailure::Boundary(slot, err)) => Err(map_refusal_with_fault(
            fault_mode,
            member_id,
            operation,
            slot,
            Some(err),
            None,
            input.into_single_use_ticket(),
        )),
        Err(PreCommitFailure::QuotaExceeded {
            obligated_bytes,
            voluntary_bytes,
            requested_additional_bytes,
        }) => {
            let ticket = if fault_mode == HarnessFaultMode::DropSingleUseTicketOnRefusal {
                None
            } else {
                input.into_single_use_ticket()
            };
            if fault_mode == HarnessFaultMode::ReturnPreEffectFailureOnRefusal {
                return Err(map_refusal_with_fault(
                    fault_mode, member_id, operation, None, None, None, ticket,
                ));
            }
            Err(SeedHostError::new(SeedHostErrorParams {
                operation: Some(operation),
                cause: SeedHostInfallibleCause::RecoverableValueRefusal {
                    member_id: Some(member_id),
                    refusal: SeedHostRecoverableValueRefusal::CapacityQuotaExceeded {
                        quota: plan_params.capacity_quota(),
                        obligated_bytes,
                        voluntary_bytes,
                        requested_additional_bytes,
                    },
                    unconsumed_single_use_ticket: ticket,
                },
            }))
        }
        Err(PreCommitFailure::DirectError(err)) => Err(err),
        Ok(PreparedStep::Completed(output)) => Ok(output),
        Ok(PreparedStep::PendingPin(mut pending)) => {
            let committed_ticket = commit_optional_ticket(
                input.into_single_use_ticket(),
                fault_mode,
                member_id,
                operation,
            )?;
            if let Some(dep) = committed_ticket.emitted_deployment_id {
                pending.deployment_id = Some(dep);
            }
            let key = StoredHoldingKey {
                object_role: pending.object_role,
                root: pending.root,
            };
            state.holdings.insert(key, pending.clone());
            let holding = encode_holding_record(
                &pending,
                plan_params.merkle_codec_kind(),
                plan_params.swarm_codec_kind(),
                plan_params.emitted_locator_kind(),
            )
            .expect("valid stored holding record");
            let snapshot = compute_snapshot(state, plan_params).expect("valid snapshot");
            Ok(SeedHostOutput::try_new(SeedHostOutputConstructorParams {
                payload: SeedHostOutputPayload::CustodyPinned {
                    holding,
                    commit_receipt: committed_ticket.commit_receipt,
                },
                capacity_snapshot: snapshot,
            })
            .expect("valid CustodyPinned output"))
        }
        Ok(PreparedStep::PendingUpdate { key, mut updated }) => {
            let committed_ticket = commit_optional_ticket(
                input.into_single_use_ticket(),
                fault_mode,
                member_id,
                operation,
            )?;
            if let Some(dep) = committed_ticket.emitted_deployment_id {
                updated.deployment_id = Some(dep);
            }
            state.holdings.insert(key, updated.clone());
            let holding = encode_holding_record(
                &updated,
                plan_params.merkle_codec_kind(),
                plan_params.swarm_codec_kind(),
                plan_params.emitted_locator_kind(),
            )
            .expect("valid updated holding record");
            let snapshot = compute_snapshot(state, plan_params).expect("valid snapshot");
            Ok(SeedHostOutput::try_new(SeedHostOutputConstructorParams {
                payload: SeedHostOutputPayload::HoldingPolicyUpdated {
                    holding,
                    commit_receipt: committed_ticket.commit_receipt,
                },
                capacity_snapshot: snapshot,
            })
            .expect("valid HoldingPolicyUpdated output"))
        }
        Ok(PreparedStep::PendingEvict {
            keys_to_evict,
            evicted_roots,
            reclaimed_bytes,
        }) => {
            let committed_ticket = commit_optional_ticket(
                input.into_single_use_ticket(),
                fault_mode,
                member_id,
                operation,
            )?;
            for k in keys_to_evict {
                state.holdings.remove(&k);
            }
            let snapshot = compute_snapshot(state, plan_params).expect("valid snapshot");
            Ok(SeedHostOutput::try_new(SeedHostOutputConstructorParams {
                payload: SeedHostOutputPayload::VoluntaryEvicted {
                    evicted_voluntary_roots: evicted_roots,
                    reclaimed_bytes,
                    commit_receipt: committed_ticket.commit_receipt,
                },
                capacity_snapshot: snapshot,
            })
            .expect("valid VoluntaryEvicted output"))
        }
    }
}

fn commit_optional_ticket(
    ticket_opt: Option<SeedHostSingleUseTicket>,
    fault_mode: HarnessFaultMode,
    member_id: SeedHostIdentifier,
    operation: SeedHostOperationKind,
) -> OptionalTicketCommitReturn {
    let Some(ticket) = ticket_opt else {
        return Ok(OptionalTicketCommitOutcome {
            commit_receipt: None,
            emitted_deployment_id: None,
        });
    };
    match ticket.commit_for_custody_or_emission(SingleUseCommitParams {
        mode: SingleUseCommitMode::DurableStoreCustody,
    }) {
        Ok(committed) => Ok(OptionalTicketCommitOutcome {
            commit_receipt: Some(committed.commit_receipt),
            emitted_deployment_id: committed.emitted_deployment_id,
        }),
        Err(commit_err) => {
            let reason = commit_err.reason().clone();
            Err(map_refusal_with_fault(
                fault_mode,
                member_id,
                operation,
                Some(SeedHostSlotBoundary::Input(
                    SeedHostInputSlot::SingleUseTicket,
                )),
                Some(SeedHostBoundaryError::Declaration(reason)),
                None,
                Some(commit_err.into_unconsumed()),
            ))
        }
    }
}

pub(super) enum PreparedStep {
    Completed(SeedHostOutput),
    PendingPin(StoredHolding),
    PendingUpdate {
        key: StoredHoldingKey,
        updated: StoredHolding,
    },
    PendingEvict {
        keys_to_evict: Vec<StoredHoldingKey>,
        evicted_roots: Vec<MerkleRootProduct>,
        reclaimed_bytes: u64,
    },
}

pub(super) enum PreCommitFailure {
    Boundary(Option<SeedHostSlotBoundary>, SeedHostBoundaryError),
    QuotaExceeded {
        obligated_bytes: u64,
        voluntary_bytes: u64,
        requested_additional_bytes: u64,
    },
    DirectError(SeedHostError),
}

fn prepare_pin_custody(
    state: &ReferencePortState,
    _member_id: crate::declaration::SeedHostIdentifier,
    plan_params: &SeedHostPlanParams,
    req: &SeedHostPinCustodyRequest,
) -> Result<PreparedStep, PreCommitFailure> {
    let root = decode_verified_merkle_root(req.target_root()).map_err(|e| {
        PreCommitFailure::Boundary(
            Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::TargetRoot)),
            e,
        )
    })?;
    if let Some(dep) = req.deployment_id() {
        let _ = dep
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: dep.form_descriptor(),
            })
            .map_err(|e| {
                PreCommitFailure::Boundary(
                    Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::DeploymentId)),
                    SeedHostBoundaryError::DeploymentIdentity(e),
                )
            })?;
    }
    if let Some(psd) = req.parameter_set_digest() {
        let _ = psd
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: psd.form_descriptor(),
            })
            .map_err(|e| {
                PreCommitFailure::Boundary(
                    Some(SeedHostSlotBoundary::Input(
                        SeedHostInputSlot::ParameterSetDigest,
                    )),
                    SeedHostBoundaryError::DeploymentIdentity(e),
                )
            })?;
    }
    if let Some(geom) = req.piece_geometry() {
        let _ = geom
            .decode_receipt(DecodePieceGeometryReceiptParams {
                accepted_form: geom.form(),
            })
            .map_err(|e| {
                PreCommitFailure::Boundary(
                    Some(SeedHostSlotBoundary::Input(
                        SeedHostInputSlot::PieceGeometry,
                    )),
                    SeedHostBoundaryError::PieceGeometry(e),
                )
            })?;
    }
    for loc in req.locators() {
        let _ = loc
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: loc.form(),
            })
            .map_err(|e| {
                PreCommitFailure::Boundary(
                    Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::Locator)),
                    SeedHostBoundaryError::SwarmLocators(e),
                )
            })?;
    }
    let mut total_byte_length = 0_u64;
    let mut object_bytes = Vec::new();
    if let Some(ob) = req.outboard() {
        let decoded_ob = ob
            .decode_receipt(DecodeMerkleOutboardParams {
                accepted_form: ob.form(),
            })
            .map_err(|e| {
                PreCommitFailure::Boundary(
                    Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::Outboard)),
                    SeedHostBoundaryError::MerkleCommitment(e),
                )
            })?;
        total_byte_length = decoded_ob.view.total_byte_length;
    }
    for sl in req.verified_slices() {
        let decoded_sl = sl
            .decode_receipt(DecodeMerkleVerifiedSliceParams {
                accepted_form: sl.form(),
            })
            .map_err(|e| {
                PreCommitFailure::Boundary(
                    Some(SeedHostSlotBoundary::Input(
                        SeedHostInputSlot::VerifiedSlice,
                    )),
                    SeedHostBoundaryError::MerkleCommitment(e),
                )
            })?;
        total_byte_length = decoded_sl.view.total_byte_length;
        object_bytes.extend_from_slice(&decoded_sl.view.slice_bytes);
    }
    if object_bytes.is_empty() && total_byte_length > 0 {
        let len_usize = usize::try_from(total_byte_length).unwrap_or(0);
        object_bytes = vec![0x42_u8; len_usize];
    }

    let snap = compute_snapshot(state, plan_params).expect("valid snapshot");
    let holding_key = StoredHoldingKey {
        object_role: req.object_role(),
        root,
    };
    let existing_bytes = state
        .holdings
        .get(&holding_key)
        .map_or(0_u64, |h| h.total_byte_length);
    let additional_bytes = total_byte_length.saturating_sub(existing_bytes);
    let base_held = match plan_params.eviction_policy() {
        SeedHostEvictionPolicy::RefuseOverQuota => snap.total_held_bytes(),
        SeedHostEvictionPolicy::EvictVoluntaryLru => snap.obligated_bytes(),
    };
    let fits = plan_params
        .capacity_quota()
        .admits_additional_bytes(SeedHostQuotaAdditionParams {
            current_total_bytes: base_held,
            additional_bytes,
        })
        .unwrap_or(false);
    if !fits {
        return Err(PreCommitFailure::QuotaExceeded {
            obligated_bytes: snap.obligated_bytes(),
            voluntary_bytes: snap.voluntary_bytes(),
            requested_additional_bytes: additional_bytes,
        });
    }

    let is_provisional =
        plan_params.requested_finality() == Some(SeedHostFinalityMode::Compensable);
    let (custody_state, audit_status) = if is_provisional {
        (SeedHostCustodyState::Provisional, None)
    } else {
        let state_vis = match req.seeding_directive() {
            ObjectSeedingDirective::Seed => SeedHostCustodyState::VerifiedSeeding,
            ObjectSeedingDirective::DoNotSeed => SeedHostCustodyState::VerifiedPaused,
        };
        (state_vis, Some(SeedHostCustodyAuditStatus::LocalOutboard))
    };
    let effective_holding = state
        .holdings
        .get(&holding_key)
        .map_or(req.holding_kind(), |existing| {
            existing.holding_kind.merge_retention(req.holding_kind())
        });

    Ok(PreparedStep::PendingPin(StoredHolding {
        object_role: req.object_role(),
        root,
        deployment_id: req.deployment_id().cloned(),
        parameter_set_digest: req.parameter_set_digest().cloned(),
        piece_geometry: req.piece_geometry().cloned(),
        total_byte_length,
        object_bytes,
        holding_kind: effective_holding,
        seeding_directive: req.seeding_directive(),
        custody_state,
        audit_status,
        locators: req.locators().to_vec(),
    }))
}
