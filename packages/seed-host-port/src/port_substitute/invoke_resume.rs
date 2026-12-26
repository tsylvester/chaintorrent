//! `ISeedHostPort::invoke` `ResumeByKey` and reconciled-stage completion paths for [`super::SeedHostPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitReceipt};

use crate::acceptance::SeedHostCompositionRefusal;
use crate::declaration::{
    SeedHostCrashRepetitionBehavior, SeedHostDeclaration, SeedHostFinalityMode,
    SeedHostOperationKind, SeedHostOutput, SeedHostPlanParams,
};
use crate::error::{
    SeedHostDispositionCustody, SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause,
    SeedHostPostOrInFlightDisposition, SeedHostPreEffectDisposition, SeedHostPreEffectRefusal,
};
use crate::port::SeedHostLeaseContext;

use super::identifiers_and_errors::lock_state;
use super::interface::{
    SeedHostPortSubstitute, SeedHostSubstituteMemberError, SeedHostSubstituteState,
};
use super::interface_substitute::{
    PendingEvictVoluntarySpec, PendingInFlightStage, PendingPinSpec, PendingSettlementSpec,
    PendingStageAction, PendingUpdatePolicySpec, SettledStageReplayEntry,
};
use super::invoke_admissibility::check_mutation_admissibility;
use super::invoke_intake_pin::{boundary_value_refusal, map_composition_refusal};
use super::invoke_mutations::{CommitMutationParams, apply_committed_mutation};
use super::invoke_store::StoreResumeDecision;
use super::setup_and_control::build_public_multi_use_outcome_form;

impl SeedHostPortSubstitute {
    pub(super) async fn invoke_resume_by_key(
        &self,
        plan_params: SeedHostPlanParams,
        stage_key: StageIdempotencyKey,
        active_state: SeedHostSubstituteState,
        lease_context: Option<SeedHostLeaseContext>,
    ) -> Result<SeedHostOutput, SeedHostError> {
        let member_id = self.declaration.member_id();
        let operation = plan_params.operation();

        if !operation.is_irreversible() {
            return Err(SeedHostError::new(SeedHostErrorParams {
                operation: Some(operation),
                cause: SeedHostInfallibleCause::PreEffectRefusal {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    member_id: Some(member_id),
                    refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound { stage_key },
                    unconsumed_single_use_ticket: None,
                },
            }));
        }

        if stage_key.scope_kind() == IdempotencyScopeKind::SagaRun {
            return Err(boundary_value_refusal(
                member_id,
                operation,
                None,
                crate::error::SeedHostBoundaryError::Declaration(
                    crate::declaration::SeedHostDeclarationError::ZeroDeduplicationIdentity,
                ),
                None,
            ));
        }

        validate_resume_plan_scope(&self.declaration, plan_params)?;

        let (pending_opt, settled_form_opt) = {
            let guard = lock_state(&self.shared_state);
            (
                guard.pending_stages.get(&stage_key).cloned(),
                guard
                    .settled_outputs
                    .get(&stage_key)
                    .map(|e| e.outcome_form.clone()),
            )
        };

        if let Some(ctx) = lease_context {
            if let Some(ref pending) = pending_opt
                && pending.deduplication_identity != ctx.deduplication_identity
            {
                return Err(SeedHostError::new(SeedHostErrorParams {
                    operation: Some(operation),
                    cause: SeedHostInfallibleCause::from_member_source(
                        member_id,
                        SeedHostSubstituteMemberError::LeaseDeduplicationIdentityMismatch {
                            stage_key,
                            expected_identity: pending.deduplication_identity,
                            presented_identity: ctx.deduplication_identity,
                        },
                        SeedHostDispositionCustody::PreEffect {
                            disposition: SeedHostPreEffectDisposition::ValueRefusal,
                            unconsumed_single_use_ticket: None,
                        },
                    ),
                }));
            }

            if let Err(store_err) = self.renew_stage_lease(stage_key, ctx.fencing_token).await {
                return Err(self.map_store_error(operation, stage_key, store_err, None, false));
            }

            let Some(pending) = pending_opt else {
                return self.lookup_settled_replay_output(operation, stage_key);
            };

            return self
                .complete_resumed_stage(
                    plan_params,
                    stage_key,
                    active_state,
                    ctx.fencing_token,
                    None,
                    pending,
                )
                .await;
        }

        let expected_outcome_form = settled_form_opt
            .or_else(|| {
                pending_opt
                    .as_ref()
                    .map(|p| p.expected_outcome_form.clone())
            })
            .unwrap_or_else(build_public_multi_use_outcome_form);
        let ticket_form = pending_opt.as_ref().and_then(|p| p.single_use_ticket_form);

        match self
            .resume_stage_by_key(stage_key, ticket_form, expected_outcome_form)
            .await
        {
            Ok(StoreResumeDecision::SettledReplay) => {
                self.lookup_settled_replay_output(operation, stage_key)
            }
            Ok(StoreResumeDecision::Reclaimed {
                fencing_token,
                input_fingerprint,
            }) => {
                let Some(pending) = pending_opt else {
                    return self.lookup_settled_replay_output(operation, stage_key);
                };
                self.complete_resumed_stage(
                    plan_params,
                    stage_key,
                    active_state,
                    fencing_token,
                    Some(input_fingerprint),
                    pending,
                )
                .await
            }
            Err(store_err) => {
                Err(self.map_store_error(operation, stage_key, store_err, None, false))
            }
        }
    }

    async fn complete_resumed_stage(
        &self,
        plan_params: SeedHostPlanParams,
        stage_key: StageIdempotencyKey,
        active_state: SeedHostSubstituteState,
        fencing_token: FencingToken,
        known_fingerprint: Option<InputFingerprint>,
        pending: PendingInFlightStage,
    ) -> Result<SeedHostOutput, SeedHostError> {
        let member_id = self.declaration.member_id();
        let operation = pending.operation;

        if active_state == SeedHostSubstituteState::ObservedNoEffectRefusal {
            return Err(SeedHostError::new(SeedHostErrorParams {
                operation: Some(operation),
                cause: SeedHostInfallibleCause::from_member_source(
                    member_id,
                    SeedHostSubstituteMemberError::ServicePolicyRejected { operation },
                    SeedHostDispositionCustody::PreEffect {
                        disposition: SeedHostPreEffectDisposition::ValueRefusal,
                        unconsumed_single_use_ticket: None,
                    },
                ),
            }));
        }

        if active_state == SeedHostSubstituteState::AmbiguousInFlightAfterLeaseGrant {
            return Err(SeedHostError::new(SeedHostErrorParams {
                operation: Some(operation),
                cause: SeedHostInfallibleCause::from_member_source(
                    member_id,
                    SeedHostSubstituteMemberError::InFlightMutationInterrupted {
                        operation,
                        stage_key,
                        fencing_token,
                    },
                    SeedHostDispositionCustody::PostOrInFlight {
                        disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
                    },
                ),
            }));
        }

        let commit_receipt =
            pending
                .single_use_ticket_form
                .map(|form_descriptor| SingleUseCommitReceipt {
                    form_descriptor,
                    commit_mode: SingleUseCommitMode::DurableStoreCustody,
                });

        let output = {
            let mut guard = lock_state(&self.shared_state);
            let _ = check_mutation_admissibility(
                &self.declaration,
                &guard,
                plan_params,
                &pending.action,
                pending.ticket_deployment_id.as_ref(),
                None,
            )?;
            apply_committed_mutation(
                &CommitMutationParams {
                    declaration: &self.declaration,
                    digest_secret: &self.digest_secret,
                    plan_params,
                    expected_output_form: &pending.expected_output_form,
                    ticket_deployment_id: pending.ticket_deployment_id.clone(),
                    commit_receipt,
                },
                &mut guard,
                &pending.action,
            )?
        };

        let target_root = match &pending.action {
            PendingStageAction::PinCustody(s) => Some(s.root),
            PendingStageAction::FinalizeCustody(s) | PendingStageAction::CompensateCustody(s) => {
                Some(s.root)
            }
            PendingStageAction::UpdateHoldingPolicy(s) => Some(s.root),
            PendingStageAction::EvictVoluntary(s) => s.target_key.map(|(_, r)| r),
        };
        let fp = known_fingerprint.unwrap_or(pending.input_fingerprint);
        let total_held_bytes = output.capacity_snapshot().total_held_bytes();
        if let Err(store_err) = self
            .settle_output_products_outcome(
                operation,
                stage_key,
                fencing_token,
                fp,
                target_root,
                total_held_bytes,
            )
            .await
        {
            return Err(self.map_store_error(operation, stage_key, store_err, None, true));
        }

        {
            let mut guard = lock_state(&self.shared_state);
            let _ = guard.pending_stages.remove(&stage_key);
            guard.settled_outputs.insert(
                stage_key,
                SettledStageReplayEntry {
                    outcome_form: pending.expected_outcome_form,
                    output: Some(output.clone()),
                },
            );
        }

        if active_state == SeedHostSubstituteState::PostSettlementResponseDropped {
            return Err(SeedHostError::new(SeedHostErrorParams {
                operation: Some(operation),
                cause: SeedHostInfallibleCause::from_member_source(
                    member_id,
                    SeedHostSubstituteMemberError::PostSettlementNotificationDropped {
                        operation,
                        stage_key,
                        fencing_token,
                    },
                    SeedHostDispositionCustody::PostOrInFlight {
                        disposition: SeedHostPostOrInFlightDisposition::SettledPostEffect,
                    },
                ),
            }));
        }

        Ok(output)
    }

    pub(super) fn lookup_settled_replay_output(
        &self,
        operation: SeedHostOperationKind,
        stage_key: StageIdempotencyKey,
    ) -> Result<SeedHostOutput, SeedHostError> {
        let guard = lock_state(&self.shared_state);
        if let Some(entry) = guard.settled_outputs.get(&stage_key)
            && let Some(output) = &entry.output
        {
            return Ok(output.clone());
        }
        Err(SeedHostError::new(SeedHostErrorParams {
            operation: Some(operation),
            cause: SeedHostInfallibleCause::from_member_source(
                self.declaration.member_id(),
                SeedHostSubstituteMemberError::SettledOutputRecordMissing { stage_key },
                SeedHostDispositionCustody::PostOrInFlight {
                    disposition: SeedHostPostOrInFlightDisposition::SettledPostEffect,
                },
            ),
        }))
    }
}

pub(super) fn build_pending_action(
    input: &crate::declaration::SeedHostInput,
    target_root: Option<protocol_products::merkle_commitment::MerkleRoot>,
    pin_object_bytes: Option<Vec<u8>>,
    pin_total_byte_length: u64,
) -> PendingStageAction {
    match input.payload() {
        crate::declaration::SeedHostOperationPayload::PinCustody(req) => {
            let root = target_root.unwrap_or_else(|| {
                protocol_products::merkle_commitment::build_merkle_root(Default::default())
            });
            PendingStageAction::PinCustody(Box::new(PendingPinSpec {
                object_role: req.object_role(),
                root,
                deployment_id: req.deployment_id().cloned(),
                parameter_set_digest: req.parameter_set_digest().cloned(),
                piece_geometry: req.piece_geometry().cloned(),
                total_byte_length: pin_total_byte_length,
                holding_kind: req.holding_kind(),
                seeding_directive: req.seeding_directive(),
                locators: req.locators().to_vec(),
                object_bytes: pin_object_bytes,
            }))
        }
        crate::declaration::SeedHostOperationPayload::Settlement(req) => {
            let root = target_root.unwrap_or_else(|| {
                protocol_products::merkle_commitment::build_merkle_root(Default::default())
            });
            let spec = PendingSettlementSpec {
                object_role: req.object_role(),
                root,
            };
            if req.operation() == SeedHostOperationKind::CompensateCustody {
                PendingStageAction::CompensateCustody(spec)
            } else {
                PendingStageAction::FinalizeCustody(spec)
            }
        }
        crate::declaration::SeedHostOperationPayload::UpdateHoldingPolicy(req) => {
            let root = target_root.unwrap_or_else(|| {
                protocol_products::merkle_commitment::build_merkle_root(Default::default())
            });
            PendingStageAction::UpdateHoldingPolicy(Box::new(PendingUpdatePolicySpec {
                object_role: req.object_role(),
                root,
                deployment_id: req.deployment_id().cloned(),
                parameter_set_digest: req.parameter_set_digest().cloned(),
                piece_geometry: req.piece_geometry().cloned(),
                holding_kind: req.holding_kind(),
                seeding_directive: req.seeding_directive(),
                locators: req.locators().to_vec(),
            }))
        }
        crate::declaration::SeedHostOperationPayload::EvictVoluntary(req) => {
            let target_key = req.target_root().and_then(|tr| {
                let role = crate::declaration::SeedHostObjectRole::try_from_merkle_object_role(
                    tr.form().role(),
                )
                .ok()?;
                target_root.map(|r| (role, r))
            });
            PendingStageAction::EvictVoluntary(PendingEvictVoluntarySpec { target_key })
        }
        crate::declaration::SeedHostOperationPayload::ChallengeCustody(_)
        | crate::declaration::SeedHostOperationPayload::InspectArchive(_) => {
            PendingStageAction::EvictVoluntary(PendingEvictVoluntarySpec { target_key: None })
        }
    }
}

pub(super) fn attach_recovered_ticket(
    err: SeedHostError,
    ticket: Option<crate::declaration::SeedHostSingleUseTicket>,
) -> SeedHostError {
    let Some(ticket) = ticket else {
        return err;
    };
    let parts = err.into_parts();
    if parts.unconsumed_single_use_ticket.is_some()
        || !parts.disposition.admits_single_use_recovery()
    {
        return SeedHostError::try_new(crate::error::SeedHostErrorConstructorParams {
            disposition: parts.disposition,
            member_id: parts.member_id,
            operation: parts.operation,
            cause: parts.cause,
            unconsumed_single_use_ticket: parts.unconsumed_single_use_ticket,
        })
        .unwrap_or_else(|_| {
            SeedHostError::new(SeedHostErrorParams {
                operation: parts.operation,
                cause: SeedHostInfallibleCause::PreEffectRefusal {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    member_id: parts.member_id,
                    refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound {
                        stage_key:
                            boundary_wrappers::idempotency_primitives::build_stage_idempotency_key(
                                Default::default(),
                            ),
                    },
                    unconsumed_single_use_ticket: Some(ticket),
                },
            })
        });
    }
    SeedHostError::try_new(crate::error::SeedHostErrorConstructorParams {
        disposition: parts.disposition,
        member_id: parts.member_id,
        operation: parts.operation,
        cause: parts.cause,
        unconsumed_single_use_ticket: Some(ticket),
    })
    .unwrap_or_else(|e| {
        SeedHostError::new(SeedHostErrorParams {
            operation: parts.operation,
            cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id: parts.member_id,
                refusal: crate::error::SeedHostAnyDispositionRefusal::BoundaryValidation {
                    slot: None,
                    source: Box::new(crate::error::SeedHostBoundaryError::Declaration(
                        crate::declaration::SeedHostDeclarationError::ZeroDeduplicationIdentity,
                    )),
                },
                custody: SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use_ticket: e.into_unconsumed_single_use_ticket(),
                },
            },
        })
    })
}

fn validate_resume_plan_scope(
    declaration: &SeedHostDeclaration,
    plan_params: SeedHostPlanParams,
) -> Result<(), SeedHostError> {
    let member_id = declaration.member_id();
    let scope = declaration.authority_scope();
    let operation = plan_params.operation();
    if !scope.admitted_operations().contains(&operation) {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::OperationNotAdmittedByScope {
                member_id,
                operation,
            },
            None,
        ));
    }
    if let Some(role) = plan_params.object_role()
        && !scope.admitted_object_roles().contains(&role)
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::ObjectRoleNotAdmittedByScope {
                member_id,
                object_role: role,
            },
            None,
        ));
    }
    if let Some(hk) = plan_params.holding_kind()
        && !scope.admitted_holding_kinds().contains(&hk)
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::HoldingKindNotAdmittedByScope {
                member_id,
                holding_kind: hk,
            },
            None,
        ));
    }
    if !scope
        .admitted_commitment_schemes()
        .contains(&plan_params.commitment_scheme_id())
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::CommitmentSchemeNotAdmittedByScope {
                member_id,
                commitment_scheme_id: plan_params.commitment_scheme_id(),
            },
            None,
        ));
    }
    if !plan_params
        .capacity_quota()
        .fits_within(scope.max_capacity_quota())
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::CapacityQuotaExceedsAuthorityCeiling {
                member_id,
                requested_quota: plan_params.capacity_quota(),
                max_admitted_quota: scope.max_capacity_quota(),
            },
            None,
        ));
    }
    if !declaration
        .accepted_merkle_codecs()
        .contains(&plan_params.merkle_codec_kind())
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::UnsupportedMerkleCodec {
                member_id,
                merkle_codec_kind: plan_params.merkle_codec_kind(),
            },
            None,
        ));
    }
    if !declaration
        .accepted_swarm_codecs()
        .contains(&plan_params.swarm_codec_kind())
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::UnsupportedSwarmCodec {
                member_id,
                swarm_codec_kind: plan_params.swarm_codec_kind(),
            },
            None,
        ));
    }
    if !declaration
        .accepted_locator_kinds()
        .contains(&plan_params.emitted_locator_kind())
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::UnsupportedSwarmLocatorKind {
                member_id,
                locator_kind: plan_params.emitted_locator_kind(),
            },
            None,
        ));
    }
    let finality = declaration.finality();
    if operation.is_saga_settlement_step()
        && !finality
            .admitted_custody_finality_modes()
            .contains(&SeedHostFinalityMode::Compensable)
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::SagaSettlementRequiresCompensableMember {
                member_id,
                operation,
            },
            None,
        ));
    }
    if operation.is_irreversible()
        && !operation.is_saga_settlement_step()
        && let Some(requested_finality) = plan_params.requested_finality()
    {
        if !finality
            .admitted_custody_finality_modes()
            .contains(&requested_finality)
        {
            return Err(map_composition_refusal(
                member_id,
                plan_params,
                SeedHostCompositionRefusal::FinalityModeNotAdmitted {
                    member_id,
                    operation,
                    requested_finality,
                },
                None,
            ));
        }
        if finality.can_refuse_after_own_effect()
            && requested_finality != SeedHostFinalityMode::Compensable
        {
            return Err(map_composition_refusal(
                member_id,
                plan_params,
                SeedHostCompositionRefusal::PostEffectRefusalRequiresCompensableFinality {
                    member_id,
                    operation,
                    requested_finality,
                },
                None,
            ));
        }
    }
    if operation.is_irreversible()
        && finality.crash_repetition() == SeedHostCrashRepetitionBehavior::MayRepeatAfterCrash
        && !plan_params.admits_crash_repetition()
    {
        return Err(map_composition_refusal(
            member_id,
            plan_params,
            SeedHostCompositionRefusal::CrashRepetitionNotAdmittedByPlan {
                member_id,
                operation,
                crash_repetition: finality.crash_repetition(),
            },
            None,
        ));
    }
    Ok(())
}
