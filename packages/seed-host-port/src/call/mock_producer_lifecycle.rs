//! Idempotent replay verification and multi-step stateful custody lifecycle chains for [`super::run_seed_host_producer_contract`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::merkle_commitment::CUSTODY_CHALLENGE_NONCE_BYTES;

use crate::declaration::{
    ObjectSeedingDirective, SeedHostChallengeCustodyRequest,
    SeedHostChallengeCustodyRequestConstructorParams, SeedHostDeclaration,
    SeedHostEvictVoluntaryRequest, SeedHostEvictVoluntaryRequestConstructorParams,
    SeedHostFinalityMode, SeedHostHoldingKind, SeedHostInput, SeedHostInputConstructorParams,
    SeedHostInspectArchiveRequest, SeedHostInspectArchiveRequestConstructorParams,
    SeedHostInvocationEnvelope, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostOperationPayload, SeedHostOutput, SeedHostOutputPayload, SeedHostPlanParams,
    SeedHostSettlementRequest, SeedHostSettlementRequestConstructorParams,
    SeedHostUpdatePolicyRequest, SeedHostUpdatePolicyRequestConstructorParams,
};

use super::interface::{
    MaterializeMerkleFixtureParams, MaterializeMerkleFixturePayload, SeedHostContractCheckKind,
    SeedHostContractEntryMode, SeedHostContractError, SeedHostContractHarnessHandle,
    SeedHostMemberHandle, SpawnHarnessMemberParams, SpawnHarnessMemberPayload,
};
use super::mock_merkle_and_conformance::invoke_via_entry_mode;
use super::mock_producer_runner::{
    AcceptedInvocationContext, build_plan_for_operation, build_valid_pin_input_from_sample,
    default_selection_for_declaration, execute_accepted_fresh_stage,
};
use super::mock_samples::PregeneratedProducerCase;

pub(super) async fn verify_resume_and_fresh_replay(
    entry_mode: SeedHostContractEntryMode,
    declaration: &SeedHostDeclaration,
    member: &SeedHostMemberHandle,
    plan_params: SeedHostPlanParams,
    stage_key: StageIdempotencyKey,
    initial_output: &SeedHostOutput,
    fresh_replay_input: Option<SeedHostInput>,
) -> Result<u64, SeedHostContractError> {
    let operation = plan_params.operation();
    let resumed = invoke_via_entry_mode(
        entry_mode,
        declaration.member_id(),
        member,
        plan_params,
        stage_key,
        SeedHostInvocationEnvelope::ResumeByKey,
    )
    .await
    .map_err(|err| SeedHostContractError::UnexpectedCallRefusal {
        entry_mode,
        check_kind: SeedHostContractCheckKind::IdempotentReplayAndResume,
        operation,
        disposition: err.disposition(),
        cause_kind: err.cause_kind(),
        detail: String::from("ResumeByKey replay refused on settled stage"),
    })?;
    if &resumed != initial_output {
        return Err(SeedHostContractError::OutputConformanceMismatch {
            entry_mode,
            check_kind: SeedHostContractCheckKind::IdempotentReplayAndResume,
            operation,
            detail: String::from("ResumeByKey replay output disagreed with initial output"),
        });
    }
    let mut verified = 1_u64;
    if let Some(fresh_dup) = fresh_replay_input {
        let fresh_replayed = invoke_via_entry_mode(
            entry_mode,
            declaration.member_id(),
            member,
            plan_params,
            stage_key,
            SeedHostInvocationEnvelope::Fresh(fresh_dup),
        )
        .await
        .map_err(|err| SeedHostContractError::UnexpectedCallRefusal {
            entry_mode,
            check_kind: SeedHostContractCheckKind::IdempotentReplayAndResume,
            operation,
            disposition: err.disposition(),
            cause_kind: err.cause_kind(),
            detail: String::from("identical Fresh replay refused on settled stage"),
        })?;
        if &fresh_replayed != initial_output {
            return Err(SeedHostContractError::OutputConformanceMismatch {
                entry_mode,
                check_kind: SeedHostContractCheckKind::IdempotentReplayAndResume,
                operation,
                detail: String::from("identical Fresh replay output disagreed with initial output"),
            });
        }
        verified = verified.saturating_add(1);
    }
    Ok(verified)
}

pub(super) async fn run_stateful_lifecycle_chains(
    harness: &SeedHostContractHarnessHandle,
    declaration: &SeedHostDeclaration,
    entry_mode: SeedHostContractEntryMode,
    sample: &PregeneratedProducerCase,
    seed: [u8; 32],
    seq: &mut u64,
) -> Result<u64, SeedHostContractError> {
    let mut verified = 0_u64;
    let sel = default_selection_for_declaration(declaration);
    let scope = declaration.authority_scope();
    let ops = scope.admitted_operations();
    if !ops.contains(&SeedHostOperationKind::PinCustody) {
        if ops.contains(&SeedHostOperationKind::InspectArchive) {
            let member = harness
                .spawn_member(
                    SpawnHarnessMemberParams {
                        declaration: declaration.clone(),
                    },
                    SpawnHarnessMemberPayload,
                )
                .await?;
            let plan = build_plan_for_operation(
                declaration,
                &sel,
                SeedHostOperationKind::InspectArchive,
                None,
                None,
                None,
            )?;
            let req = SeedHostInspectArchiveRequest::try_new(
                SeedHostInspectArchiveRequestConstructorParams {
                    object_role: None,
                    target_root: None,
                    deployment_id: None,
                    holding_kind: None,
                },
            )
            .map_err(SeedHostContractError::Declaration)?;
            let input = SeedHostInput::try_new(SeedHostInputConstructorParams {
                payload: SeedHostOperationPayload::InspectArchive(req),
            })
            .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
            let mut ctx = AcceptedInvocationContext {
                entry_mode,
                check_kind: SeedHostContractCheckKind::AcceptedFreshOutputConformance,
                declaration,
                member: &member,
                plan_params: plan,
                seed,
                seq,
            };
            let _ = execute_accepted_fresh_stage(&mut ctx, input, None).await?;
            verified = verified.saturating_add(1);
        }
        return Ok(verified);
    }

    let role = scope
        .admitted_object_roles()
        .iter()
        .next()
        .copied()
        .unwrap_or(SeedHostObjectRole::Ciphertext);
    let holding_kind = if scope
        .admitted_holding_kinds()
        .contains(&SeedHostHoldingKind::Voluntary)
    {
        SeedHostHoldingKind::Voluntary
    } else {
        SeedHostHoldingKind::Obligated
    };
    let lifecycle_bytes = vec![0x6D_u8; sel.scheme_id.leaf_byte_length()];
    let fixture = harness
        .materialize_merkle_fixture(
            MaterializeMerkleFixtureParams {
                object_role: role,
                scheme_id: sel.scheme_id,
                merkle_codec_kind: sel.merkle_codec,
                challenged_leaf_index: 0,
            },
            MaterializeMerkleFixturePayload {
                object_bytes: lifecycle_bytes.clone(),
                challenge_nonce: [0xA7_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
            },
        )
        .await?;
    let lifecycle_sample = PregeneratedProducerCase {
        deployment_id: sample.deployment_id.clone(),
        parameter_set_digest: sample.parameter_set_digest.clone(),
        object_bytes: lifecycle_bytes,
        challenge_nonce: [0xA7_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        geometry_template: sample.geometry_template.clone(),
        locator_template: sample.locator_template.clone(),
        ticket_seed: sample.ticket_seed,
    };
    let finality_modes = declaration.finality().admitted_custody_finality_modes();
    let pin_finality = if finality_modes.contains(&SeedHostFinalityMode::Compensable) {
        SeedHostFinalityMode::Compensable
    } else {
        SeedHostFinalityMode::Resumable
    };

    let member = harness
        .spawn_member(
            SpawnHarnessMemberParams {
                declaration: declaration.clone(),
            },
            SpawnHarnessMemberPayload,
        )
        .await?;
    let pin_plan = build_plan_for_operation(
        declaration,
        &sel,
        SeedHostOperationKind::PinCustody,
        Some(role),
        Some(holding_kind),
        Some(pin_finality),
    )?;
    let pin_input = build_valid_pin_input_from_sample(
        declaration,
        &sel,
        role,
        holding_kind,
        &fixture,
        &lifecycle_sample,
        None,
    )?;
    let mut pin_ctx = AcceptedInvocationContext {
        entry_mode,
        check_kind: SeedHostContractCheckKind::StatefulCustodyLifecycle,
        declaration,
        member: &member,
        plan_params: pin_plan,
        seed,
        seq,
    };
    let _ = execute_accepted_fresh_stage(&mut pin_ctx, pin_input, None).await?;
    verified = verified.saturating_add(1);

    if pin_finality == SeedHostFinalityMode::Compensable {
        if ops.contains(&SeedHostOperationKind::InspectArchive) {
            let insp_plan = build_plan_for_operation(
                declaration,
                &sel,
                SeedHostOperationKind::InspectArchive,
                None,
                None,
                None,
            )?;
            let insp_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
                payload: SeedHostOperationPayload::InspectArchive(
                    SeedHostInspectArchiveRequest::try_new(
                        SeedHostInspectArchiveRequestConstructorParams {
                            object_role: None,
                            target_root: None,
                            deployment_id: None,
                            holding_kind: None,
                        },
                    )
                    .map_err(SeedHostContractError::Declaration)?,
                ),
            })
            .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
            let mut insp_ctx = AcceptedInvocationContext {
                entry_mode,
                check_kind: SeedHostContractCheckKind::StatefulCustodyLifecycle,
                declaration,
                member: &member,
                plan_params: insp_plan,
                seed,
                seq,
            };
            let snap_before_finalize =
                execute_accepted_fresh_stage(&mut insp_ctx, insp_input, None)
                    .await?
                    .output;
            if let SeedHostOutputPayload::ArchiveSnapshot { holdings } =
                snap_before_finalize.payload()
                && !holdings.is_empty()
            {
                return Err(SeedHostContractError::OutputConformanceMismatch {
                    entry_mode,
                    check_kind: SeedHostContractCheckKind::StatefulCustodyLifecycle,
                    operation: SeedHostOperationKind::InspectArchive,
                    detail: String::from(
                        "unfinalized Provisional holding leaked into ArchiveSnapshot",
                    ),
                });
            }
            verified = verified.saturating_add(1);
        }

        if ops.contains(&SeedHostOperationKind::FinalizeCustody) {
            let fin_plan = build_plan_for_operation(
                declaration,
                &sel,
                SeedHostOperationKind::FinalizeCustody,
                Some(role),
                None,
                Some(SeedHostFinalityMode::Resumable),
            )?;
            let fin_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
                payload: SeedHostOperationPayload::Settlement(
                    SeedHostSettlementRequest::try_new(
                        SeedHostSettlementRequestConstructorParams {
                            operation: SeedHostOperationKind::FinalizeCustody,
                            object_role: role,
                            target_root: fixture.target_root.clone(),
                        },
                    )
                    .map_err(SeedHostContractError::Declaration)?,
                ),
            })
            .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
            let mut fin_ctx = AcceptedInvocationContext {
                entry_mode,
                check_kind: SeedHostContractCheckKind::StatefulCustodyLifecycle,
                declaration,
                member: &member,
                plan_params: fin_plan,
                seed,
                seq,
            };
            let fin_outcome = execute_accepted_fresh_stage(&mut fin_ctx, fin_input, None).await?;
            let replay_cnt = verify_resume_and_fresh_replay(
                entry_mode,
                declaration,
                &member,
                fin_plan,
                fin_outcome.stage_key,
                &fin_outcome.output,
                None,
            )
            .await?;
            verified = verified.saturating_add(1).saturating_add(replay_cnt);
        }
    }

    let mutation_finality = if finality_modes.contains(&SeedHostFinalityMode::Resumable) {
        SeedHostFinalityMode::Resumable
    } else {
        SeedHostFinalityMode::Compensable
    };

    if ops.contains(&SeedHostOperationKind::UpdateHoldingPolicy)
        && mutation_finality == SeedHostFinalityMode::Resumable
    {
        let upd_plan = build_plan_for_operation(
            declaration,
            &sel,
            SeedHostOperationKind::UpdateHoldingPolicy,
            Some(role),
            Some(holding_kind),
            Some(SeedHostFinalityMode::Resumable),
        )?;
        let upd_psd = if role == SeedHostObjectRole::Sidecar {
            Some(lifecycle_sample.parameter_set_digest.clone())
        } else {
            None
        };
        let upd_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
            payload: SeedHostOperationPayload::UpdateHoldingPolicy(
                SeedHostUpdatePolicyRequest::try_new(
                    SeedHostUpdatePolicyRequestConstructorParams {
                        object_role: role,
                        target_root: fixture.target_root.clone(),
                        deployment_id: Some(lifecycle_sample.deployment_id.clone()),
                        parameter_set_digest: upd_psd,
                        piece_geometry: None,
                        holding_kind,
                        seeding_directive: ObjectSeedingDirective::DoNotSeed,
                        locators: Vec::new(),
                        single_use_ticket: None,
                    },
                )
                .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?,
            ),
        })
        .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
        let mut upd_ctx = AcceptedInvocationContext {
            entry_mode,
            check_kind: SeedHostContractCheckKind::StatefulCustodyLifecycle,
            declaration,
            member: &member,
            plan_params: upd_plan,
            seed,
            seq,
        };
        let _ = execute_accepted_fresh_stage(&mut upd_ctx, upd_input, None).await?;
        verified = verified.saturating_add(1);
    }

    if ops.contains(&SeedHostOperationKind::ChallengeCustody) {
        let chal_plan = build_plan_for_operation(
            declaration,
            &sel,
            SeedHostOperationKind::ChallengeCustody,
            Some(role),
            None,
            None,
        )?;
        let chal_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
            payload: SeedHostOperationPayload::ChallengeCustody(
                SeedHostChallengeCustodyRequest::try_new(
                    SeedHostChallengeCustodyRequestConstructorParams {
                        object_role: role,
                        target_root: fixture.target_root.clone(),
                        challenge_request: fixture.challenge_request.clone(),
                        locators: Vec::new(),
                    },
                )
                .map_err(SeedHostContractError::Declaration)?,
            ),
        })
        .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
        let mut chal_ctx = AcceptedInvocationContext {
            entry_mode,
            check_kind: SeedHostContractCheckKind::StatefulCustodyLifecycle,
            declaration,
            member: &member,
            plan_params: chal_plan,
            seed,
            seq,
        };
        let _ = execute_accepted_fresh_stage(
            &mut chal_ctx,
            chal_input,
            Some(&fixture.challenge_request),
        )
        .await?;
        verified = verified.saturating_add(1);
    }

    if ops.contains(&SeedHostOperationKind::InspectArchive) {
        let insp_plan = build_plan_for_operation(
            declaration,
            &sel,
            SeedHostOperationKind::InspectArchive,
            None,
            None,
            None,
        )?;
        let insp_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
            payload: SeedHostOperationPayload::InspectArchive(
                SeedHostInspectArchiveRequest::try_new(
                    SeedHostInspectArchiveRequestConstructorParams {
                        object_role: None,
                        target_root: None,
                        deployment_id: None,
                        holding_kind: None,
                    },
                )
                .map_err(SeedHostContractError::Declaration)?,
            ),
        })
        .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
        let mut insp_ctx = AcceptedInvocationContext {
            entry_mode,
            check_kind: SeedHostContractCheckKind::StatefulCustodyLifecycle,
            declaration,
            member: &member,
            plan_params: insp_plan,
            seed,
            seq,
        };
        let _ = execute_accepted_fresh_stage(&mut insp_ctx, insp_input, None).await?;
        verified = verified.saturating_add(1);
    }

    if ops.contains(&SeedHostOperationKind::EvictVoluntary)
        && holding_kind == SeedHostHoldingKind::Voluntary
        && mutation_finality == SeedHostFinalityMode::Resumable
    {
        let ev_plan = build_plan_for_operation(
            declaration,
            &sel,
            SeedHostOperationKind::EvictVoluntary,
            None,
            Some(SeedHostHoldingKind::Voluntary),
            Some(SeedHostFinalityMode::Resumable),
        )?;
        let ev_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
            payload: SeedHostOperationPayload::EvictVoluntary(
                SeedHostEvictVoluntaryRequest::try_new(
                    SeedHostEvictVoluntaryRequestConstructorParams {
                        target_root: Some(fixture.target_root.clone()),
                        single_use_ticket: None,
                    },
                )
                .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?,
            ),
        })
        .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
        let mut ev_ctx = AcceptedInvocationContext {
            entry_mode,
            check_kind: SeedHostContractCheckKind::StatefulCustodyLifecycle,
            declaration,
            member: &member,
            plan_params: ev_plan,
            seed,
            seq,
        };
        let _ = execute_accepted_fresh_stage(&mut ev_ctx, ev_input, None).await?;
        verified = verified.saturating_add(1);
    }

    if pin_finality == SeedHostFinalityMode::Compensable
        && ops.contains(&SeedHostOperationKind::CompensateCustody)
    {
        let rollback_member = harness
            .spawn_member(
                SpawnHarnessMemberParams {
                    declaration: declaration.clone(),
                },
                SpawnHarnessMemberPayload,
            )
            .await?;
        let rb_pin_input = build_valid_pin_input_from_sample(
            declaration,
            &sel,
            role,
            holding_kind,
            &fixture,
            &lifecycle_sample,
            None,
        )?;
        let mut rb_pin_ctx = AcceptedInvocationContext {
            entry_mode,
            check_kind: SeedHostContractCheckKind::StatefulCustodyLifecycle,
            declaration,
            member: &rollback_member,
            plan_params: pin_plan,
            seed,
            seq,
        };
        let _ = execute_accepted_fresh_stage(&mut rb_pin_ctx, rb_pin_input, None).await?;
        let comp_plan = build_plan_for_operation(
            declaration,
            &sel,
            SeedHostOperationKind::CompensateCustody,
            Some(role),
            None,
            Some(SeedHostFinalityMode::Resumable),
        )?;
        let comp_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
            payload: SeedHostOperationPayload::Settlement(
                SeedHostSettlementRequest::try_new(SeedHostSettlementRequestConstructorParams {
                    operation: SeedHostOperationKind::CompensateCustody,
                    object_role: role,
                    target_root: fixture.target_root.clone(),
                })
                .map_err(SeedHostContractError::Declaration)?,
            ),
        })
        .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;
        let mut comp_ctx = AcceptedInvocationContext {
            entry_mode,
            check_kind: SeedHostContractCheckKind::StatefulCustodyLifecycle,
            declaration,
            member: &rollback_member,
            plan_params: comp_plan,
            seed,
            seq,
        };
        let _ = execute_accepted_fresh_stage(&mut comp_ctx, comp_input, None).await?;
        verified = verified.saturating_add(2);
    }

    Ok(verified)
}
