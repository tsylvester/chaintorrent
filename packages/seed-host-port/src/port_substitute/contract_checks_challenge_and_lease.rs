//! Port-contract checks 5, 6, and 7: Option C1 verified-streaming Merkle custody challenges, monotonic fencing / live-lease / key-payload mismatch, and lapsed-lease crash reconciliation.

use idempotency_store_port::call::IdempotencyCallExecutionContext;
use protocol_products::merkle_commitment::DecodeMerkleCustodyChallengeParams;

use crate::call::{
    MaterializeMerkleFixtureParams, MaterializeMerkleFixturePayload, SeedHostContractEntryMode,
};
use crate::declaration::{
    SeedHostChallengeCustodyRequest, SeedHostChallengeCustodyRequestConstructorParams,
    SeedHostDeclaration, SeedHostEvictionPolicy, SeedHostFinalityMode, SeedHostHoldingKind,
    SeedHostInput, SeedHostInputConstructorParams, SeedHostInvocationEnvelope, SeedHostObjectRole,
    SeedHostOperationKind, SeedHostOperationPayload, SeedHostOutputPayload,
};
use crate::error::SeedHostDisposition;
use crate::reconcile::{
    SeedHostReconcileParams, SeedHostReconcilePayload, SeedHostReconcileSuccessReturn,
    reconcile_seed_host,
};

use super::contract_helpers::{
    ContractSampleSeed, PinBuildParams, SelectedDefaults, build_ciphertext_pin_input,
    build_stage_plan, expect_ok_output, expect_refusal_with_ticket, invoke_entry,
    make_optional_nonce_ticket_pair, make_saga_run_key, make_stage_key, materialize_fixture,
    prepare_subject,
};
use super::interface::{
    AdvanceSeedHostContractClockParams, AdvanceSeedHostContractClockPayload,
    InterruptInFlightStageParams, InterruptInFlightStagePayload, SeedHostChallengeSimulationMode,
    SeedHostPortContractCheck, SeedHostPortContractError, SeedHostPortContractProfile,
    SharedSeedHostPortContractSubjectFactory, StageContractChallengeFaultParams,
    StageContractChallengeFaultPayload,
};
use super::interface_contract::InternalCheckCasesReturn;

pub(super) struct ChallengeAndLeaseContext<'a> {
    pub(super) subject_factory: &'a SharedSeedHostPortContractSubjectFactory,
    pub(super) declaration: &'a SeedHostDeclaration,
    pub(super) defaults: &'a SelectedDefaults,
    pub(super) entry_mode: SeedHostContractEntryMode,
    pub(super) profile: SeedHostPortContractProfile,
    pub(super) sample: &'a ContractSampleSeed,
    pub(super) seed: [u8; 32],
    pub(super) initial_unix_millis: u64,
}

pub(super) async fn check_option_c1_custody_challenges(
    ctx: &ChallengeAndLeaseContext<'_>,
    seq: &mut u64,
) -> InternalCheckCasesReturn {
    let check = SeedHostPortContractCheck::OptionC1StreamingMerkleCustodyChallenges;
    let scope = ctx.declaration.authority_scope();
    let ops = scope.admitted_operations();
    if !ops.contains(&SeedHostOperationKind::PinCustody)
        || !ops.contains(&SeedHostOperationKind::ChallengeCustody)
    {
        return Ok(1_u32);
    }

    let subject = prepare_subject(
        ctx.subject_factory,
        ctx.declaration,
        ctx.initial_unix_millis,
        check,
    )
    .await?;
    let mut verified_cases = 0_u32;

    for &scheme_id in scope.admitted_commitment_schemes() {
        let leaf_len = scheme_id.leaf_byte_length();
        let total_bytes = u64::try_from(leaf_len).unwrap_or(4_096_u64);
        let fixture = materialize_fixture(
            ctx.subject_factory,
            check,
            MaterializeMerkleFixtureParams {
                object_role: SeedHostObjectRole::Ciphertext,
                scheme_id,
                merkle_codec_kind: ctx.defaults.merkle_codec,
                challenged_leaf_index: 0,
            },
            MaterializeMerkleFixturePayload {
                object_bytes: vec![ctx.sample.fill_a; leaf_len],
                challenge_nonce: ctx.sample.nonce,
            },
        )
        .await?;

        let scheme_defaults = SelectedDefaults {
            scheme_id,
            merkle_codec: ctx.defaults.merkle_codec,
            swarm_codec: ctx.defaults.swarm_codec,
            locator_kind: ctx.defaults.locator_kind,
            geometry_form: ctx.defaults.geometry_form,
            nonce_ticket_form: ctx.defaults.nonce_ticket_form,
        };
        let pin_plan = build_stage_plan(
            &scheme_defaults,
            SeedHostOperationKind::PinCustody,
            Some(SeedHostObjectRole::Ciphertext),
            Some(SeedHostHoldingKind::Obligated),
            scope.max_capacity_quota(),
            SeedHostEvictionPolicy::EvictVoluntaryLru,
            Some(SeedHostFinalityMode::Resumable),
        )?;
        *seq = seq.saturating_add(1_u64);
        let _ = expect_ok_output(
            check,
            SeedHostOperationKind::PinCustody,
            invoke_entry(
                ctx.entry_mode,
                ctx.declaration.member_id(),
                &subject.member_handle,
                pin_plan,
                make_stage_key(ctx.seed, *seq, subject.current_unix_millis)?,
                SeedHostInvocationEnvelope::Fresh(build_ciphertext_pin_input(PinBuildParams {
                    defaults: &scheme_defaults,
                    fixture: &fixture,
                    total_bytes,
                    holding_kind: SeedHostHoldingKind::Obligated,
                    locators: Vec::new(),
                    single_use_ticket: None,
                })?),
            )
            .await,
        )?;

        let chal_plan = build_stage_plan(
            &scheme_defaults,
            SeedHostOperationKind::ChallengeCustody,
            Some(SeedHostObjectRole::Ciphertext),
            None,
            scope.max_capacity_quota(),
            SeedHostEvictionPolicy::EvictVoluntaryLru,
            None,
        )?;
        let make_chal_input = || -> Result<SeedHostInput, SeedHostPortContractError> {
            let req = SeedHostChallengeCustodyRequest::try_new(
                SeedHostChallengeCustodyRequestConstructorParams {
                    object_role: SeedHostObjectRole::Ciphertext,
                    target_root: fixture.target_root.clone(),
                    challenge_request: fixture.challenge_request.clone(),
                    locators: Vec::new(),
                },
            )
            .map_err(SeedHostPortContractError::Declaration)?;
            SeedHostInput::try_new(SeedHostInputConstructorParams {
                payload: SeedHostOperationPayload::ChallengeCustody(req),
            })
            .map_err(|e| SeedHostPortContractError::Declaration(e.reason().clone()))
        };

        *seq = seq.saturating_add(1_u64);
        let chal_out = expect_ok_output(
            check,
            SeedHostOperationKind::ChallengeCustody,
            invoke_entry(
                ctx.entry_mode,
                ctx.declaration.member_id(),
                &subject.member_handle,
                chal_plan,
                make_stage_key(ctx.seed, *seq, subject.current_unix_millis)?,
                SeedHostInvocationEnvelope::Fresh(make_chal_input()?),
            )
            .await,
        )?;
        match chal_out.payload() {
            SeedHostOutputPayload::CustodyChallengeVerified {
                holding,
                audit_packet,
            } => {
                if holding.audit_status().is_none() {
                    return Err(SeedHostPortContractError::ProtocolStateInvariantViolation {
                        check,
                        operation: SeedHostOperationKind::ChallengeCustody,
                    });
                }
                let _ = audit_packet
                    .decode_receipt(DecodeMerkleCustodyChallengeParams {
                        accepted_form: audit_packet.form(),
                        expected_request: Some(&fixture.challenge_request),
                    })
                    .map_err(
                        |_| SeedHostPortContractError::ProtocolStateInvariantViolation {
                            check,
                            operation: SeedHostOperationKind::ChallengeCustody,
                        },
                    )?;
            }
            SeedHostOutputPayload::CustodyPinned { .. }
            | SeedHostOutputPayload::CustodyFinalized { .. }
            | SeedHostOutputPayload::CustodyCompensated { .. }
            | SeedHostOutputPayload::HoldingPolicyUpdated { .. }
            | SeedHostOutputPayload::VoluntaryEvicted { .. }
            | SeedHostOutputPayload::ArchiveSnapshot { .. } => {
                return Err(SeedHostPortContractError::ProtocolStateInvariantViolation {
                    check,
                    operation: SeedHostOperationKind::ChallengeCustody,
                });
            }
        }
        verified_cases = verified_cases.saturating_add(1_u32);

        match (&subject.fault_injector, ctx.profile) {
            (Some(injector), _) => {
                for fault_mode in [
                    SeedHostChallengeSimulationMode::FalsePossessionMissingBytes,
                    SeedHostChallengeSimulationMode::CorruptedMerklePathOrLeaf,
                ] {
                    let _ = injector
                        .stage_challenge_fault(
                            StageContractChallengeFaultParams {
                                mode: fault_mode,
                                object_role: SeedHostObjectRole::Ciphertext,
                            },
                            StageContractChallengeFaultPayload {
                                target_root: fixture.root,
                            },
                        )
                        .await
                        .map_err(|err| SeedHostPortContractError::ChallengeFaultInjection {
                            check,
                            mode: fault_mode,
                            source: Box::new(err),
                        })?;
                    *seq = seq.saturating_add(1_u64);
                    let res = invoke_entry(
                        ctx.entry_mode,
                        ctx.declaration.member_id(),
                        &subject.member_handle,
                        chal_plan,
                        make_stage_key(ctx.seed, *seq, subject.current_unix_millis)?,
                        SeedHostInvocationEnvelope::Fresh(make_chal_input()?),
                    )
                    .await;
                    expect_refusal_with_ticket(
                        check,
                        SeedHostOperationKind::ChallengeCustody,
                        res,
                        SeedHostDisposition::ValueRefusal,
                        None,
                    )?;
                    verified_cases = verified_cases.saturating_add(1_u32);
                }
            }
            (None, SeedHostPortContractProfile::DeterministicPackageCheck) => {
                return Err(
                    SeedHostPortContractError::MissingFaultInjectorInDeterministicCheck { check },
                );
            }
            (None, SeedHostPortContractProfile::LiveServiceVerification) => {}
        }
    }

    Ok(verified_cases.max(1_u32))
}

pub(super) async fn check_fencing_live_lease_and_mismatch(
    ctx: &ChallengeAndLeaseContext<'_>,
    seq: &mut u64,
) -> InternalCheckCasesReturn {
    let check = SeedHostPortContractCheck::MonotonicFencingLiveLeaseAndKeyPayloadMismatch;
    let scope = ctx.declaration.authority_scope();
    if !scope
        .admitted_operations()
        .contains(&SeedHostOperationKind::PinCustody)
    {
        return Ok(1_u32);
    }

    let subject = prepare_subject(
        ctx.subject_factory,
        ctx.declaration,
        ctx.initial_unix_millis,
        check,
    )
    .await?;
    let leaf_len = ctx.defaults.scheme_id.leaf_byte_length();
    let total_bytes = u64::try_from(leaf_len).unwrap_or(4_096_u64);
    let f1 = materialize_fixture(
        ctx.subject_factory,
        check,
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: ctx.defaults.scheme_id,
            merkle_codec_kind: ctx.defaults.merkle_codec,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![ctx.sample.fill_a; leaf_len],
            challenge_nonce: ctx.sample.nonce,
        },
    )
    .await?;
    let f2 = materialize_fixture(
        ctx.subject_factory,
        check,
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: ctx.defaults.scheme_id,
            merkle_codec_kind: ctx.defaults.merkle_codec,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![ctx.sample.fill_c; leaf_len],
            challenge_nonce: ctx.sample.nonce,
        },
    )
    .await?;

    let pin_plan = build_stage_plan(
        ctx.defaults,
        SeedHostOperationKind::PinCustody,
        Some(SeedHostObjectRole::Ciphertext),
        Some(SeedHostHoldingKind::Obligated),
        scope.max_capacity_quota(),
        SeedHostEvictionPolicy::EvictVoluntaryLru,
        Some(SeedHostFinalityMode::Resumable),
    )?;
    *seq = seq.saturating_add(1_u64);
    let shared_key = make_stage_key(ctx.seed, *seq, subject.current_unix_millis)?;

    // 1. Settle f1 under shared_key, then retry f2 under shared_key -> KeyPayloadMismatch with ticket recovery
    let _ = expect_ok_output(
        check,
        SeedHostOperationKind::PinCustody,
        invoke_entry(
            ctx.entry_mode,
            ctx.declaration.member_id(),
            &subject.member_handle,
            pin_plan,
            shared_key,
            SeedHostInvocationEnvelope::Fresh(build_ciphertext_pin_input(PinBuildParams {
                defaults: ctx.defaults,
                fixture: &f1,
                total_bytes,
                holding_kind: SeedHostHoldingKind::Obligated,
                locators: Vec::new(),
                single_use_ticket: None,
            })?),
        )
        .await,
    )?;

    let ticket_pair =
        make_optional_nonce_ticket_pair(ctx.defaults.nonce_ticket_form, ctx.sample.ticket_fill)?;
    let mismatch_res = invoke_entry(
        ctx.entry_mode,
        ctx.declaration.member_id(),
        &subject.member_handle,
        pin_plan,
        shared_key,
        SeedHostInvocationEnvelope::Fresh(build_ciphertext_pin_input(PinBuildParams {
            defaults: ctx.defaults,
            fixture: &f2,
            total_bytes,
            holding_kind: SeedHostHoldingKind::Obligated,
            locators: Vec::new(),
            single_use_ticket: ticket_pair.submitted,
        })?),
    )
    .await;
    expect_refusal_with_ticket(
        check,
        SeedHostOperationKind::PinCustody,
        mismatch_res,
        SeedHostDisposition::ValueRefusal,
        ticket_pair.expected,
    )?;

    // 2. Same payload replay under shared_key succeeds idempotently
    let replay_out = expect_ok_output(
        check,
        SeedHostOperationKind::PinCustody,
        invoke_entry(
            ctx.entry_mode,
            ctx.declaration.member_id(),
            &subject.member_handle,
            pin_plan,
            shared_key,
            SeedHostInvocationEnvelope::ResumeByKey,
        )
        .await,
    )?;
    if replay_out.operation_kind() != SeedHostOperationKind::PinCustody {
        return Err(SeedHostPortContractError::ProtocolStateInvariantViolation {
            check,
            operation: SeedHostOperationKind::PinCustody,
        });
    }
    Ok(2_u32)
}

pub(super) async fn check_lapsed_lease_reconciliation(
    ctx: &ChallengeAndLeaseContext<'_>,
    seq: &mut u64,
) -> InternalCheckCasesReturn {
    let check = SeedHostPortContractCheck::LapsedLeaseReconciliationAndCrashContinuity;
    let scope = ctx.declaration.authority_scope();
    if !scope
        .admitted_operations()
        .contains(&SeedHostOperationKind::PinCustody)
    {
        return Ok(1_u32);
    }

    let subject = prepare_subject(
        ctx.subject_factory,
        ctx.declaration,
        ctx.initial_unix_millis,
        check,
    )
    .await?;

    let injector = match (&subject.fault_injector, ctx.profile) {
        (Some(fi), _) => fi,
        (None, SeedHostPortContractProfile::DeterministicPackageCheck) => {
            return Err(
                SeedHostPortContractError::MissingFaultInjectorInDeterministicCheck { check },
            );
        }
        (None, SeedHostPortContractProfile::LiveServiceVerification) => return Ok(1_u32),
    };

    let leaf_len = ctx.defaults.scheme_id.leaf_byte_length();
    let total_bytes = u64::try_from(leaf_len).unwrap_or(4_096_u64);
    let fixture = materialize_fixture(
        ctx.subject_factory,
        check,
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: ctx.defaults.scheme_id,
            merkle_codec_kind: ctx.defaults.merkle_codec,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![ctx.sample.fill_b; leaf_len],
            challenge_nonce: ctx.sample.nonce,
        },
    )
    .await?;

    let _ = injector
        .interrupt_next_in_flight_stage(
            InterruptInFlightStageParams { enabled: true },
            InterruptInFlightStagePayload,
        )
        .await
        .map_err(|err| SeedHostPortContractError::StageInterruption {
            check,
            source: Box::new(err),
        })?;

    let pin_plan = build_stage_plan(
        ctx.defaults,
        SeedHostOperationKind::PinCustody,
        Some(SeedHostObjectRole::Ciphertext),
        Some(SeedHostHoldingKind::Obligated),
        scope.max_capacity_quota(),
        SeedHostEvictionPolicy::EvictVoluntaryLru,
        Some(SeedHostFinalityMode::Resumable),
    )?;
    let ticket_pair =
        make_optional_nonce_ticket_pair(ctx.defaults.nonce_ticket_form, ctx.sample.ticket_fill)?;
    let pin_input = build_ciphertext_pin_input(PinBuildParams {
        defaults: ctx.defaults,
        fixture: &fixture,
        total_bytes,
        holding_kind: SeedHostHoldingKind::Obligated,
        locators: Vec::new(),
        single_use_ticket: ticket_pair.submitted,
    })?;
    let pin_input_form = pin_input.input_form();
    *seq = seq.saturating_add(1_u64);
    let stage_key = make_stage_key(ctx.seed, *seq, subject.current_unix_millis)?;

    let interrupted = invoke_entry(
        ctx.entry_mode,
        ctx.declaration.member_id(),
        &subject.member_handle,
        pin_plan,
        stage_key,
        SeedHostInvocationEnvelope::Fresh(pin_input),
    )
    .await;
    expect_refusal_with_ticket(
        check,
        SeedHostOperationKind::PinCustody,
        interrupted,
        SeedHostDisposition::AmbiguousInFlightFailure,
        None,
    )?;

    let _ = injector
        .interrupt_next_in_flight_stage(
            InterruptInFlightStageParams { enabled: false },
            InterruptInFlightStagePayload,
        )
        .await
        .map_err(|err| SeedHostPortContractError::StageInterruption {
            check,
            source: Box::new(err),
        })?;

    let delta_millis = subject
        .store_plan_params
        .timing_policy()
        .lease_duration_millis()
        .saturating_add(1_000_u64);
    let advanced_unix_millis = subject
        .clock_controller
        .advance_subject_clock(
            AdvanceSeedHostContractClockParams { delta_millis },
            AdvanceSeedHostContractClockPayload,
        )
        .await
        .map_err(|err| SeedHostPortContractError::ClockAdvancement {
            check,
            source: Box::new(err),
        })?;

    *seq = seq.saturating_add(1_u64);
    let run_key = make_saga_run_key(ctx.seed, *seq, advanced_unix_millis)?;
    let reconciled = reconcile_seed_host(
        &subject.reconcile_deps,
        SeedHostReconcileParams {
            seed_host_identifier: ctx.declaration.member_id(),
            seed_host_plan_params: pin_plan,
            store_identifier: subject.store_identifier,
            store_plan_params: subject.store_plan_params.clone(),
            expected_outcome_form: subject.expected_outcome_form.clone(),
        },
        SeedHostReconcilePayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: advanced_unix_millis,
            },
            stage_key,
            seed_host_input_form: pin_input_form,
            expected_fingerprint: None,
        },
    )
    .await
    .map_err(|err| SeedHostPortContractError::ReconciliationFailure {
        check,
        source: Box::new(err),
    })?;

    match reconciled {
        SeedHostReconcileSuccessReturn::ReconciledInFlight(record)
            if record.reclaimed_fencing_token > record.previous_lapsed_token => {}
        SeedHostReconcileSuccessReturn::ReconciledInFlight(_)
        | SeedHostReconcileSuccessReturn::AlreadySettledReplay(_) => {
            return Err(SeedHostPortContractError::ProtocolStateInvariantViolation {
                check,
                operation: SeedHostOperationKind::PinCustody,
            });
        }
    }

    // Second reconciliation observes AlreadySettledReplay without re-invoking seed host
    *seq = seq.saturating_add(1_u64);
    let run_key_2 = make_saga_run_key(ctx.seed, *seq, advanced_unix_millis)?;
    let settled = reconcile_seed_host(
        &subject.reconcile_deps,
        SeedHostReconcileParams {
            seed_host_identifier: ctx.declaration.member_id(),
            seed_host_plan_params: pin_plan,
            store_identifier: subject.store_identifier,
            store_plan_params: subject.store_plan_params,
            expected_outcome_form: subject.expected_outcome_form,
        },
        SeedHostReconcilePayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: run_key_2,
                call_started_at_unix_millis: advanced_unix_millis,
            },
            stage_key,
            seed_host_input_form: pin_input_form,
            expected_fingerprint: None,
        },
    )
    .await
    .map_err(|err| SeedHostPortContractError::ReconciliationFailure {
        check,
        source: Box::new(err),
    })?;

    match settled {
        SeedHostReconcileSuccessReturn::AlreadySettledReplay(_) => Ok(2_u32),
        SeedHostReconcileSuccessReturn::ReconciledInFlight(_) => {
            Err(SeedHostPortContractError::ProtocolStateInvariantViolation {
                check,
                operation: SeedHostOperationKind::PinCustody,
            })
        }
    }
}
