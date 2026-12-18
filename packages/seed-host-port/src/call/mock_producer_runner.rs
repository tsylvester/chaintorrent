//! Stateful async `proptest`-backed producer-contract runner [`run_seed_host_producer_contract`] for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, MerkleCodecKind,
    MerkleCustodyChallengeProduct,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::acceptance::{
    SeedHostAcceptanceDeps, SeedHostAcceptanceParams, SeedHostAcceptancePayload, accept_seed_host,
};
use crate::declaration::{
    ObjectSeedingDirective, SeedHostCrashRepetitionBehavior, SeedHostDeclaration,
    SeedHostEvictionPolicy, SeedHostFinalityMode, SeedHostHoldingKind, SeedHostInput,
    SeedHostInputConstructorParams, SeedHostInvocationEnvelope, SeedHostObjectRole,
    SeedHostOperationKind, SeedHostOperationPayload, SeedHostPinCustodyRequest,
    SeedHostPinCustodyRequestConstructorParams, SeedHostPlanParams,
    SeedHostPlanParamsConstructorParams, VoluntaryHoldingPolicy,
};

use super::interface::{
    AcceptedFreshStageOutcome, AcceptedFreshStageReturn, MaterializeMerkleFixtureParams,
    MaterializeMerkleFixturePayload, ReadHarnessDeclarationParams, ReadHarnessDeclarationPayload,
    SeedHostContractCheckKind, SeedHostContractEntryMode, SeedHostContractError,
    SeedHostContractHarnessHandle, SeedHostContractRegressionCase, SeedHostContractRunnerDeps,
    SeedHostContractRunnerParams, SeedHostMemberHandle, SeedHostProducerContractFuture,
    SeedHostProducerContractPayload, SeedHostProducerContractSuccessReturn,
    SpawnHarnessMemberParams, SpawnHarnessMemberPayload,
};
use super::mock_merkle_and_conformance::{derive_contract_stage_key, invoke_via_entry_mode};
use super::mock_output_conformance::{OutputConformanceCheckParams, verify_output_conformance};
use super::mock_producer_lifecycle::{
    run_stateful_lifecycle_chains, verify_resume_and_fresh_replay,
};
use super::mock_sample_reconstruction::{
    LocatorAlignmentParams, align_geometry_to_object_length, align_locator_to_target,
    reconstruct_ticket_from_form_and_seed, select_preferred_nonce_or_ticket_form,
};
use super::mock_samples::{PregeneratedProducerCase, pregenerate_producer_cases};

pub(super) struct AcceptedStageSelection {
    pub(super) scheme_id: CommitmentSchemeId,
    pub(super) merkle_codec: MerkleCodecKind,
    pub(super) swarm_codec: SwarmCodecKind,
    pub(super) locator_kind: SwarmLocatorKind,
    pub(super) admits_crash_repetition: bool,
}

pub(super) fn default_selection_for_declaration(
    declaration: &SeedHostDeclaration,
) -> AcceptedStageSelection {
    let scheme_id = declaration
        .authority_scope()
        .admitted_commitment_schemes()
        .iter()
        .next()
        .copied()
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let merkle_codec = declaration
        .accepted_merkle_codecs()
        .iter()
        .next()
        .copied()
        .unwrap_or(MerkleCodecKind::FieldFrame);
    let swarm_codec = declaration
        .accepted_swarm_codecs()
        .iter()
        .next()
        .copied()
        .unwrap_or(SwarmCodecKind::FieldFrame);
    let locator_kind = declaration
        .accepted_locator_kinds()
        .iter()
        .next()
        .copied()
        .unwrap_or(SwarmLocatorKind::BitTorrentV1);
    let admits_crash_repetition = declaration.finality().crash_repetition()
        == SeedHostCrashRepetitionBehavior::MayRepeatAfterCrash;
    AcceptedStageSelection {
        scheme_id,
        merkle_codec,
        swarm_codec,
        locator_kind,
        admits_crash_repetition,
    }
}

pub(super) fn build_plan_for_operation(
    declaration: &SeedHostDeclaration,
    sel: &AcceptedStageSelection,
    operation: SeedHostOperationKind,
    object_role: Option<SeedHostObjectRole>,
    holding_kind: Option<SeedHostHoldingKind>,
    requested_finality: Option<SeedHostFinalityMode>,
) -> Result<SeedHostPlanParams, SeedHostContractError> {
    let crash_flag = if operation.is_irreversible() {
        sel.admits_crash_repetition
    } else {
        false
    };
    SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
        operation,
        object_role,
        commitment_scheme_id: sel.scheme_id,
        merkle_codec_kind: sel.merkle_codec,
        swarm_codec_kind: sel.swarm_codec,
        emitted_locator_kind: sel.locator_kind,
        holding_kind,
        voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
        capacity_quota: declaration.authority_scope().max_capacity_quota(),
        eviction_policy: SeedHostEvictionPolicy::RefuseOverQuota,
        requested_finality,
        admits_crash_repetition: crash_flag,
    })
    .map_err(SeedHostContractError::Declaration)
}

pub(super) struct AcceptedInvocationContext<'a> {
    pub(super) entry_mode: SeedHostContractEntryMode,
    pub(super) check_kind: SeedHostContractCheckKind,
    pub(super) declaration: &'a SeedHostDeclaration,
    pub(super) member: &'a SeedHostMemberHandle,
    pub(super) plan_params: SeedHostPlanParams,
    pub(super) seed: [u8; 32],
    pub(super) seq: &'a mut u64,
}

pub(super) async fn execute_accepted_fresh_stage(
    ctx: &mut AcceptedInvocationContext<'_>,
    input: SeedHostInput,
    expected_challenge_request: Option<&MerkleCustodyChallengeProduct>,
) -> AcceptedFreshStageReturn {
    let input_form = input.input_form();
    let expected_ticket_form = input_form.single_use_ticket_form();
    let output_form = accept_seed_host(
        &SeedHostAcceptanceDeps,
        SeedHostAcceptanceParams {
            declaration: ctx.declaration.clone(),
            plan_params: ctx.plan_params,
        },
        SeedHostAcceptancePayload { input_form },
    )
    .map_err(SeedHostContractError::Composition)?;

    *ctx.seq = ctx.seq.saturating_add(1);
    let stage_key = derive_contract_stage_key(ctx.seed, *ctx.seq)?;
    let operation = ctx.plan_params.operation();
    let output = invoke_via_entry_mode(
        ctx.entry_mode,
        ctx.declaration.member_id(),
        ctx.member,
        ctx.plan_params,
        stage_key,
        SeedHostInvocationEnvelope::Fresh(input),
    )
    .await
    .map_err(|err| SeedHostContractError::UnexpectedCallRefusal {
        entry_mode: ctx.entry_mode,
        check_kind: ctx.check_kind,
        operation,
        disposition: err.disposition(),
        cause_kind: err.cause_kind(),
        detail: String::from("member refused accepted stage invocation"),
    })?;

    verify_output_conformance(OutputConformanceCheckParams {
        entry_mode: ctx.entry_mode,
        check_kind: ctx.check_kind,
        output_form: &output_form,
        output: &output,
        expected_challenge_request,
        expected_ticket_form,
    })?;
    Ok(AcceptedFreshStageOutcome { stage_key, output })
}

pub(super) fn build_valid_pin_input_from_sample(
    declaration: &SeedHostDeclaration,
    sel: &AcceptedStageSelection,
    object_role: SeedHostObjectRole,
    holding_kind: SeedHostHoldingKind,
    fixture: &super::interface::SeedHostMerkleObjectFixture,
    sample: &PregeneratedProducerCase,
    ticket_seed_override: Option<[u8; 32]>,
) -> Result<SeedHostInput, SeedHostContractError> {
    let total_len = u64::try_from(sample.object_bytes.len()).unwrap_or(0_u64);
    let ticket = match ticket_seed_override {
        Some(t_seed) => {
            let prefer_nonce = object_role == SeedHostObjectRole::Sidecar;
            match select_preferred_nonce_or_ticket_form(declaration, prefer_nonce) {
                Some(form) => Some(reconstruct_ticket_from_form_and_seed(form, t_seed)?),
                None => None,
            }
        }
        None => None,
    };
    let has_dep_ticket = ticket.as_ref().is_some_and(|t| {
        t.single_use_form_descriptor().public_material_kind()
            == Some(PublicSingleUseMaterialKind::DeploymentId)
    });
    let (deployment_id, parameter_set_digest, piece_geometry) = match object_role {
        SeedHostObjectRole::Ciphertext => {
            let geom_form = declaration
                .accepted_piece_geometry_forms()
                .iter()
                .next()
                .copied()
                .ok_or(SeedHostContractError::Declaration(
                    crate::declaration::SeedHostDeclarationError::CiphertextPinRequiresAcceptedPieceGeometryForms,
                ))?;
            let geom = align_geometry_to_object_length(
                geom_form,
                sample.geometry_template.as_ref(),
                total_len,
            )?;
            let dep = if has_dep_ticket {
                None
            } else {
                Some(sample.deployment_id.clone())
            };
            (dep, None, Some(geom))
        }
        SeedHostObjectRole::Sidecar => {
            let dep = if has_dep_ticket {
                None
            } else {
                Some(sample.deployment_id.clone())
            };
            (dep, Some(sample.parameter_set_digest.clone()), None)
        }
    };
    let locators = align_locator_to_target(LocatorAlignmentParams {
        locator_kind: sel.locator_kind,
        swarm_codec: sel.swarm_codec,
        object_role,
        object_root: fixture.root,
        deployment_id: deployment_id.as_ref(),
        parameter_set_digest: parameter_set_digest.as_ref(),
        has_deployment_ticket: has_dep_ticket,
        template: &sample.locator_template,
    })
    .into_iter()
    .collect();

    let req = SeedHostPinCustodyRequest::try_new(SeedHostPinCustodyRequestConstructorParams {
        object_role,
        target_root: fixture.target_root.clone(),
        deployment_id,
        parameter_set_digest,
        piece_geometry,
        outboard: Some(fixture.outboard.clone()),
        verified_slices: fixture.verified_slices.clone(),
        holding_kind,
        seeding_directive: ObjectSeedingDirective::Seed,
        locators,
        single_use_ticket: ticket,
    })
    .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))?;

    SeedHostInput::try_new(SeedHostInputConstructorParams {
        payload: SeedHostOperationPayload::PinCustody(req),
    })
    .map_err(|e| SeedHostContractError::Declaration(e.reason().clone()))
}

async fn replay_producer_regression_case(
    harness: &SeedHostContractHarnessHandle,
    declaration: &SeedHostDeclaration,
    entry_mode: SeedHostContractEntryMode,
    case: &SeedHostContractRegressionCase,
    seq: &mut u64,
) -> Result<u64, SeedHostContractError> {
    match case.check_kind {
        SeedHostContractCheckKind::AcceptedFreshOutputConformance
        | SeedHostContractCheckKind::IdempotentReplayAndResume
        | SeedHostContractCheckKind::StatefulCustodyLifecycle => {}
        SeedHostContractCheckKind::UnselectedMemberTicketRecovery
        | SeedHostContractCheckKind::UnacceptedDescriptorOrScopeRefused
        | SeedHostContractCheckKind::DeclaredBoundEdgeEnforcement
        | SeedHostContractCheckKind::MalformedEncodingValueRefusal => return Ok(0),
    }
    if !declaration
        .authority_scope()
        .admitted_operations()
        .contains(&SeedHostOperationKind::PinCustody)
    {
        return Ok(0);
    }
    let role = case.object_role.unwrap_or(SeedHostObjectRole::Ciphertext);
    if !declaration
        .authority_scope()
        .admitted_object_roles()
        .contains(&role)
    {
        return Ok(0);
    }
    let holding_kind = case.holding_kind.unwrap_or(SeedHostHoldingKind::Obligated);
    let finality = case
        .requested_finality
        .unwrap_or(SeedHostFinalityMode::Compensable);
    let sel = AcceptedStageSelection {
        scheme_id: case.commitment_scheme_id,
        merkle_codec: case.merkle_codec_kind,
        swarm_codec: case.swarm_codec_kind,
        locator_kind: case.emitted_locator_kind,
        admits_crash_repetition: declaration.finality().crash_repetition()
            == SeedHostCrashRepetitionBehavior::MayRepeatAfterCrash,
    };
    let sample_batch = pregenerate_producer_cases(declaration, 1, case.case_seed);
    let mut sample = PregeneratedProducerCase {
        deployment_id: sample_batch[0].deployment_id.clone(),
        parameter_set_digest: sample_batch[0].parameter_set_digest.clone(),
        object_bytes: case.object_bytes.clone(),
        challenge_nonce: [0x6B_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        geometry_template: sample_batch[0].geometry_template.clone(),
        locator_template: sample_batch[0].locator_template.clone(),
        ticket_seed: case.case_seed,
    };
    sample.challenge_nonce[0] = 0x6B_u8;

    let fixture = harness
        .materialize_merkle_fixture(
            MaterializeMerkleFixtureParams {
                object_role: role,
                scheme_id: sel.scheme_id,
                merkle_codec_kind: sel.merkle_codec,
                challenged_leaf_index: 0,
            },
            MaterializeMerkleFixturePayload {
                object_bytes: case.object_bytes.clone(),
                challenge_nonce: sample.challenge_nonce,
            },
        )
        .await?;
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
        SeedHostOperationKind::PinCustody,
        Some(role),
        Some(holding_kind),
        Some(finality),
    )?;
    let input = build_valid_pin_input_from_sample(
        declaration,
        &sel,
        role,
        holding_kind,
        &fixture,
        &sample,
        case.single_use_ticket_seed,
    )?;
    let mut ctx = AcceptedInvocationContext {
        entry_mode,
        check_kind: case.check_kind,
        declaration,
        member: &member,
        plan_params: plan,
        seed: case.case_seed,
        seq,
    };
    let AcceptedFreshStageOutcome {
        stage_key,
        output: out,
    } = execute_accepted_fresh_stage(&mut ctx, input, None).await?;
    let dup_input = if case.single_use_ticket_seed.is_none() {
        Some(build_valid_pin_input_from_sample(
            declaration,
            &sel,
            role,
            holding_kind,
            &fixture,
            &sample,
            None,
        )?)
    } else {
        None
    };
    let replay_cnt = verify_resume_and_fresh_replay(
        entry_mode,
        declaration,
        &member,
        plan,
        stage_key,
        &out,
        dup_input,
    )
    .await?;
    Ok(1_u64.saturating_add(replay_cnt))
}

/// Executes stateful async `proptest`-backed producer-contract verification across `FamilyCall` and `DirectPort` (`SW-03`).
pub fn run_seed_host_producer_contract<'a>(
    deps: &'a SeedHostContractRunnerDeps,
    params: SeedHostContractRunnerParams,
    payload: SeedHostProducerContractPayload,
) -> SeedHostProducerContractFuture<'a> {
    if params.entry_modes.is_empty() {
        return Box::pin(async move { Err(SeedHostContractError::EmptyEntryModes) });
    }
    if params.proptest_cases == 0 {
        return Box::pin(async move { Err(SeedHostContractError::ZeroProptestCases) });
    }

    let declaration = deps
        .harness
        .read_declaration(ReadHarnessDeclarationParams, ReadHarnessDeclarationPayload);
    let pregenerated = pregenerate_producer_cases(
        &declaration,
        params.proptest_cases,
        params.deterministic_seed,
    );
    let harness = deps.harness.clone();

    Box::pin(async move {
        let mut cases_verified = 0_u64;
        let mut seq = 0_u64;
        let sel = default_selection_for_declaration(&declaration);
        let scope = declaration.authority_scope();
        let roles: Vec<SeedHostObjectRole> =
            scope.admitted_object_roles().iter().copied().collect();
        let holding_kind = scope
            .admitted_holding_kinds()
            .iter()
            .next()
            .copied()
            .unwrap_or(SeedHostHoldingKind::Obligated);
        let pin_finality = declaration
            .finality()
            .admitted_custody_finality_modes()
            .iter()
            .next()
            .copied()
            .unwrap_or(SeedHostFinalityMode::Resumable);

        for &entry_mode in &params.entry_modes {
            for reg_case in &payload.regression_cases {
                let added = replay_producer_regression_case(
                    &harness,
                    &declaration,
                    entry_mode,
                    reg_case,
                    &mut seq,
                )
                .await?;
                cases_verified = cases_verified.saturating_add(added);
            }

            if scope
                .admitted_operations()
                .contains(&SeedHostOperationKind::PinCustody)
            {
                for (sample_idx, sample) in pregenerated.iter().enumerate() {
                    let role = roles[sample_idx.checked_rem(roles.len()).unwrap_or(0)];
                    let fixture = harness
                        .materialize_merkle_fixture(
                            MaterializeMerkleFixtureParams {
                                object_role: role,
                                scheme_id: sel.scheme_id,
                                merkle_codec_kind: sel.merkle_codec,
                                challenged_leaf_index: 0,
                            },
                            MaterializeMerkleFixturePayload {
                                object_bytes: sample.object_bytes.clone(),
                                challenge_nonce: sample.challenge_nonce,
                            },
                        )
                        .await?;
                    let member = harness
                        .spawn_member(
                            SpawnHarnessMemberParams {
                                declaration: declaration.clone(),
                            },
                            SpawnHarnessMemberPayload,
                        )
                        .await?;
                    let plan = build_plan_for_operation(
                        &declaration,
                        &sel,
                        SeedHostOperationKind::PinCustody,
                        Some(role),
                        Some(holding_kind),
                        Some(pin_finality),
                    )?;
                    let use_ticket = if sample_idx.checked_rem(2) == Some(1)
                        && !declaration.admitted_single_use_ticket_forms().is_empty()
                    {
                        Some(sample.ticket_seed)
                    } else {
                        None
                    };
                    let input = build_valid_pin_input_from_sample(
                        &declaration,
                        &sel,
                        role,
                        holding_kind,
                        &fixture,
                        sample,
                        use_ticket,
                    )?;
                    let mut ctx = AcceptedInvocationContext {
                        entry_mode,
                        check_kind: SeedHostContractCheckKind::AcceptedFreshOutputConformance,
                        declaration: &declaration,
                        member: &member,
                        plan_params: plan,
                        seed: params.deterministic_seed,
                        seq: &mut seq,
                    };
                    let AcceptedFreshStageOutcome {
                        stage_key,
                        output: out,
                    } = execute_accepted_fresh_stage(&mut ctx, input, None).await?;
                    let dup_input = if use_ticket.is_none() {
                        Some(build_valid_pin_input_from_sample(
                            &declaration,
                            &sel,
                            role,
                            holding_kind,
                            &fixture,
                            sample,
                            None,
                        )?)
                    } else {
                        None
                    };
                    let replay_cnt = verify_resume_and_fresh_replay(
                        entry_mode,
                        &declaration,
                        &member,
                        plan,
                        stage_key,
                        &out,
                        dup_input,
                    )
                    .await?;
                    cases_verified = cases_verified.saturating_add(1).saturating_add(replay_cnt);
                }
            }

            let lifecycle_cnt = run_stateful_lifecycle_chains(
                &harness,
                &declaration,
                entry_mode,
                &pregenerated[0],
                params.deterministic_seed,
                &mut seq,
            )
            .await?;
            cases_verified = cases_verified.saturating_add(lifecycle_cnt);
        }

        Ok(SeedHostProducerContractSuccessReturn {
            member_id: declaration.member_id(),
            cases_verified,
        })
    })
}
