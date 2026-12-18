//! Stateful async `proptest`-backed consumer-contract runner [`run_seed_host_consumer_contract`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_products::merkle_commitment::CUSTODY_CHALLENGE_NONCE_BYTES;

use crate::declaration::{
    SeedHostDeclaration, SeedHostFinalityMode, SeedHostHoldingKind, SeedHostIdentifier,
    SeedHostInvocationEnvelope, SeedHostObjectRole, SeedHostOperationKind,
};
use crate::error::SeedHostRefusalDetail;

use super::call_seed_host;
use super::interface::{
    MaterializeMerkleFixtureParams, MaterializeMerkleFixturePayload, ReadHarnessDeclarationParams,
    ReadHarnessDeclarationPayload, SeedHostCallDeps, SeedHostCallParams, SeedHostCallPayload,
    SeedHostConsumerContractFuture, SeedHostConsumerContractPayload,
    SeedHostConsumerContractSuccessReturn, SeedHostContractCheckKind, SeedHostContractEntryMode,
    SeedHostContractError, SeedHostContractHarnessHandle, SeedHostContractRegressionCase,
    SeedHostContractRunnerDeps, SeedHostContractRunnerParams, SpawnHarnessMemberParams,
    SpawnHarnessMemberPayload,
};
use super::mock_consumer_bounds_and_malformed::{
    run_declared_bound_edge_checks, verify_expected_value_refusal,
};
use super::mock_consumer_descriptors::run_unaccepted_descriptor_and_scope_checks;
use super::mock_consumer_malformed::{MalformedSuiteParams, run_malformed_encoding_suite};
use super::mock_merkle_and_conformance::derive_contract_stage_key;
use super::mock_producer_runner::{
    AcceptedInvocationContext, build_plan_for_operation, build_valid_pin_input_from_sample,
    default_selection_for_declaration, execute_accepted_fresh_stage,
};
use super::mock_sample_reconstruction::{
    reconstruct_ticket_from_form_and_seed, select_preferred_nonce_or_ticket_form,
};
use super::mock_samples::{PregeneratedProducerCase, pregenerate_producer_cases};

async fn run_unselected_member_checks(
    harness: &SeedHostContractHarnessHandle,
    declaration: &SeedHostDeclaration,
    sample: &PregeneratedProducerCase,
    ticket_seed: [u8; 32],
    seed: [u8; 32],
    seq: &mut u64,
) -> Result<u64, SeedHostContractError> {
    let sel = default_selection_for_declaration(declaration);
    let scope = declaration.authority_scope();
    let member = harness
        .spawn_member(
            SpawnHarnessMemberParams {
                declaration: declaration.clone(),
            },
            SpawnHarnessMemberPayload,
        )
        .await?;
    let (deps, unselected_id) = match SeedHostIdentifier::ALL
        .iter()
        .copied()
        .find(|&candidate| candidate != declaration.member_id())
    {
        Some(other_id) => (
            SeedHostCallDeps {
                members: BTreeMap::from([(declaration.member_id(), Arc::clone(&member))]),
            },
            other_id,
        ),
        None => (
            SeedHostCallDeps {
                members: BTreeMap::new(),
            },
            declaration.member_id(),
        ),
    };
    let expected_detail = SeedHostRefusalDetail::UnselectedIdentifier {
        identifier: unselected_id,
    };

    if scope
        .admitted_operations()
        .contains(&SeedHostOperationKind::PinCustody)
    {
        let role = scope
            .admitted_object_roles()
            .iter()
            .next()
            .copied()
            .unwrap_or(SeedHostObjectRole::Ciphertext);
        let hk = scope
            .admitted_holding_kinds()
            .iter()
            .next()
            .copied()
            .unwrap_or(SeedHostHoldingKind::Obligated);
        let fin = declaration
            .finality()
            .admitted_custody_finality_modes()
            .iter()
            .next()
            .copied()
            .unwrap_or(SeedHostFinalityMode::Resumable);
        let plan = build_plan_for_operation(
            declaration,
            &sel,
            SeedHostOperationKind::PinCustody,
            Some(role),
            Some(hk),
            Some(fin),
        )?;
        let fixture = harness
            .materialize_merkle_fixture(
                MaterializeMerkleFixtureParams {
                    object_role: role,
                    scheme_id: sel.scheme_id,
                    merkle_codec_kind: sel.merkle_codec,
                    challenged_leaf_index: 0,
                },
                MaterializeMerkleFixturePayload {
                    object_bytes: vec![0x39_u8; sel.scheme_id.leaf_byte_length()],
                    challenge_nonce: [0x88_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
                },
            )
            .await?;
        let prefer_nonce = role == SeedHostObjectRole::Sidecar;
        let expected_ticket = match select_preferred_nonce_or_ticket_form(declaration, prefer_nonce)
        {
            Some(tf) => Some(reconstruct_ticket_from_form_and_seed(tf, ticket_seed)?),
            None => None,
        };
        let t_seed_opt = expected_ticket.as_ref().map(|_| ticket_seed);
        let pin_sample = PregeneratedProducerCase {
            deployment_id: sample.deployment_id.clone(),
            parameter_set_digest: sample.parameter_set_digest.clone(),
            object_bytes: vec![0x39_u8; sel.scheme_id.leaf_byte_length()],
            challenge_nonce: [0x88_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
            geometry_template: sample.geometry_template.clone(),
            locator_template: sample.locator_template.clone(),
            ticket_seed,
        };
        let fresh_input = build_valid_pin_input_from_sample(
            declaration,
            &sel,
            role,
            hk,
            &fixture,
            &pin_sample,
            t_seed_opt,
        )?;

        *seq = seq.saturating_add(1);
        let k1 = derive_contract_stage_key(seed, *seq)?;
        let r1 = call_seed_host(
            &deps,
            SeedHostCallParams {
                identifier: unselected_id,
                plan_params: plan,
            },
            SeedHostCallPayload {
                idempotency_key: k1,
                envelope: SeedHostInvocationEnvelope::Fresh(fresh_input),
            },
        )
        .await;
        verify_expected_value_refusal(
            SeedHostContractEntryMode::FamilyCall,
            SeedHostContractCheckKind::UnselectedMemberTicketRecovery,
            SeedHostOperationKind::PinCustody,
            r1,
            Some(&expected_detail),
            expected_ticket,
        )?;

        *seq = seq.saturating_add(1);
        let k2 = derive_contract_stage_key(seed, *seq)?;
        let r2 = call_seed_host(
            &deps,
            SeedHostCallParams {
                identifier: unselected_id,
                plan_params: plan,
            },
            SeedHostCallPayload {
                idempotency_key: k2,
                envelope: SeedHostInvocationEnvelope::ResumeByKey,
            },
        )
        .await;
        verify_expected_value_refusal(
            SeedHostContractEntryMode::FamilyCall,
            SeedHostContractCheckKind::UnselectedMemberTicketRecovery,
            SeedHostOperationKind::PinCustody,
            r2,
            Some(&expected_detail),
            None,
        )?;
        Ok(2)
    } else {
        let plan = build_plan_for_operation(
            declaration,
            &sel,
            SeedHostOperationKind::InspectArchive,
            None,
            None,
            None,
        )?;
        *seq = seq.saturating_add(1);
        let k1 = derive_contract_stage_key(seed, *seq)?;
        let r1 = call_seed_host(
            &deps,
            SeedHostCallParams {
                identifier: unselected_id,
                plan_params: plan,
            },
            SeedHostCallPayload {
                idempotency_key: k1,
                envelope: SeedHostInvocationEnvelope::ResumeByKey,
            },
        )
        .await;
        verify_expected_value_refusal(
            SeedHostContractEntryMode::FamilyCall,
            SeedHostContractCheckKind::UnselectedMemberTicketRecovery,
            SeedHostOperationKind::InspectArchive,
            r1,
            Some(&expected_detail),
            None,
        )?;
        Ok(1)
    }
}

async fn replay_consumer_regression_case(
    harness: &SeedHostContractHarnessHandle,
    declaration: &SeedHostDeclaration,
    entry_mode: SeedHostContractEntryMode,
    case: &SeedHostContractRegressionCase,
    sample: &PregeneratedProducerCase,
    seq: &mut u64,
) -> Result<u64, SeedHostContractError> {
    let ticket_seed = case.single_use_ticket_seed.unwrap_or(case.case_seed);
    match case.check_kind {
        SeedHostContractCheckKind::UnselectedMemberTicketRecovery => {
            if entry_mode == SeedHostContractEntryMode::FamilyCall {
                run_unselected_member_checks(
                    harness,
                    declaration,
                    sample,
                    ticket_seed,
                    case.case_seed,
                    seq,
                )
                .await
            } else {
                Ok(0)
            }
        }
        SeedHostContractCheckKind::UnacceptedDescriptorOrScopeRefused => {
            run_unaccepted_descriptor_and_scope_checks(
                harness,
                declaration,
                entry_mode,
                sample,
                ticket_seed,
                case.case_seed,
                seq,
            )
            .await
        }
        SeedHostContractCheckKind::DeclaredBoundEdgeEnforcement => {
            run_declared_bound_edge_checks(
                harness,
                declaration,
                entry_mode,
                sample,
                ticket_seed,
                case.case_seed,
                seq,
            )
            .await
        }
        SeedHostContractCheckKind::MalformedEncodingValueRefusal => {
            run_malformed_encoding_suite(MalformedSuiteParams {
                harness,
                declaration,
                entry_mode,
                sample,
                proptest_cases: 1,
                deterministic_seed: case.case_seed,
                only_slot: case.malformed_slot,
                ticket_seed_override: case.single_use_ticket_seed,
                seq,
            })
            .await
        }
        SeedHostContractCheckKind::AcceptedFreshOutputConformance
        | SeedHostContractCheckKind::IdempotentReplayAndResume
        | SeedHostContractCheckKind::StatefulCustodyLifecycle => Ok(0),
    }
}

/// Executes stateful async `proptest`-backed consumer-contract verification across `FamilyCall` and `DirectPort` (`SW-03`).
pub fn run_seed_host_consumer_contract<'a>(
    deps: &'a SeedHostContractRunnerDeps,
    params: SeedHostContractRunnerParams,
    payload: SeedHostConsumerContractPayload,
) -> SeedHostConsumerContractFuture<'a> {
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
        let hk = scope
            .admitted_holding_kinds()
            .iter()
            .next()
            .copied()
            .unwrap_or(SeedHostHoldingKind::Obligated);
        let fin = declaration
            .finality()
            .admitted_custody_finality_modes()
            .iter()
            .next()
            .copied()
            .unwrap_or(SeedHostFinalityMode::Resumable);

        for &entry_mode in &params.entry_modes {
            // 1. Replay persisted regression cases ahead of seeded proptest generation.
            for reg_case in &payload.regression_cases {
                let added = replay_consumer_regression_case(
                    &harness,
                    &declaration,
                    entry_mode,
                    reg_case,
                    &pregenerated[0],
                    &mut seq,
                )
                .await?;
                cases_verified = cases_verified.saturating_add(added);
            }

            // 2. FamilyCall UnselectedIdentifier refusal + single-use ticket recovery.
            if entry_mode == SeedHostContractEntryMode::FamilyCall {
                let added = run_unselected_member_checks(
                    &harness,
                    &declaration,
                    &pregenerated[0],
                    pregenerated[0].ticket_seed,
                    params.deterministic_seed,
                    &mut seq,
                )
                .await?;
                cases_verified = cases_verified.saturating_add(added);
            }

            // 3. Accepted relational input combinations.
            if scope
                .admitted_operations()
                .contains(&SeedHostOperationKind::PinCustody)
            {
                for (idx, sample) in pregenerated.iter().enumerate() {
                    let role = roles[idx.checked_rem(roles.len()).unwrap_or(0)];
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
                        Some(hk),
                        Some(fin),
                    )?;
                    let input = build_valid_pin_input_from_sample(
                        &declaration,
                        &sel,
                        role,
                        hk,
                        &fixture,
                        sample,
                        None,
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
                    let _ = execute_accepted_fresh_stage(&mut ctx, input, None).await?;
                    cases_verified = cases_verified.saturating_add(1);
                }
            }

            // 4. Unaccepted closed form descriptors & out-of-scope authority parameters.
            let unacc_cnt = run_unaccepted_descriptor_and_scope_checks(
                &harness,
                &declaration,
                entry_mode,
                &pregenerated[0],
                pregenerated[0].ticket_seed,
                params.deterministic_seed,
                &mut seq,
            )
            .await?;
            cases_verified = cases_verified.saturating_add(unacc_cnt);

            // 5. Declared quota, locator, slice, and challenge-leaf bound edges.
            let bound_cnt = run_declared_bound_edge_checks(
                &harness,
                &declaration,
                entry_mode,
                &pregenerated[0],
                pregenerated[0].ticket_seed,
                params.deterministic_seed,
                &mut seq,
            )
            .await?;
            cases_verified = cases_verified.saturating_add(bound_cnt);

            // 6. Shrinking malformed product encodings (both port-decoded and pre-invocation from_move_recovery).
            let mal_cnt = run_malformed_encoding_suite(MalformedSuiteParams {
                harness: &harness,
                declaration: &declaration,
                entry_mode,
                sample: &pregenerated[0],
                proptest_cases: params.proptest_cases,
                deterministic_seed: params.deterministic_seed,
                only_slot: None,
                ticket_seed_override: None,
                seq: &mut seq,
            })
            .await?;
            cases_verified = cases_verified.saturating_add(mal_cnt);
        }

        Ok(SeedHostConsumerContractSuccessReturn {
            member_id: declaration.member_id(),
            cases_verified,
        })
    })
}
