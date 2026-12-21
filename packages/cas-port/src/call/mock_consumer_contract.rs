//! Reusable four-slot consumer-contract test runner ([`run_cas_consumer_contract`]) verifying persisted regressions, accepted forms, unaccepted descriptors, declared bounds, mismatched-stream non-serveability, shrinking malformed encodings, and constant-time single-use ticket recovery.

#![allow(clippy::expect_used)]

use std::cell::Cell;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use proptest::prelude::{BoxedStrategy, Strategy};
use proptest::prop_oneof;
use proptest::strategy::ValueTree;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdFormDescriptor, arb_malformed_deployment_id,
};
use protocol_products::merkle_commitment::{
    MerkleOutboardProduct, MerkleRootProduct, MerkleVerifiedSliceProduct,
    arb_malformed_merkle_outboard_product, arb_malformed_merkle_root_product,
    arb_malformed_merkle_verified_slice_product,
};

use crate::declaration::{CasCommitProvenanceKind, CasOperationKind, CasRootFormDescriptor};
use crate::port::{
    CasCallPayload, CasCommitArtifactInput, CasCommitProvenanceInput, CasInput,
    CasInvocationEnvelope, CasOperationInput, CasServeHitInput,
};

use super::call_cas;
use super::interface::{
    CasCallParams, CasConsumerContractCheck, CasConsumerContractDeps, CasConsumerContractError,
    CasConsumerContractFn, CasConsumerContractParams, CasConsumerContractPayload,
    CasConsumerContractReturn, CasConsumerContractSuccessReturn, CasConsumerRegressionExpectation,
    CasVerifiedTarballFixture, InternalConsumerUnitReturn,
};
use super::mock_consumer_bounds::run_bounds_and_mismatched_stream_probe;
use super::mock_consumer_probes::{
    assert_pre_effect_value_refusal, build_consumer_base_plan, default_consumer_pin_slot,
    default_consumer_provenance, first_consumer_scope, increment_consumer_cases, next_consumer_key,
    public_probe_ticket, run_accepted_forms_probe, run_unaccepted_descriptors_probe,
};
use super::mock_fixtures::{block_on_future, mint_contract_ticket};

#[derive(Clone, Debug)]
enum MalformedConsumerSample {
    ServeRoot(MerkleRootProduct),
    CommitRoot(MerkleRootProduct),
    CommitOutboard(MerkleOutboardProduct),
    CommitSlice(MerkleVerifiedSliceProduct),
    CommitDeployment(DeploymentId),
}

fn build_malformed_strategy(
    root_form: CasRootFormDescriptor,
    deployment_form: Option<DeploymentIdFormDescriptor>,
) -> BoxedStrategy<MalformedConsumerSample> {
    let serve_root = arb_malformed_merkle_root_product(root_form.into_merkle_root_form())
        .prop_map(MalformedConsumerSample::ServeRoot);
    let commit_root = arb_malformed_merkle_root_product(root_form.into_merkle_root_form())
        .prop_map(MalformedConsumerSample::CommitRoot);
    let commit_outboard =
        arb_malformed_merkle_outboard_product(root_form.into_merkle_outboard_form())
            .prop_map(MalformedConsumerSample::CommitOutboard);
    let commit_slice =
        arb_malformed_merkle_verified_slice_product(root_form.into_merkle_verified_slice_form())
            .prop_map(MalformedConsumerSample::CommitSlice);
    match deployment_form {
        Some(dep_form) => {
            let commit_dep = arb_malformed_deployment_id(dep_form)
                .prop_map(MalformedConsumerSample::CommitDeployment);
            prop_oneof![
                serve_root,
                commit_root,
                commit_outboard,
                commit_slice,
                commit_dep,
            ]
            .boxed()
        }
        None => prop_oneof![serve_root, commit_root, commit_outboard, commit_slice].boxed(),
    }
}

/// Reusable four-slot consumer-contract test runner exercising `call_cas` across regressions, descriptor matrices, declared bounds, mismatched streams, and shrinking malformed product encodings (`PR-04`, `PR-05`, `PR-06`).
pub fn run_cas_consumer_contract(
    deps: &CasConsumerContractDeps<'_>,
    params: CasConsumerContractParams,
    payload: CasConsumerContractPayload,
) -> CasConsumerContractReturn {
    let Some(member) = deps.call_deps.members.get(&params.identifier) else {
        return Err(CasConsumerContractError::UnregisteredTargetMember {
            identifier: params.identifier,
        });
    };
    if params.seeded_cases == 0 {
        return Err(CasConsumerContractError::ZeroSeededCaseCount);
    }
    if payload.verified_tarball_fixtures.is_empty() {
        return Err(CasConsumerContractError::EmptyVerifiedTarballFixtures);
    }
    for root_form in member.declaration.accepted_root_forms() {
        let codec_kind = root_form.codec_kind();
        if !payload
            .verified_tarball_fixtures
            .iter()
            .any(|fixture| fixture.codec_kind == codec_kind)
        {
            return Err(CasConsumerContractError::MissingAcceptedCodecFixture { codec_kind });
        }
    }

    let mut cases_verified = 0_u64;
    let key_counter = Cell::new(0_u64);

    // Phase A: Replay persisted consumer regression cases
    for regression in &payload.regression_cases {
        match regression.expectation {
            CasConsumerRegressionExpectation::AcceptedSuccess => {
                let ticket = mint_contract_ticket(&regression.ticket_sample);
                let output = block_on_future(call_cas(
                    deps.call_deps,
                    CasCallParams {
                        identifier: params.identifier,
                        plan_params: regression.plan_params,
                    },
                    CasCallPayload {
                        idempotency_key: regression.idempotency_key,
                        recovery_fencing_token: None,
                        envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                            operation_input: regression.operation_input.clone(),
                            single_use_ticket: ticket,
                        })),
                    },
                ))
                .map_err(|err| CasConsumerContractError::CheckViolation {
                    check: CasConsumerContractCheck::AcceptedFormSucceeds,
                    operation: regression.plan_params.operation,
                    detail: format!("consumer regression expected AcceptedSuccess, got Err: {err}"),
                })?;
                output.validate_receipt().map_err(|err| {
                    CasConsumerContractError::CheckViolation {
                        check: CasConsumerContractCheck::AcceptedFormSucceeds,
                        operation: regression.plan_params.operation,
                        detail: format!("consumer regression output failed receipt check: {err}"),
                    }
                })?;
            }
            CasConsumerRegressionExpectation::PreEffectValueRefusal => {
                assert_pre_effect_value_refusal(
                    deps,
                    params,
                    regression.plan_params,
                    regression.operation_input.clone(),
                    &regression.ticket_sample,
                    regression.idempotency_key,
                    CasConsumerContractCheck::UnacceptedDescriptorRefused,
                )?;
            }
        }
        increment_consumer_cases(&mut cases_verified, 1)?;
    }

    let primary_root_form = *member
        .declaration
        .accepted_root_forms()
        .iter()
        .next()
        .expect("accepted_root_forms is non-empty");
    let primary_fixture: &CasVerifiedTarballFixture = payload
        .verified_tarball_fixtures
        .iter()
        .find(|f| {
            f.codec_kind == primary_root_form.codec_kind()
                && f.tarball_byte_length <= member.declaration.max_tarball_byte_length().get()
        })
        .unwrap_or(&payload.verified_tarball_fixtures[0]);

    // Phase B: Accepted form combinations
    let accepted_count = run_accepted_forms_probe(
        deps,
        params,
        member,
        &payload.verified_tarball_fixtures,
        &key_counter,
    )?;
    increment_consumer_cases(&mut cases_verified, accepted_count)?;

    // Phase C: Unaccepted closed descriptors, policies, scopes, and secret tickets
    let unaccepted_count =
        run_unaccepted_descriptors_probe(deps, params, member, primary_fixture, &key_counter)?;
    increment_consumer_cases(&mut cases_verified, unaccepted_count)?;

    // Phase D & E: Exact bounds, just-outside bounds, and mismatched-stream non-serveability
    let bounds_count = run_bounds_and_mismatched_stream_probe(
        deps,
        params,
        member,
        &payload.verified_tarball_fixtures,
        primary_fixture,
        &key_counter,
    )?;
    increment_consumer_cases(&mut cases_verified, bounds_count)?;

    // Phase F: Shrinking malformed product encodings under accepted descriptors
    let decl = &member.declaration;
    let commit_plan = build_consumer_base_plan(decl, CasOperationKind::CommitArtifact);
    let serve_plan = build_consumer_base_plan(decl, CasOperationKind::ServeHit);
    let commit_scope = first_consumer_scope(decl, CasOperationKind::CommitArtifact);
    let pub_ticket = public_probe_ticket(decl, 0x66);
    let deployment_form = if decl
        .accepted_commit_provenance_kinds()
        .contains(&CasCommitProvenanceKind::AuthorizedCiphertextDecryption)
    {
        decl.accepted_deployment_id_forms().iter().next().copied()
    } else {
        None
    };

    for root_form in decl.accepted_root_forms() {
        let Some(fixture) = payload
            .verified_tarball_fixtures
            .iter()
            .find(|f| f.codec_kind == root_form.codec_kind())
        else {
            continue;
        };
        let strategy = build_malformed_strategy(*root_form, deployment_form);
        let check_malformed = |sample: &MalformedConsumerSample| -> InternalConsumerUnitReturn {
            match sample {
                MalformedConsumerSample::ServeRoot(bad_root) => assert_pre_effect_value_refusal(
                    deps,
                    params,
                    serve_plan,
                    CasOperationInput::ServeHit(CasServeHitInput {
                        target_root: bad_root.clone(),
                    }),
                    &super::interface::CasContractTicketSample::Absent,
                    next_consumer_key(&key_counter, IdempotencyScopeKind::StageExecution, 0x51),
                    CasConsumerContractCheck::MalformedEncodingValueRefusal,
                ),
                MalformedConsumerSample::CommitRoot(bad_root) => assert_pre_effect_value_refusal(
                    deps,
                    params,
                    commit_plan,
                    CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                        target_root: bad_root.clone(),
                        tarball_outboard: fixture.tarball_outboard.clone(),
                        tarball_slices: fixture.tarball_slices.clone(),
                        commit_provenance: default_consumer_provenance(decl),
                        pin_slot: default_consumer_pin_slot(decl, 0x52),
                    }),
                    &pub_ticket,
                    next_consumer_key(&key_counter, commit_scope, 0x52),
                    CasConsumerContractCheck::MalformedEncodingValueRefusal,
                ),
                MalformedConsumerSample::CommitOutboard(bad_outboard) => {
                    assert_pre_effect_value_refusal(
                        deps,
                        params,
                        commit_plan,
                        CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                            target_root: fixture.target_root.clone(),
                            tarball_outboard: bad_outboard.clone(),
                            tarball_slices: fixture.tarball_slices.clone(),
                            commit_provenance: default_consumer_provenance(decl),
                            pin_slot: default_consumer_pin_slot(decl, 0x53),
                        }),
                        &pub_ticket,
                        next_consumer_key(&key_counter, commit_scope, 0x53),
                        CasConsumerContractCheck::MalformedEncodingValueRefusal,
                    )
                }
                MalformedConsumerSample::CommitSlice(bad_slice) => assert_pre_effect_value_refusal(
                    deps,
                    params,
                    commit_plan,
                    CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                        target_root: fixture.target_root.clone(),
                        tarball_outboard: fixture.tarball_outboard.clone(),
                        tarball_slices: vec![bad_slice.clone()],
                        commit_provenance: default_consumer_provenance(decl),
                        pin_slot: default_consumer_pin_slot(decl, 0x54),
                    }),
                    &pub_ticket,
                    next_consumer_key(&key_counter, commit_scope, 0x54),
                    CasConsumerContractCheck::MalformedEncodingValueRefusal,
                ),
                MalformedConsumerSample::CommitDeployment(bad_deployment) => {
                    assert_pre_effect_value_refusal(
                        deps,
                        params,
                        commit_plan,
                        CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                            target_root: fixture.target_root.clone(),
                            tarball_outboard: fixture.tarball_outboard.clone(),
                            tarball_slices: fixture.tarball_slices.clone(),
                            commit_provenance:
                                CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
                                    deployment_id: bad_deployment.clone(),
                                    reauthorizable_after_eviction: true,
                                },
                            pin_slot: default_consumer_pin_slot(decl, 0x55),
                        }),
                        &pub_ticket,
                        next_consumer_key(&key_counter, commit_scope, 0x55),
                        CasConsumerContractCheck::MalformedEncodingValueRefusal,
                    )
                }
            }
        };

        let mut minimal_runner = TestRunner::new_with_rng(
            Config {
                failure_persistence: None,
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
        );
        let mut minimal_root_tree =
            arb_malformed_merkle_root_product(root_form.into_merkle_root_form())
                .new_tree(&mut minimal_runner)
                .map_err(|reason| CasConsumerContractError::ProptestRunner {
                    reason: reason.to_string(),
                })?;
        while minimal_root_tree.simplify() {}
        check_malformed(&MalformedConsumerSample::ServeRoot(
            minimal_root_tree.current(),
        ))?;
        increment_consumer_cases(&mut cases_verified, 1)?;

        let config = Config {
            cases: params.seeded_cases,
            failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
                "proptest-regressions",
            ))),
            source_file: Some(file!()),
            ..Config::default()
        };
        let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
        let mut runner = TestRunner::new_with_rng(config, rng);
        match runner.run(&strategy, |sample| {
            check_malformed(&sample).map_err(|err| TestCaseError::fail(err.to_string()))
        }) {
            Ok(()) => {
                increment_consumer_cases(&mut cases_verified, u64::from(params.seeded_cases))?;
            }
            Err(TestError::Fail(reason, shrunk)) => {
                check_malformed(&shrunk)?;
                return Err(CasConsumerContractError::ProptestRunner {
                    reason: reason.to_string(),
                });
            }
            Err(TestError::Abort(reason)) => {
                return Err(CasConsumerContractError::ProptestRunner {
                    reason: reason.to_string(),
                });
            }
        }
    }

    Ok(CasConsumerContractSuccessReturn { cases_verified })
}

const _: CasConsumerContractFn = run_cas_consumer_contract;
