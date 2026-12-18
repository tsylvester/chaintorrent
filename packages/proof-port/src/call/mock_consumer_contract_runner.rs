//! Reusable four-slot [`run_delivery_proof_consumer_contract`] entrypoint for [`super`].

#![allow(clippy::expect_used)]

use proptest::prelude::{Just, Strategy, any, prop_oneof};
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};

use crate::declaration::{
    DeliveryProofInputSlot, DeliveryProofOperationKind, DeliveryProofStagePlanParams,
};
use crate::port::DeliveryProofInvocationEnvelope;

use super::interface::{
    BuildValidEnvelopeParams, BuildValidEnvelopePayload, DeliveryProofCallCase,
    DeliveryProofCallParams, DeliveryProofCallPayload, DeliveryProofConsumerContractCheck,
    DeliveryProofConsumerContractDeps, DeliveryProofConsumerContractError,
    DeliveryProofConsumerContractParams, DeliveryProofConsumerContractPayload,
    DeliveryProofConsumerContractReturn, DeliveryProofConsumerContractSuccessReturn,
    DeliveryProofContractRegressionCase,
};
use super::mock_consumer_bounds::{replay_consumer_regression, verify_wrapper_bounds_for_stage};
use super::mock_consumer_contract::{
    NegativeOutcomeKind, infer_corrupted_slot, verify_accepted_sample, verify_negative_call_case,
    verify_unaccepted_variants_for_stage,
};
use super::mock_producer_contract::chacha_seed_bytes;
use super::mock_proptest::{
    arb_malformed_delivery_proof_call_case_for_member, execution_context_from_seed,
};
use super::mock_sample_source::{
    admitted_stages_for_declaration, canonical_declaration_for_member,
};

/// Executes persisted regression replay, accepted-form multi-sample verification, closed unaccepted-descriptor refusals, exact wrapper byte-bound extremes, and shrinking malformed-encoding / cross-slot `ValueRefusal` with single-use recovery for `params.identifier`.
pub fn run_delivery_proof_consumer_contract(
    deps: &DeliveryProofConsumerContractDeps,
    params: DeliveryProofConsumerContractParams,
    payload: DeliveryProofConsumerContractPayload,
) -> DeliveryProofConsumerContractReturn {
    let Some(registered) = deps.call_deps.members.get(&params.identifier) else {
        return Err(
            DeliveryProofConsumerContractError::UnregisteredTargetMember {
                identifier: params.identifier,
            },
        );
    };
    if registered.declaration.identifier() != params.identifier {
        return Err(
            DeliveryProofConsumerContractError::UnregisteredTargetMember {
                identifier: params.identifier,
            },
        );
    }
    if params.cases_per_check == 0_u32 {
        return Err(DeliveryProofConsumerContractError::ZeroCasesPerCheck);
    }

    let mut replayed_regressions = 0_usize;
    for &regression in &payload.persisted_regressions {
        replay_consumer_regression(deps, regression)?;
        replayed_regressions = replayed_regressions.saturating_add(1_usize);
    }

    let canonical_decl = canonical_declaration_for_member(params.identifier);
    let admitted_stages = admitted_stages_for_declaration(&canonical_decl);
    let cases_count =
        usize::try_from(params.cases_per_check).expect("u32 cases_per_check fits in usize");

    let mut unaccepted_variants_refused = 0_usize;
    let mut boundary_cases_verified = 0_usize;

    for operation in DeliveryProofOperationKind::ALL {
        if let Some(&stage) = admitted_stages.iter().find(|s| s.operation == operation) {
            let profile = canonical_decl
                .resolve_slot_profile(stage)
                .expect("canonical admitted stage resolves cleanly");
            unaccepted_variants_refused = unaccepted_variants_refused
                .saturating_add(verify_unaccepted_variants_for_stage(deps, &profile)?);
            boundary_cases_verified = boundary_cases_verified
                .saturating_add(verify_wrapper_bounds_for_stage(deps, &profile)?);
        }
    }

    if let Some(&first_stage) = admitted_stages.first() {
        let first_params = BuildValidEnvelopeParams {
            identifier: params.identifier,
            plan_params: first_stage,
        };
        let seed_zero = BuildValidEnvelopePayload { sample_seed: 0_u64 };
        for verifier_form in VerifierForm::ALL {
            if canonical_decl.admits_verifier_form(verifier_form) {
                continue;
            }
            let unaccepted_stage = DeliveryProofStagePlanParams {
                verifier_form,
                ..first_stage
            };
            let env = deps
                .sample_source
                .build_valid_envelope(first_params, seed_zero);
            let reg = DeliveryProofContractRegressionCase {
                identifier: params.identifier,
                plan_params: unaccepted_stage,
                sample_seed: 0_u64,
                corrupted_slot: Some(DeliveryProofInputSlot::DeliveryStatement),
            };
            let case = DeliveryProofCallCase {
                params: DeliveryProofCallParams {
                    identifier: params.identifier,
                    plan_params: unaccepted_stage,
                },
                payload: DeliveryProofCallPayload {
                    context: execution_context_from_seed(0_u64, true),
                    envelope: env,
                },
            };
            verify_negative_call_case(
                deps,
                DeliveryProofConsumerContractCheck::UnacceptedDescriptorVariantsRefused,
                reg,
                NegativeOutcomeKind::UnacceptedDescriptor(
                    DeliveryProofInputSlot::DeliveryStatement,
                ),
                case,
            )?;
            unaccepted_variants_refused = unaccepted_variants_refused.saturating_add(1_usize);
        }

        for credential_form in CredentialForm::ALL {
            if canonical_decl.admits_credential_form(credential_form) {
                continue;
            }
            let unaccepted_stage = DeliveryProofStagePlanParams {
                credential_form,
                ..first_stage
            };
            let env = deps
                .sample_source
                .build_valid_envelope(first_params, seed_zero);
            let reg = DeliveryProofContractRegressionCase {
                identifier: params.identifier,
                plan_params: unaccepted_stage,
                sample_seed: 0_u64,
                corrupted_slot: Some(DeliveryProofInputSlot::ParameterSet),
            };
            let case = DeliveryProofCallCase {
                params: DeliveryProofCallParams {
                    identifier: params.identifier,
                    plan_params: unaccepted_stage,
                },
                payload: DeliveryProofCallPayload {
                    context: execution_context_from_seed(0_u64, true),
                    envelope: env,
                },
            };
            verify_negative_call_case(
                deps,
                DeliveryProofConsumerContractCheck::UnacceptedDescriptorVariantsRefused,
                reg,
                NegativeOutcomeKind::UnacceptedDescriptor(DeliveryProofInputSlot::ParameterSet),
                case,
            )?;
            unaccepted_variants_refused = unaccepted_variants_refused.saturating_add(1_usize);
        }

        for chain_forms in SuiteChainFormsIdentifier::ALL {
            if canonical_decl.admits_chain_forms(chain_forms) {
                continue;
            }
            let unaccepted_stage = DeliveryProofStagePlanParams {
                chain_forms,
                ..first_stage
            };
            let base_env = deps
                .sample_source
                .build_valid_envelope(first_params, seed_zero);
            let env = match base_env {
                DeliveryProofInvocationEnvelope::ProveMint(mut i) => {
                    i.addressing_forms.principal_form = chain_forms.principal_form();
                    i.addressing_forms.entitlement_form = chain_forms.entitlement_form();
                    DeliveryProofInvocationEnvelope::ProveMint(i)
                }
                DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                    i.addressing_forms.principal_form = chain_forms.principal_form();
                    i.addressing_forms.entitlement_form = chain_forms.entitlement_form();
                    DeliveryProofInvocationEnvelope::ProveTransfer(i)
                }
                DeliveryProofInvocationEnvelope::Verify(mut i) => {
                    i.addressing_forms.principal_form = chain_forms.principal_form();
                    i.addressing_forms.entitlement_form = chain_forms.entitlement_form();
                    DeliveryProofInvocationEnvelope::Verify(i)
                }
            };
            let reg = DeliveryProofContractRegressionCase {
                identifier: params.identifier,
                plan_params: unaccepted_stage,
                sample_seed: 0_u64,
                corrupted_slot: Some(DeliveryProofInputSlot::DeliveryStatement),
            };
            let case = DeliveryProofCallCase {
                params: DeliveryProofCallParams {
                    identifier: params.identifier,
                    plan_params: unaccepted_stage,
                },
                payload: DeliveryProofCallPayload {
                    context: execution_context_from_seed(0_u64, true),
                    envelope: env,
                },
            };
            verify_negative_call_case(
                deps,
                DeliveryProofConsumerContractCheck::UnacceptedDescriptorVariantsRefused,
                reg,
                NegativeOutcomeKind::UnacceptedDescriptor(
                    DeliveryProofInputSlot::DeliveryStatement,
                ),
                case,
            )?;
            unaccepted_variants_refused = unaccepted_variants_refused.saturating_add(1_usize);
        }

        for purpose in DeliveryPurpose::ALL {
            if first_stage
                .operation
                .admits_purpose(purpose, first_stage.credential_form.identity_scope())
            {
                continue;
            }
            let unaccepted_stage = DeliveryProofStagePlanParams {
                purpose,
                ..first_stage
            };
            let env = deps
                .sample_source
                .build_valid_envelope(first_params, seed_zero);
            let reg = DeliveryProofContractRegressionCase {
                identifier: params.identifier,
                plan_params: unaccepted_stage,
                sample_seed: 0_u64,
                corrupted_slot: Some(DeliveryProofInputSlot::DeliveryStatement),
            };
            let case = DeliveryProofCallCase {
                params: DeliveryProofCallParams {
                    identifier: params.identifier,
                    plan_params: unaccepted_stage,
                },
                payload: DeliveryProofCallPayload {
                    context: execution_context_from_seed(0_u64, true),
                    envelope: env,
                },
            };
            verify_negative_call_case(
                deps,
                DeliveryProofConsumerContractCheck::UnacceptedDescriptorVariantsRefused,
                reg,
                NegativeOutcomeKind::UnacceptedDescriptor(
                    DeliveryProofInputSlot::DeliveryStatement,
                ),
                case,
            )?;
            unaccepted_variants_refused = unaccepted_variants_refused.saturating_add(1_usize);
        }
    }

    let mut accepted_cases_verified = 0_usize;

    for (idx, &plan_params) in admitted_stages.iter().enumerate() {
        let stage_sample_params = BuildValidEnvelopeParams {
            identifier: params.identifier,
            plan_params,
        };
        let check = DeliveryProofConsumerContractCheck::AcceptedFormsSucceed;
        let config = Config {
            cases: params.cases_per_check,
            failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
                "proptest-regressions",
            ))),
            source_file: Some(file!()),
            ..Config::default()
        };
        let salt = u64::try_from(idx).expect("stage index fits in u64");
        let rng = TestRng::from_seed(
            RngAlgorithm::ChaCha,
            &chacha_seed_bytes(params.deterministic_seed, salt),
        );
        let mut runner = TestRunner::new_with_rng(config, rng);
        let seed_strategy = prop_oneof![Just(0_u64), Just(1_u64), any::<u64>()].boxed();
        let run_result = runner.run(&seed_strategy, |sample_seed| {
            let candidate = DeliveryProofContractRegressionCase {
                identifier: params.identifier,
                plan_params,
                sample_seed,
                corrupted_slot: None,
            };
            let env = deps.sample_source.build_valid_envelope(
                stage_sample_params,
                BuildValidEnvelopePayload { sample_seed },
            );
            verify_accepted_sample(deps, check, candidate, env)
                .map_err(|err| TestCaseError::fail(err.to_string()))
        });
        match run_result {
            Ok(()) => {
                accepted_cases_verified = accepted_cases_verified.saturating_add(cases_count);
            }
            Err(TestError::Fail(_reason, shrunk_seed)) => {
                let shrunk = DeliveryProofContractRegressionCase {
                    identifier: params.identifier,
                    plan_params,
                    sample_seed: shrunk_seed,
                    corrupted_slot: None,
                };
                let env = deps.sample_source.build_valid_envelope(
                    stage_sample_params,
                    BuildValidEnvelopePayload {
                        sample_seed: shrunk_seed,
                    },
                );
                verify_accepted_sample(deps, check, shrunk, env)?;
            }
            Err(TestError::Abort(_reason)) => {
                return Err(DeliveryProofConsumerContractError::ZeroCasesPerCheck);
            }
        }
    }

    let malformed_check =
        DeliveryProofConsumerContractCheck::MalformedEncodingAndCrossSlotValueRefusal;
    let malformed_config = Config {
        cases: params.cases_per_check,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        source_file: Some(file!()),
        ..Config::default()
    };
    let malformed_rng = TestRng::from_seed(
        RngAlgorithm::ChaCha,
        &chacha_seed_bytes(params.deterministic_seed, 0xDEAD_BEEF_u64),
    );
    let mut malformed_runner = TestRunner::new_with_rng(malformed_config, malformed_rng);
    let malformed_strategy = arb_malformed_delivery_proof_call_case_for_member(params.identifier);
    let malformed_result = malformed_runner.run(&malformed_strategy, |malformed_case| {
        let slot = infer_corrupted_slot(&canonical_decl, &malformed_case);
        let reg = DeliveryProofContractRegressionCase {
            identifier: params.identifier,
            plan_params: malformed_case.params.plan_params,
            sample_seed: 0_u64,
            corrupted_slot: Some(slot),
        };
        verify_negative_call_case(
            deps,
            malformed_check,
            reg,
            NegativeOutcomeKind::MalformedOrMismatched(slot),
            malformed_case,
        )
        .map_err(|err| TestCaseError::fail(err.to_string()))
    });
    match malformed_result {
        Ok(()) => {}
        Err(TestError::Fail(_reason, shrunk_case)) => {
            let slot = infer_corrupted_slot(&canonical_decl, &shrunk_case);
            let reg = DeliveryProofContractRegressionCase {
                identifier: params.identifier,
                plan_params: shrunk_case.params.plan_params,
                sample_seed: 0_u64,
                corrupted_slot: Some(slot),
            };
            verify_negative_call_case(
                deps,
                malformed_check,
                reg,
                NegativeOutcomeKind::MalformedOrMismatched(slot),
                shrunk_case,
            )?;
        }
        Err(TestError::Abort(_reason)) => {
            return Err(DeliveryProofConsumerContractError::ZeroCasesPerCheck);
        }
    }

    Ok(DeliveryProofConsumerContractSuccessReturn {
        identifier: params.identifier,
        replayed_regressions,
        accepted_cases_verified,
        unaccepted_variants_refused,
        boundary_cases_verified,
        malformed_cases_refused: cases_count,
    })
}
