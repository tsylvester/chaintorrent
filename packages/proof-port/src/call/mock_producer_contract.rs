//! Reusable four-slot producer contract test runner [`run_delivery_proof_producer_contract`] replaying persisted regression fixtures ahead of seeded valid samples across every admitted stage combination.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use proptest::prelude::{Just, Strategy, any, prop_oneof};
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};
use protocol_products::delivery_statements::{
    DeliveryProofReceiptParams, DeliveryStatementProduct, DeliveryStatementReceiptParams,
};

use crate::declaration::{
    DeliveryProofMemberDeclaration, DeliveryProofOperationKind, DeliveryProofStagePlanParams,
};
use crate::port::{
    DeliveryProofInvocationEnvelope, DeliveryProofOperationOutput, VerifiedDeliveryBinding,
};

use super::call_delivery_proof;
use super::interface::{
    BuildValidEnvelopeParams, BuildValidEnvelopePayload, DeliveryProofCallParams,
    DeliveryProofCallPayload, DeliveryProofContractRegressionCase,
    DeliveryProofProducerContractCheck, DeliveryProofProducerContractDeps,
    DeliveryProofProducerContractError, DeliveryProofProducerContractParams,
    DeliveryProofProducerContractPayload, DeliveryProofProducerContractReturn,
    DeliveryProofProducerContractSuccessReturn, InternalProducerCheckUnitReturn,
};
use super::mock::block_on_future;
use super::mock_proptest::execution_context_from_seed;
use super::mock_sample_source::admitted_stages_for_declaration;

pub(super) fn chacha_seed_bytes(base_seed: u64, salt: u64) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let s0 = base_seed.wrapping_add(salt.wrapping_mul(0x9E37_79B9_7F4A_7C15_u64));
    let s1 = s0.rotate_left(17) ^ 0xBF58_476D_1CE4_E5B9_u64;
    let s2 = s1.rotate_left(29) ^ 0x94D0_49BB_1331_11EB_u64;
    let s3 = s2.rotate_left(43) ^ 0x517C_C1B7_2722_0A95_u64;
    out[0..8].copy_from_slice(&s0.to_le_bytes());
    out[8..16].copy_from_slice(&s1.to_le_bytes());
    out[16..24].copy_from_slice(&s2.to_le_bytes());
    out[24..32].copy_from_slice(&s3.to_le_bytes());
    out
}

fn clone_envelope_statement(
    envelope: &DeliveryProofInvocationEnvelope,
) -> DeliveryStatementProduct {
    match envelope {
        DeliveryProofInvocationEnvelope::ProveMint(i) => i.statement.clone(),
        DeliveryProofInvocationEnvelope::ProveTransfer(i) => i.statement.clone(),
        DeliveryProofInvocationEnvelope::Verify(i) => i.statement.clone(),
    }
}

fn verify_producer_case(
    deps: &DeliveryProofProducerContractDeps,
    declaration: &DeliveryProofMemberDeclaration,
    check: DeliveryProofProducerContractCheck,
    regression: DeliveryProofContractRegressionCase,
) -> InternalProducerCheckUnitReturn {
    if regression.identifier != declaration.identifier() || regression.corrupted_slot.is_some() {
        return Err(
            DeliveryProofProducerContractError::EmittedOutputFormViolation {
                check,
                minimized_regression: Box::new(regression),
            },
        );
    }
    let Ok(expected_profile) = declaration.resolve_slot_profile(regression.plan_params) else {
        return Err(
            DeliveryProofProducerContractError::EmittedOutputFormViolation {
                check,
                minimized_regression: Box::new(regression),
            },
        );
    };
    let envelope = deps.sample_source.build_valid_envelope(
        BuildValidEnvelopeParams {
            identifier: regression.identifier,
            plan_params: regression.plan_params,
        },
        BuildValidEnvelopePayload {
            sample_seed: regression.sample_seed,
        },
    );
    let expected_statement = clone_envelope_statement(&envelope);
    let call_outcome = block_on_future(call_delivery_proof(
        &deps.call_deps,
        DeliveryProofCallParams {
            identifier: regression.identifier,
            plan_params: regression.plan_params,
        },
        DeliveryProofCallPayload {
            context: execution_context_from_seed(regression.sample_seed, true),
            envelope,
        },
    ));
    let output = match call_outcome {
        Ok(value) => value,
        Err(err) => {
            return Err(DeliveryProofProducerContractError::ProducerCallRefused {
                check,
                minimized_regression: Box::new(regression),
                disposition: err.disposition(),
            });
        }
    };
    if !output.matches_output_form(expected_profile.output_form) {
        return Err(
            DeliveryProofProducerContractError::EmittedOutputFormViolation {
                check,
                minimized_regression: Box::new(regression),
            },
        );
    }
    match output {
        DeliveryProofOperationOutput::MintProof(mint_out) => {
            if regression.plan_params.operation != DeliveryProofOperationKind::ProveMint
                || mint_out.witness_commit_receipt.commit_mode
                    != SingleUseCommitMode::OutputEmission
                || mint_out.wrap_coins_commit_receipt.commit_mode
                    != SingleUseCommitMode::OutputEmission
            {
                return Err(
                    DeliveryProofProducerContractError::EmittedOutputFormViolation {
                        check,
                        minimized_regression: Box::new(regression),
                    },
                );
            }
            mint_out
                .proof
                .decode_receipt(DeliveryProofReceiptParams {
                    accepted_form: expected_profile.output_form.proof_form(),
                    expected_statement: Some(&expected_statement),
                })
                .map_err(
                    |source| DeliveryProofProducerContractError::DeliveryStatements {
                        check,
                        minimized_regression: Box::new(regression),
                        source,
                    },
                )?;
        }
        DeliveryProofOperationOutput::TransferProof(transfer_out) => {
            let expected_author_key = expected_profile
                .author_secret_key_slot
                .map(|slot| slot.secret_key_form);
            if regression.plan_params.operation != DeliveryProofOperationKind::ProveTransfer
                || transfer_out.witness_commit_receipt.commit_mode
                    != SingleUseCommitMode::OutputEmission
                || transfer_out.wrap_coins_commit_receipt.commit_mode
                    != SingleUseCommitMode::OutputEmission
                || transfer_out.used_author_envelope_secret_key != expected_author_key
            {
                return Err(
                    DeliveryProofProducerContractError::EmittedOutputFormViolation {
                        check,
                        minimized_regression: Box::new(regression),
                    },
                );
            }
            transfer_out
                .proof
                .decode_receipt(DeliveryProofReceiptParams {
                    accepted_form: expected_profile.output_form.proof_form(),
                    expected_statement: Some(&expected_statement),
                })
                .map_err(
                    |source| DeliveryProofProducerContractError::DeliveryStatements {
                        check,
                        minimized_regression: Box::new(regression),
                        source,
                    },
                )?;
        }
        DeliveryProofOperationOutput::VerifiedDelivery(verify_out) => {
            if regression.plan_params.operation != DeliveryProofOperationKind::Verify {
                return Err(
                    DeliveryProofProducerContractError::EmittedOutputFormViolation {
                        check,
                        minimized_regression: Box::new(regression),
                    },
                );
            }
            let stmt_view = expected_statement
                .decode_receipt(DeliveryStatementReceiptParams {
                    accepted_form: expected_profile.statement_form,
                })
                .map_err(
                    |source| DeliveryProofProducerContractError::DeliveryStatements {
                        check,
                        minimized_regression: Box::new(regression),
                        source,
                    },
                )?;
            let expected_binding = VerifiedDeliveryBinding::from_statement_view(stmt_view);
            if *verify_out.binding != expected_binding {
                return Err(
                    DeliveryProofProducerContractError::VerifiedBindingMismatch {
                        check,
                        minimized_regression: Box::new(regression),
                    },
                );
            }
        }
    }
    Ok(())
}

fn check_for_stage(
    plan_params: DeliveryProofStagePlanParams,
) -> DeliveryProofProducerContractCheck {
    match plan_params.operation {
        DeliveryProofOperationKind::ProveMint => {
            DeliveryProofProducerContractCheck::ProveMintEmittedFormAndReceipt
        }
        DeliveryProofOperationKind::ProveTransfer => {
            DeliveryProofProducerContractCheck::ProveTransferEmittedFormAndReceipt
        }
        DeliveryProofOperationKind::Verify => {
            DeliveryProofProducerContractCheck::VerifyEmittedBinding
        }
    }
}

/// Executes persisted regression replay and multi-sample seeded `proptest` output-form, single-use `OutputEmission` receipt, relational proof-decode, and verified-binding checks across every admitted stage of `params.identifier`.
pub fn run_delivery_proof_producer_contract(
    deps: &DeliveryProofProducerContractDeps,
    params: DeliveryProofProducerContractParams,
    payload: DeliveryProofProducerContractPayload,
) -> DeliveryProofProducerContractReturn {
    let Some(registered) = deps.call_deps.members.get(&params.identifier) else {
        return Err(
            DeliveryProofProducerContractError::UnregisteredTargetMember {
                identifier: params.identifier,
            },
        );
    };
    if registered.declaration.identifier() != params.identifier {
        return Err(
            DeliveryProofProducerContractError::UnregisteredTargetMember {
                identifier: params.identifier,
            },
        );
    }
    if params.cases_per_admitted_stage == 0_u32 {
        return Err(DeliveryProofProducerContractError::ZeroCasesPerAdmittedStage);
    }

    let mut replayed_regressions = 0_usize;
    for &regression in &payload.persisted_regressions {
        verify_producer_case(
            deps,
            &registered.declaration,
            DeliveryProofProducerContractCheck::PersistedRegressionReplay,
            regression,
        )?;
        replayed_regressions = replayed_regressions.saturating_add(1_usize);
    }

    let admitted_stages = admitted_stages_for_declaration(&registered.declaration);
    let cases_per_stage = usize::try_from(params.cases_per_admitted_stage)
        .expect("u32 cases_per_admitted_stage fits in usize");
    let mut verified_stages = 0_usize;
    let mut verified_outputs = 0_usize;

    for (stage_index, plan_params) in admitted_stages.into_iter().enumerate() {
        let check = check_for_stage(plan_params);
        let config = Config {
            cases: params.cases_per_admitted_stage,
            failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
                "proptest-regressions",
            ))),
            source_file: Some(file!()),
            ..Config::default()
        };
        let salt = u64::try_from(stage_index).expect("stage index fits in u64");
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
            verify_producer_case(deps, &registered.declaration, check, candidate)
                .map_err(|err| TestCaseError::fail(err.to_string()))
        });
        match run_result {
            Ok(()) => {
                verified_stages = verified_stages.saturating_add(1_usize);
                verified_outputs = verified_outputs.saturating_add(cases_per_stage);
            }
            Err(TestError::Fail(_reason, shrunk_seed)) => {
                let shrunk = DeliveryProofContractRegressionCase {
                    identifier: params.identifier,
                    plan_params,
                    sample_seed: shrunk_seed,
                    corrupted_slot: None,
                };
                verify_producer_case(deps, &registered.declaration, check, shrunk)?;
                return Err(
                    DeliveryProofProducerContractError::EmittedOutputFormViolation {
                        check,
                        minimized_regression: Box::new(shrunk),
                    },
                );
            }
            Err(TestError::Abort(_reason)) => {
                return Err(
                    DeliveryProofProducerContractError::EmittedOutputFormViolation {
                        check,
                        minimized_regression: Box::new(DeliveryProofContractRegressionCase {
                            identifier: params.identifier,
                            plan_params,
                            sample_seed: 0_u64,
                            corrupted_slot: None,
                        }),
                    },
                );
            }
        }
    }

    Ok(DeliveryProofProducerContractSuccessReturn {
        identifier: params.identifier,
        replayed_regressions,
        verified_stages,
        verified_outputs,
    })
}
