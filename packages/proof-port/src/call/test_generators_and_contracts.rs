//! Unit and in-package contract tests for `arb_valid_*` and `arb_malformed_*` `proptest` call-case generators, `run_delivery_proof_producer_contract`, and `run_delivery_proof_consumer_contract` across all seven `DeliveryProofIdentifier` members and violation arms.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};
use protocol_products::credential_forms::CredentialSecretKeyedDigestParams;
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofView,
    DeliveryPurpose, DeliveryStatementReceiptParams, DeliveryStatementsError,
    Lnp22VeProofViewOverrides, VerifierForm, build_delivery_proof_product,
    build_lnp22_ve_proof_view,
};

use crate::declaration::{
    DeliveryProofIdentifier, DeliveryProofInputSlot, DeliveryProofMemberDeclarationOverrides,
    DeliveryProofStagePlanParamsOverrides, build_delivery_proof_member_declaration,
    build_delivery_proof_stage_plan_params,
};
use crate::error::{DeliveryProofDisposition, DeliveryProofUnconsumedInputs};
use crate::port::{
    DeliveryProofInvocationEnvelope, IDeliveryProofPort, ProveMintOutputOverrides, ProveMintParams,
    ProveMintPayload, ProveMintPortFuture, ProveTransferOutputOverrides, ProveTransferParams,
    ProveTransferPayload, ProveTransferPortFuture, VerifiedDeliveryBinding,
    VerifyDeliveryOutputOverrides, VerifyDeliveryParams, VerifyDeliveryPayload,
    VerifyDeliveryPortFuture, build_prove_mint_output, build_prove_transfer_output,
    build_verify_delivery_output,
};

use super::mock::block_on_future;
use super::{
    DeliveryProofCallDepsOverrides, DeliveryProofContractRegressionCaseOverrides,
    DeliveryProofProducerContractCheck, DeliveryProofProducerContractDepsOverrides,
    DeliveryProofProducerContractError, DeliveryProofProducerContractFn,
    DeliveryProofProducerContractParamsOverrides, DeliveryProofProducerContractPayloadOverrides,
    DeliveryProofReferenceFaultMode, DeliveryProofReferencePortConstructorParamsOverrides,
    DeliveryProofRegisteredMemberOverrides, arb_malformed_delivery_proof_call_case,
    arb_malformed_delivery_proof_call_case_for_member, arb_valid_delivery_proof_call_case,
    arb_valid_delivery_proof_call_case_for_member, arb_valid_delivery_proof_call_case_for_stage,
    build_delivery_proof_call_deps, build_delivery_proof_contract_regression_case,
    build_delivery_proof_producer_contract_deps, build_delivery_proof_producer_contract_params,
    build_delivery_proof_producer_contract_payload, build_delivery_proof_reference_port,
    build_delivery_proof_registered_member, call_delivery_proof,
    mock_run_delivery_proof_producer_contract, run_delivery_proof_producer_contract,
};

/// Covers: CD-01@v3, CD-02@v3, CR-09@v3, BRANCH-PROPTEST-VALID-CALL-CASE-GENERATORS
/// Contract: arb_valid_delivery_proof_call_case_for_stage, arb_valid_delivery_proof_call_case_for_member, and arb_valid_delivery_proof_call_case emit cross-slot-coherent call cases admitted by call_delivery_proof across all seven DeliveryProofIdentifier members.
/// Arrange: canonical build_delivery_proof_call_deps registry and deterministic ChaCha TestRunners over stage, per-member, and all-member valid call-case strategies.
/// Act: run each strategy through call_delivery_proof(&deps, case.params, case.payload).
/// Assert: every generated stage, per-member, and cross-member valid call case resolves to Ok(_) with operation_kind matching case.params.plan_params.operation.
#[test]
fn proptest_valid_call_case_generators_succeed_across_all_seven_members() {
    // Arrange
    let deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides::default());
    let stage_plan =
        build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides::default());
    let stage_strategy = arb_valid_delivery_proof_call_case_for_stage(
        DeliveryProofIdentifier::Lnp22VeCat5,
        stage_plan,
    );
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 6,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x17_u8; 32]),
    );

    // Act
    let stage_res = runner.run(&stage_strategy, |case| {
        let expected_op = case.params.plan_params.operation;
        let out = block_on_future(call_delivery_proof(&deps, case.params, case.payload))
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        if out.operation_kind() != expected_op {
            return Err(TestCaseError::fail("mismatched output operation_kind"));
        }
        Ok(())
    });

    // Assert
    assert!(stage_res.is_ok());
    for member in DeliveryProofIdentifier::ALL {
        let member_strategy = arb_valid_delivery_proof_call_case_for_member(member);
        let mut member_runner = TestRunner::new_with_rng(
            Config {
                cases: 4,
                failure_persistence: None,
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &[member.wire_code(); 32]),
        );
        let res = member_runner.run(&member_strategy, |case| {
            let expected_op = case.params.plan_params.operation;
            let out = block_on_future(call_delivery_proof(&deps, case.params, case.payload))
                .map_err(|err| TestCaseError::fail(err.to_string()))?;
            if out.operation_kind() != expected_op {
                return Err(TestCaseError::fail("mismatched output operation_kind"));
            }
            Ok(())
        });
        assert!(res.is_ok());
    }
    let all_strategy = arb_valid_delivery_proof_call_case();
    let all_res = runner.run(&all_strategy, |case| {
        block_on_future(call_delivery_proof(&deps, case.params, case.payload))
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    assert!(all_res.is_ok());
} // proptest_valid_call_case_generators_succeed_across_all_seven_members

/// Covers: CR-09@v3, BRANCH-PROPTEST-MALFORMED-CALL-CASE-GENERATORS
/// Contract: arb_malformed_delivery_proof_call_case_for_member and arb_malformed_delivery_proof_call_case emit shrinking invalid cases that fail with DeliveryProofDisposition::ValueRefusal and preserve all unconsumed single-use witness and wrap_coins wrappers intact by move.
/// Arrange: canonical build_delivery_proof_call_deps registry and deterministic ChaCha TestRunners over per-member and all-member malformed call-case strategies.
/// Act: compute pre-call KMAC256 keyed digests over single-use slots, invoke call_delivery_proof, and inspect disposition and recovered single-use wrappers.
/// Assert: every generated malformed case fails with ValueRefusal and recovers identical witness and wrap_coins single-use wrappers on prove stages and empty unconsumed inputs on Verify.
#[test]
fn proptest_malformed_call_case_generators_refuse_with_value_refusal_and_recovery() {
    // Arrange
    let deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides::default());
    let key = b"malformed-generator-recovery-key";

    // Act
    let mut member_results = Vec::with_capacity(DeliveryProofIdentifier::ALL.len());
    for member in DeliveryProofIdentifier::ALL {
        let strategy = arb_malformed_delivery_proof_call_case_for_member(member);
        let mut runner = TestRunner::new_with_rng(
            Config {
                cases: 6,
                failure_persistence: None,
                ..Config::default()
            },
            TestRng::from_seed(
                RngAlgorithm::ChaCha,
                &[member.wire_code().wrapping_add(0x40); 32],
            ),
        );
        let res = runner.run(&strategy, |case| {
            let expected_desc = case.payload.unconsumed_input_descriptors();
            let (pre_witness_digest, pre_wrap_digest) = match &case.payload.envelope {
                DeliveryProofInvocationEnvelope::ProveMint(i) => (
                    Some(
                        i.witness
                            .keyed_digest(CredentialSecretKeyedDigestParams {
                                digest_key: key,
                                context: b"w",
                            })
                            .expect("witness digest succeeds"),
                    ),
                    Some(
                        i.wrap_coins
                            .keyed_digest(CredentialSecretKeyedDigestParams {
                                digest_key: key,
                                context: b"wc",
                            })
                            .expect("wrap_coins digest succeeds"),
                    ),
                ),
                DeliveryProofInvocationEnvelope::ProveTransfer(i) => (
                    Some(
                        i.witness
                            .keyed_digest(CredentialSecretKeyedDigestParams {
                                digest_key: key,
                                context: b"w",
                            })
                            .expect("witness digest succeeds"),
                    ),
                    Some(
                        i.wrap_coins
                            .keyed_digest(CredentialSecretKeyedDigestParams {
                                digest_key: key,
                                context: b"wc",
                            })
                            .expect("wrap_coins digest succeeds"),
                    ),
                ),
                DeliveryProofInvocationEnvelope::Verify(_) => (None, None),
            };
            let err = match block_on_future(call_delivery_proof(&deps, case.params, case.payload)) {
                Ok(_) => return Err(TestCaseError::fail("malformed call case must fail")),
                Err(e) => e,
            };
            if err.disposition() != DeliveryProofDisposition::ValueRefusal {
                return Err(TestCaseError::fail("expected ValueRefusal disposition"));
            }
            let recovered = err.into_unconsumed_inputs();
            if recovered.descriptors() != expected_desc {
                return Err(TestCaseError::fail("unconsumed descriptors mismatch"));
            }
            if pre_witness_digest.is_none() && recovered != DeliveryProofUnconsumedInputs::none() {
                return Err(TestCaseError::fail("expected empty Verify recovery"));
            }
            let post_witness_digest = recovered.witness.as_ref().map(|w| {
                w.keyed_digest(CredentialSecretKeyedDigestParams {
                    digest_key: key,
                    context: b"w",
                })
                .expect("recovered witness digest succeeds")
            });
            let post_wrap_digest = recovered.wrap_coins.as_ref().map(|wc| {
                wc.keyed_digest(CredentialSecretKeyedDigestParams {
                    digest_key: key,
                    context: b"wc",
                })
                .expect("recovered wrap_coins digest succeeds")
            });
            if post_witness_digest != pre_witness_digest || post_wrap_digest != pre_wrap_digest {
                return Err(TestCaseError::fail("recovered single-use content mismatch"));
            }
            Ok(())
        });
        member_results.push(res);
    }

    let all_malformed = arb_malformed_delivery_proof_call_case();
    let mut all_runner = TestRunner::new_with_rng(
        Config {
            cases: 8,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x99_u8; 32]),
    );
    let all_res = all_runner.run(&all_malformed, |case| {
        let expected_desc = case.payload.unconsumed_input_descriptors();
        let err = match block_on_future(call_delivery_proof(&deps, case.params, case.payload)) {
            Ok(_) => return Err(TestCaseError::fail("malformed call case must fail")),
            Err(e) => e,
        };
        if err.disposition() != DeliveryProofDisposition::ValueRefusal {
            return Err(TestCaseError::fail("expected ValueRefusal"));
        }
        if err.into_unconsumed_inputs().descriptors() != expected_desc {
            return Err(TestCaseError::fail("unconsumed descriptors mismatch"));
        }
        Ok(())
    });

    // Assert
    for res in member_results {
        assert!(res.is_ok());
    }
    assert!(all_res.is_ok());
} // proptest_malformed_call_case_generators_refuse_with_value_refusal_and_recovery

struct RelationalProofMismatchPort;

impl IDeliveryProofPort for RelationalProofMismatchPort {
    fn prove_mint<'a>(
        &'a self,
        params: ProveMintParams,
        payload: ProveMintPayload,
    ) -> ProveMintPortFuture<'a> {
        drop(payload);
        let statement_form =
            protocol_products::delivery_statements::DeliveryStatementFormDescriptor::resolve(
                params.plan_params.verifier_form,
                params.plan_params.credential_form,
                params.plan_params.purpose,
            )
            .expect("admitted stage resolves statement_form");
        let proof_form = statement_form.expected_proof_form();
        let wrong_purpose = match params.plan_params.purpose {
            DeliveryPurpose::Mint => DeliveryPurpose::Resale,
            DeliveryPurpose::Resale | DeliveryPurpose::Grant | DeliveryPurpose::Replacement => {
                DeliveryPurpose::Mint
            }
        };
        let mismatched_proof =
            build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(proof_form),
                view: Some(match proof_form {
                    DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB => {
                        DeliveryProofView::Lnp22VeCat5RegimeB(build_lnp22_ve_proof_view(
                            Lnp22VeProofViewOverrides {
                                verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
                                purpose: Some(wrong_purpose),
                                ..Default::default()
                            },
                        ))
                    }
                    other @ (DeliveryProofFormDescriptor::SchnorrG2DirectMint
                    | DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
                    | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint
                    | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer
                    | DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA
                    | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint
                    | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
                    | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint
                    | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer
                    | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB
                    | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA) => {
                        DeliveryProofView::Lnp22VeCat5RegimeA(build_lnp22_ve_proof_view(
                            Lnp22VeProofViewOverrides {
                                verifier_form: Some(other.verifier_form()),
                                purpose: Some(wrong_purpose),
                                ..Default::default()
                            },
                        ))
                    }
                }),
            });
        Box::pin(async move {
            Ok(build_prove_mint_output(ProveMintOutputOverrides {
                proof: Some(mismatched_proof),
                statement_form: Some(statement_form),
                credential_form: Some(params.plan_params.credential_form),
                ..Default::default()
            }))
        })
    }

    fn prove_transfer<'a>(
        &'a self,
        _params: ProveTransferParams,
        payload: ProveTransferPayload,
    ) -> ProveTransferPortFuture<'a> {
        drop(payload);
        Box::pin(async {
            Ok(build_prove_transfer_output(
                ProveTransferOutputOverrides::default(),
            ))
        })
    }

    fn verify<'a>(
        &'a self,
        _params: VerifyDeliveryParams,
        payload: VerifyDeliveryPayload,
    ) -> VerifyDeliveryPortFuture<'a> {
        Box::pin(async move {
            let forms = payload.input_form_set();
            let view = payload
                .input
                .statement
                .decode_receipt(DeliveryStatementReceiptParams {
                    accepted_form: forms.statement_form,
                })
                .expect("statement decodes");
            let mut tampered_binding = VerifiedDeliveryBinding::from_statement_view(view);
            tampered_binding.chain_id = tampered_binding.chain_id.wrapping_add(1_u64).max(1_u64);
            Ok(build_verify_delivery_output(
                VerifyDeliveryOutputOverrides {
                    statement_form: Some(forms.statement_form),
                    proof_form: forms.delivery_proof_form,
                    binding: Some(Box::new(tampered_binding)),
                },
            ))
        })
    }
}

/// Covers: CD-01@v3, CD-02@v3, CR-09@v3, BRANCH-PRODUCER-CONTRACT-RUNNER-VIOLATION
/// Contract: run_delivery_proof_producer_contract rejects unregistered members, zero case counts, member refusals, corrupted regression output-form violations, relational DeliveryProofProduct::decode_receipt failures, and tampered VerifiedDeliveryBinding projections with typed DeliveryProofProducerContractError variants.
/// Arrange: empty deps, zero-count params, ValueRefusalMemberFailure port, corrupted persisted regression, and RelationalProofMismatchPort injecting relational purpose mismatch on ProveMint and tampered chain_id on Verify.
/// Act: invoke run_delivery_proof_producer_contract across all six failure scenarios.
/// Assert: each scenario returns the exact expected DeliveryProofProducerContractError variant (UnregisteredTargetMember, ZeroCasesPerAdmittedStage, ProducerCallRefused, EmittedOutputFormViolation, DeliveryStatements, VerifiedBindingMismatch).
#[test]
fn producer_contract_runner_surfaces_typed_errors_across_all_violation_arms() {
    // Arrange
    let runner_fn: DeliveryProofProducerContractFn = run_delivery_proof_producer_contract;
    let _mock_fn: DeliveryProofProducerContractFn = mock_run_delivery_proof_producer_contract;
    let empty_deps =
        build_delivery_proof_producer_contract_deps(DeliveryProofProducerContractDepsOverrides {
            call_deps: Some(build_delivery_proof_call_deps(
                DeliveryProofCallDepsOverrides {
                    members: Some(BTreeMap::new()),
                },
            )),
            sample_source: None,
        });
    let default_params = build_delivery_proof_producer_contract_params(
        DeliveryProofProducerContractParamsOverrides {
            cases_per_admitted_stage: Some(1_u32),
            ..Default::default()
        },
    );
    let default_payload = build_delivery_proof_producer_contract_payload(
        DeliveryProofProducerContractPayloadOverrides::default(),
    );
    let canonical_deps = build_delivery_proof_producer_contract_deps(
        DeliveryProofProducerContractDepsOverrides::default(),
    );

    let decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides::default());
    let mut refusing_map = BTreeMap::new();
    refusing_map.insert(
        DeliveryProofIdentifier::Lnp22VeCat5,
        build_delivery_proof_registered_member(
            Box::new(build_delivery_proof_reference_port(
                DeliveryProofReferencePortConstructorParamsOverrides {
                    declaration: Some(decl.clone()),
                    fault_mode: Some(DeliveryProofReferenceFaultMode::ValueRefusalMemberFailure),
                },
            )),
            DeliveryProofRegisteredMemberOverrides {
                declaration: Some(decl.clone()),
            },
        ),
    );
    let refusing_deps =
        build_delivery_proof_producer_contract_deps(DeliveryProofProducerContractDepsOverrides {
            call_deps: Some(build_delivery_proof_call_deps(
                DeliveryProofCallDepsOverrides {
                    members: Some(refusing_map),
                },
            )),
            sample_source: None,
        });

    let mut relational_map = BTreeMap::new();
    relational_map.insert(
        DeliveryProofIdentifier::Lnp22VeCat5,
        build_delivery_proof_registered_member(
            Box::new(RelationalProofMismatchPort),
            DeliveryProofRegisteredMemberOverrides {
                declaration: Some(decl),
            },
        ),
    );
    let relational_deps =
        build_delivery_proof_producer_contract_deps(DeliveryProofProducerContractDepsOverrides {
            call_deps: Some(build_delivery_proof_call_deps(
                DeliveryProofCallDepsOverrides {
                    members: Some(relational_map),
                },
            )),
            sample_source: None,
        });

    let verify_reg = build_delivery_proof_contract_regression_case(
        DeliveryProofContractRegressionCaseOverrides {
            plan_params: Some(build_delivery_proof_stage_plan_params(
                DeliveryProofStagePlanParamsOverrides {
                    operation: Some(crate::declaration::DeliveryProofOperationKind::Verify),
                    purpose: Some(DeliveryPurpose::Mint),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    let mint_reg = build_delivery_proof_contract_regression_case(
        DeliveryProofContractRegressionCaseOverrides::default(),
    );
    let corrupted_mint_reg = build_delivery_proof_contract_regression_case(
        DeliveryProofContractRegressionCaseOverrides {
            corrupted_slot: Some(Some(DeliveryProofInputSlot::ParameterSet)),
            ..Default::default()
        },
    );
    let single_mint_reg_payload = build_delivery_proof_producer_contract_payload(
        DeliveryProofProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![mint_reg]),
        },
    );

    // Act
    let unregistered = runner_fn(&empty_deps, default_params, default_payload.clone());
    let zero_cases = runner_fn(
        &canonical_deps,
        build_delivery_proof_producer_contract_params(
            DeliveryProofProducerContractParamsOverrides {
                cases_per_admitted_stage: Some(0_u32),
                ..Default::default()
            },
        ),
        default_payload,
    );
    let refused = runner_fn(
        &refusing_deps,
        default_params,
        single_mint_reg_payload.clone(),
    );
    let output_form_violation = runner_fn(
        &canonical_deps,
        default_params,
        build_delivery_proof_producer_contract_payload(
            DeliveryProofProducerContractPayloadOverrides {
                persisted_regressions: Some(vec![corrupted_mint_reg]),
            },
        ),
    );
    let relational_err = runner_fn(&relational_deps, default_params, single_mint_reg_payload);
    let binding_err = runner_fn(
        &relational_deps,
        default_params,
        build_delivery_proof_producer_contract_payload(
            DeliveryProofProducerContractPayloadOverrides {
                persisted_regressions: Some(vec![verify_reg]),
            },
        ),
    );

    // Assert
    assert_eq!(
        unregistered,
        Err(
            DeliveryProofProducerContractError::UnregisteredTargetMember {
                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            }
        )
    );
    assert_eq!(
        zero_cases,
        Err(DeliveryProofProducerContractError::ZeroCasesPerAdmittedStage)
    );
    assert_eq!(
        refused,
        Err(DeliveryProofProducerContractError::ProducerCallRefused {
            check: DeliveryProofProducerContractCheck::PersistedRegressionReplay,
            minimized_regression: Box::new(mint_reg),
            disposition: DeliveryProofDisposition::ValueRefusal,
        })
    );
    assert_eq!(
        output_form_violation,
        Err(
            DeliveryProofProducerContractError::EmittedOutputFormViolation {
                check: DeliveryProofProducerContractCheck::PersistedRegressionReplay,
                minimized_regression: Box::new(corrupted_mint_reg),
            }
        )
    );
    assert_eq!(
        relational_err,
        Err(DeliveryProofProducerContractError::DeliveryStatements {
            check: DeliveryProofProducerContractCheck::PersistedRegressionReplay,
            minimized_regression: Box::new(mint_reg),
            source: DeliveryStatementsError::StatementProofRelationMismatch,
        })
    );
    assert_eq!(
        binding_err,
        Err(
            DeliveryProofProducerContractError::VerifiedBindingMismatch {
                check: DeliveryProofProducerContractCheck::PersistedRegressionReplay,
                minimized_regression: Box::new(verify_reg),
            }
        )
    );
} // producer_contract_runner_surfaces_typed_errors_across_all_violation_arms

/// Covers: CD-01@v3, CD-02@v3, CR-09@v3, BRANCH-PRODUCER-CONTRACT-RUNNER-SUCCESS
/// Contract: run_delivery_proof_producer_contract replays chronological persisted regressions (including duplicate entries) and verifies every admitted ProveMint, ProveTransfer, and Verify stage across all seven DeliveryProofIdentifier members against DeliveryProofReferencePort.
/// Arrange: canonical build_delivery_proof_producer_contract_deps and chronological persisted regression payloads (with repeated duplicate fixtures) across all seven DeliveryProofIdentifier::ALL variants.
/// Act: invoke run_delivery_proof_producer_contract for each member with cases_per_admitted_stage = 1.
/// Assert: every member returns Ok(DeliveryProofProducerContractSuccessReturn) with replayed_regressions == 2, verified_stages >= 1, and verified_outputs == verified_stages.
#[test]
fn producer_contract_runner_succeeds_across_all_seven_members_with_regression_replay() {
    // Arrange
    let deps = build_delivery_proof_producer_contract_deps(
        DeliveryProofProducerContractDepsOverrides::default(),
    );

    // Act
    let mut outcomes = Vec::with_capacity(DeliveryProofIdentifier::ALL.len());
    for identifier in DeliveryProofIdentifier::ALL {
        let reg = build_delivery_proof_contract_regression_case(
            DeliveryProofContractRegressionCaseOverrides {
                identifier: Some(identifier),
                plan_params: None,
                sample_seed: Some(0_u64),
                corrupted_slot: Some(None),
            },
        );
        let payload = build_delivery_proof_producer_contract_payload(
            DeliveryProofProducerContractPayloadOverrides {
                persisted_regressions: Some(vec![reg, reg]),
            },
        );
        let params = build_delivery_proof_producer_contract_params(
            DeliveryProofProducerContractParamsOverrides {
                identifier: Some(identifier),
                cases_per_admitted_stage: Some(1_u32),
                deterministic_seed: Some(0xABCD_0001_u64),
            },
        );
        let outcome = run_delivery_proof_producer_contract(&deps, params, payload)
            .expect("canonical reference port passes producer contract for every member");
        outcomes.push((identifier, outcome));
    }

    // Assert
    for (identifier, outcome) in outcomes {
        assert_eq!(outcome.identifier, identifier);
        assert_eq!(outcome.replayed_regressions, 2);
        assert!(outcome.verified_stages >= 1);
        assert_eq!(outcome.verified_outputs, outcome.verified_stages);
    }
} // producer_contract_runner_succeeds_across_all_seven_members_with_regression_replay
