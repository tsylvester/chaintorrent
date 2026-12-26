//! Unit tests for [`super`] `test-support` `proptest` form generators, `run_kem_producer_contract`, `run_kem_consumer_contract`, and secret-free diagnostics.

use std::sync::Arc;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::credential_forms::{
    CredentialForm, IdentityScope, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::DeliveryPurpose;

use crate::acceptance::{
    KemAcceptanceDepsOverrides, KemAcceptanceParamsOverrides, KemAcceptancePayloadOverrides,
    accept_kem_forms, build_kem_acceptance_deps, build_kem_acceptance_params,
    build_kem_acceptance_payload,
};
use crate::declaration::{
    KemIdentifier, KemInputSlot, KemInputSlotForms, KemOperation, KemOutputSlot,
    KemStagePlanParamsOverrides, build_kem_stage_plan_params,
};
use crate::error::{KemDisposition, KemError, SampleKemMemberError};
use crate::port::KemPortInput;

use super::test::poll_ready;
use super::{
    DeterministicTestKemMember, KemCallDepsOverrides, KemCallParamsOverrides,
    KemCallPayloadOverrides, KemContractCaseKind, KemContractRegressionCase,
    KemContractRegressionCaseOverrides, KemInvocationEnvelope, KemProducerContractCheck,
    KemProducerContractDepsOverrides, KemProducerContractError, KemProducerContractFn,
    KemProducerContractParamsOverrides, KemProducerContractPayloadOverrides,
    KemProducerContractSuccessReturnOverrides, TestKemFaultMode,
    arb_kem_encapsulate_input_for_form, arb_kem_identifier,
    arb_kem_identity_binding_for_member_scope, arb_kem_port_input_for_plan,
    arb_kem_related_decapsulate_input_for_form, arb_kem_related_issue_input_for_form,
    arb_kem_related_reissue_input_for_form, arb_kem_setup_input,
    arb_kem_stage_plan_params_for_member, arb_malformed_kem_port_input_for_plan,
    arb_unaccepted_descriptor_kem_port_input_for_plan,
    arb_unaccepted_kem_stage_plan_params_for_member, build_kem_call_deps, build_kem_call_params,
    build_kem_call_payload, build_kem_contract_regression_case, build_kem_producer_contract_deps,
    build_kem_producer_contract_params, build_kem_producer_contract_payload,
    build_kem_producer_contract_success_return, call_kem, mock_run_kem_producer_contract,
    run_kem_producer_contract,
};

fn draw_one<T: std::fmt::Debug>(strategy: &proptest::strategy::BoxedStrategy<T>, seed: u8) -> T {
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]),
    );
    strategy
        .new_tree(&mut runner)
        .expect("BoxedStrategy produces ValueTree")
        .current()
}

/// Covers: CD-08@v3, CR-08@v3, BRANCH-TEST-SUPPORT-FORM-GENERATORS
/// Contract: all twelve `arb_*`, `arb_unaccepted_*`, and `arb_malformed_*` strategies emit valid related tuples accepted by `accept_kem_forms` and `call_kem`, and negative tuples refused as `KemDisposition::ValueRefusal` with whole-error fidelity and single-use move recovery.
/// Arrange: deterministic `TestRng` samples (plus identical-seed recovery twins) across `arb_kem_identifier`, `arb_kem_stage_plan_params_for_member`, `arb_kem_identity_binding_for_member_scope`, `arb_kem_setup_input`, `arb_kem_related_*`, `arb_kem_encapsulate_input_for_form`, `arb_kem_port_input_for_plan`, `arb_unaccepted_*`, and `arb_malformed_kem_port_input_for_plan`.
/// Act: evaluate `accept_kem_forms` and `call_kem` over the sampled positive and negative inputs.
/// Assert: positive related tuples pass `call_kem`, unaccepted plans and descriptors resolve to whole-error `KemError::from_receipt_form_refusal` preserving single-use custody, and malformed inputs pass outer `accept_kem_forms` while failing `call_kem` with whole-error `KemError::from_value_refusal_member(SampleKemMemberError::AlgebraicInvariantRefused, ...)` and intact single-use extraction.
#[test]
fn test_support_form_generators_emit_accepted_related_tuples_and_refused_negative_inputs() {
    // Arrange
    let deps = build_kem_call_deps(KemCallDepsOverrides::default());
    let sampled_id = draw_one(&arb_kem_identifier(), 0x11);
    let sampled_setup = draw_one(&arb_kem_setup_input(), 0x12);
    let sampled_binding = draw_one(
        &arb_kem_identity_binding_for_member_scope(
            KemIdentifier::DualC12Bls12_381,
            IdentityScope::Entitlement,
        ),
        0x13,
    );
    let issue_related = draw_one(
        &arb_kem_related_issue_input_for_form(CredentialForm::BonehBoyenBn254Asset),
        0x14,
    );
    let reissue_related = draw_one(
        &arb_kem_related_reissue_input_for_form(CredentialForm::BonehBoyenBn254Asset),
        0x15,
    );
    let encap_related = draw_one(
        &arb_kem_encapsulate_input_for_form(CredentialForm::BonehBoyenBn254Asset),
        0x16,
    );
    let decap_related = draw_one(
        &arb_kem_related_decapsulate_input_for_form(CredentialForm::BonehBoyenBn254Asset),
        0x17,
    );
    let valid_plan = draw_one(
        &arb_kem_stage_plan_params_for_member(KemIdentifier::Bb1Bn254Arkworks),
        0x18,
    );
    let valid_port_input = draw_one(
        &arb_kem_port_input_for_plan(KemIdentifier::Bb1Bn254Arkworks, valid_plan),
        0x19,
    );
    let bad_plan = draw_one(
        &arb_unaccepted_kem_stage_plan_params_for_member(KemIdentifier::C12MpCat5),
        0x1A,
    );
    let bad_plan_strat = arb_kem_port_input_for_plan(KemIdentifier::C12MpCat5, bad_plan);
    let bad_plan_input = draw_one(&bad_plan_strat, 0x1B);
    let expected_bad_plan_unconsumed_eq =
        KemInvocationEnvelope::Fresh(draw_one(&bad_plan_strat, 0x1B)).into_unconsumed_single_use();
    let expected_bad_plan_unconsumed_extract =
        KemInvocationEnvelope::Fresh(draw_one(&bad_plan_strat, 0x1B)).into_unconsumed_single_use();
    let issue_plan = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
        operation: Some(KemOperation::Issue),
        identity_scope: Some(IdentityScope::Asset),
        delivery_purpose: Some(Some(DeliveryPurpose::Mint)),
    });
    let bad_desc_strat = arb_unaccepted_descriptor_kem_port_input_for_plan(
        KemIdentifier::Bb1Bn254Arkworks,
        issue_plan,
    );
    let bad_desc_input = draw_one(&bad_desc_strat, 0x1C);
    let bad_desc_probe = draw_one(&bad_desc_strat, 0x1C);
    let expected_bad_desc_slot = match &bad_desc_probe {
        KemPortInput::Issue(issue_in) => {
            if issue_in.parameter_set.form_descriptor()
                != ParameterSetFormDescriptor::BonehBoyenBn254Asset
            {
                KemInputSlot::ParameterSet
            } else if issue_in.issuance_secret.form_descriptor()
                != IssuanceSecretFormDescriptor::BonehBoyenBn254Asset
            {
                KemInputSlot::IssuanceSecret
            } else {
                KemInputSlot::IdentityBinding
            }
        }
        KemPortInput::Setup(_)
        | KemPortInput::Reissue(_)
        | KemPortInput::Encapsulate(_)
        | KemPortInput::Decapsulate(_) => panic!("Issue plan negative generator emits Issue input"),
    };
    let expected_bad_desc_unconsumed_eq =
        KemInvocationEnvelope::Fresh(bad_desc_probe).into_unconsumed_single_use();
    let expected_bad_desc_unconsumed_extract =
        KemInvocationEnvelope::Fresh(draw_one(&bad_desc_strat, 0x1C)).into_unconsumed_single_use();
    let mal_strat =
        arb_malformed_kem_port_input_for_plan(KemIdentifier::Bb1Bn254Arkworks, issue_plan);
    let malformed_input = draw_one(&mal_strat, 0x1D);
    let expected_mal_unconsumed_eq =
        KemInvocationEnvelope::Fresh(draw_one(&mal_strat, 0x1D)).into_unconsumed_single_use();
    let expected_mal_unconsumed_extract =
        KemInvocationEnvelope::Fresh(draw_one(&mal_strat, 0x1D)).into_unconsumed_single_use();

    let dual_decl = KemIdentifier::DualC12Bls12_381
        .canonical_declaration()
        .expect("canonical declaration");
    let bn254_decl = KemIdentifier::Bb1Bn254Arkworks
        .canonical_declaration()
        .expect("canonical declaration");

    // Act
    let sampled_setup_res = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::Bb1Bn254Arkworks),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Setup),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(None),
            })),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Setup(
                sampled_setup,
            ))),
        }),
    ));
    let valid_res = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::Bb1Bn254Arkworks),
            plan_params: Some(valid_plan),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(valid_port_input)),
        }),
    ));
    let related_issue_res = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::Bb1Bn254Arkworks),
            plan_params: Some(issue_plan),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Issue(
                issue_related,
            ))),
        }),
    ));
    let related_reissue_res = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::Bb1Bn254Arkworks),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Reissue),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(Some(DeliveryPurpose::Resale)),
            })),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Reissue(
                reissue_related,
            ))),
        }),
    ));
    let related_encap_res = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::Bb1Bn254Arkworks),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Encapsulate),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(None),
            })),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Encapsulate(
                encap_related,
            ))),
        }),
    ));
    let related_decap_res = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::Bb1Bn254Arkworks),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Decapsulate),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(None),
            })),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Decapsulate(
                decap_related,
            ))),
        }),
    ));
    let sampled_binding_accept = accept_kem_forms(
        &build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default()),
        build_kem_acceptance_params(KemAcceptanceParamsOverrides {
            declaration: Some(dual_decl),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Issue),
                identity_scope: Some(IdentityScope::Entitlement),
                delivery_purpose: Some(Some(DeliveryPurpose::Mint)),
            })),
            suite_expectations: Some(None),
        }),
        build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
            input_forms: Some(KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                issuance_secret_form: IssuanceSecretFormDescriptor::AlternativeDDualEntitlement,
                identity_binding: super::mock_member_port::project_binding_form(&sampled_binding),
            }),
            single_use_input_form: Some(None),
        }),
    );
    let bad_plan_err = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::C12MpCat5),
            plan_params: Some(bad_plan),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(bad_plan_input)),
        }),
    ))
    .expect_err("unaccepted stage plan must fail pre-dispatch");
    let bad_desc_err = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::Bb1Bn254Arkworks),
            plan_params: Some(issue_plan),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(bad_desc_input)),
        }),
    ))
    .expect_err("unaccepted slot descriptor must fail pre-dispatch");
    let mal_env = KemInvocationEnvelope::Fresh(malformed_input);
    let mal_outer_accept = accept_kem_forms(
        &build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default()),
        build_kem_acceptance_params(KemAcceptanceParamsOverrides {
            declaration: Some(bn254_decl),
            plan_params: Some(issue_plan),
            suite_expectations: Some(None),
        }),
        build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
            input_forms: Some(mal_env.input_slot_forms()),
            single_use_input_form: Some(None),
        }),
    );
    let mal_call_err = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::Bb1Bn254Arkworks),
            plan_params: Some(issue_plan),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(mal_env),
        }),
    ))
    .expect_err("malformed input must be refused by member");

    // Assert
    assert!(KemIdentifier::ALL.contains(&sampled_id));
    assert!(sampled_setup_res.is_ok());
    assert!(sampled_binding_accept.is_ok());
    assert!(valid_res.is_ok());
    assert!(related_issue_res.is_ok());
    assert!(related_reissue_res.is_ok());
    assert!(related_encap_res.is_ok());
    assert!(related_decap_res.is_ok());
    assert_eq!(
        bad_plan_err,
        KemError::from_receipt_form_refusal(
            bad_plan.operation,
            None,
            expected_bad_plan_unconsumed_eq
        )
    );
    assert_eq!(
        bad_plan_err.into_unconsumed_single_use(),
        expected_bad_plan_unconsumed_extract
    );
    assert_eq!(
        bad_desc_err,
        KemError::from_receipt_form_refusal(
            KemOperation::Issue,
            Some(expected_bad_desc_slot),
            expected_bad_desc_unconsumed_eq,
        )
    );
    assert_eq!(
        bad_desc_err.into_unconsumed_single_use(),
        expected_bad_desc_unconsumed_extract
    );
    assert!(mal_outer_accept.is_ok());
    assert_eq!(
        mal_call_err.downcast_member_source_ref::<SampleKemMemberError>(),
        Some(&SampleKemMemberError::AlgebraicInvariantRefused)
    );
    assert_eq!(
        mal_call_err,
        KemError::from_value_refusal_member(
            SampleKemMemberError::AlgebraicInvariantRefused,
            expected_mal_unconsumed_eq,
        )
    );
    assert_eq!(
        mal_call_err.into_unconsumed_single_use(),
        expected_mal_unconsumed_extract
    );
} // test_support_form_generators_emit_accepted_related_tuples_and_refused_negative_inputs

/// Covers: CR-08@v3, BRANCH-PRODUCER-CONTRACT-ZERO-CASES-OR-OVERFLOW
/// Contract: run_kem_producer_contract refuses zero cases_per_scope and u32 execution counter overflow fail-closed.
/// Arrange: one KemProducerContractParams with cases_per_scope == 0 and one with cases_per_scope == u32::MAX plus a persisted regression fixture.
/// Act: invoke run_kem_producer_contract on both configurations.
/// Assert: zero cases fails with ZeroCasesRequested and u32::MAX + 1 fails with ExecutionCountOverflow.
#[test]
fn producer_contract_runner_refuses_zero_cases_and_overflow() {
    // Arrange
    let deps = build_kem_producer_contract_deps(KemProducerContractDepsOverrides::default());
    let zero_params = build_kem_producer_contract_params(KemProducerContractParamsOverrides {
        cases_per_scope: Some(0),
        ..KemProducerContractParamsOverrides::default()
    });
    let overflow_params = build_kem_producer_contract_params(KemProducerContractParamsOverrides {
        cases_per_scope: Some(u32::MAX),
        ..KemProducerContractParamsOverrides::default()
    });
    let one_reg_payload =
        build_kem_producer_contract_payload(KemProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![build_kem_contract_regression_case(
                KemContractRegressionCaseOverrides::default(),
            )]),
        });

    // Act
    let zero_err = poll_ready(run_kem_producer_contract(
        &deps,
        zero_params,
        build_kem_producer_contract_payload(KemProducerContractPayloadOverrides::default()),
    ))
    .expect_err("zero cases_per_scope must fail");
    let overflow_err = poll_ready(run_kem_producer_contract(
        &deps,
        overflow_params,
        one_reg_payload,
    ))
    .expect_err("u32::MAX + 1 executed_cases must fail with overflow");

    // Assert
    assert_eq!(
        zero_err,
        KemProducerContractError::ZeroCasesRequested {
            identifier: KemIdentifier::C12MpCat5,
        }
    );
    assert_eq!(
        overflow_err,
        KemProducerContractError::ExecutionCountOverflow {
            identifier: KemIdentifier::C12MpCat5,
        }
    );
} // producer_contract_runner_refuses_zero_cases_and_overflow

/// Covers: CD-08@v3, CR-08@v3, BRANCH-PRODUCER-CONTRACT-VIOLATION
/// Contract: run_kem_producer_contract detects call failures, receipt-conformance violations, and decapsulated key-agreement mismatches, shrinks failing candidates synchronously, and replays persisted regressions first.
/// Arrange: DeterministicTestKemMember instances configured with ReturnMemberValueRefusal, CorruptEmittedOutputForm, and MismatchDecapsulatedKey on Bb1Bn254Arkworks under deterministic_seed 0xABCD_1234.
/// Act: execute run_kem_producer_contract against each fault-injected member and replay the minimized regression record ahead of seeded cases.
/// Assert: each fault equals its whole expected KemProducerContractError (`UnexpectedCallFailure`, `OutputReceiptConformanceFailed`, and `DecapsulatedKeyAgreementMismatch`) with minimized KemContractRegressionCase, and replaying the minimized regression equals the expected replayed DecapsulatedKeyAgreementMismatch error.
#[test]
fn producer_contract_runner_detects_faults_shrinks_and_replays_persisted_regressions() {
    // Arrange
    let decl = KemIdentifier::Bb1Bn254Arkworks
        .canonical_declaration()
        .expect("canonical declaration");
    let params = build_kem_producer_contract_params(KemProducerContractParamsOverrides {
        declaration: Some(decl),
        cases_per_scope: Some(1),
        deterministic_seed: Some(0xABCD_1234_u64),
    });
    let empty_payload =
        build_kem_producer_contract_payload(KemProducerContractPayloadOverrides::default());
    let fail_deps = build_kem_producer_contract_deps(KemProducerContractDepsOverrides {
        member: Some(Arc::new(DeterministicTestKemMember::with_fault_mode(
            KemIdentifier::Bb1Bn254Arkworks,
            TestKemFaultMode::ReturnMemberValueRefusal,
        ))),
    });
    let corrupt_deps = build_kem_producer_contract_deps(KemProducerContractDepsOverrides {
        member: Some(Arc::new(DeterministicTestKemMember::with_fault_mode(
            KemIdentifier::Bb1Bn254Arkworks,
            TestKemFaultMode::CorruptEmittedOutputForm,
        ))),
    });
    let mismatch_deps = build_kem_producer_contract_deps(KemProducerContractDepsOverrides {
        member: Some(Arc::new(DeterministicTestKemMember::with_fault_mode(
            KemIdentifier::Bb1Bn254Arkworks,
            TestKemFaultMode::MismatchDecapsulatedKey,
        ))),
    });

    // Act
    let call_err = poll_ready(run_kem_producer_contract(
        &fail_deps,
        params.clone(),
        empty_payload.clone(),
    ))
    .expect_err("ReturnMemberValueRefusal must fail producer contract");
    let corrupt_err = poll_ready(run_kem_producer_contract(
        &corrupt_deps,
        params.clone(),
        empty_payload.clone(),
    ))
    .expect_err("CorruptEmittedOutputForm must fail producer contract");
    let mismatch_err = poll_ready(run_kem_producer_contract(
        &mismatch_deps,
        params.clone(),
        empty_payload,
    ))
    .expect_err("MismatchDecapsulatedKey must fail producer contract");

    // Assert
    let expected_setup_regression = Box::new(KemContractRegressionCase {
        case_kind: KemContractCaseKind::ValidLifecycleAndRelatedTuples,
        operation: KemOperation::Setup,
        identity_scope: IdentityScope::Asset,
        delivery_purpose: None,
        target_slot: None,
        sample_seed: 0xABCD_1234_u64,
        shrink_step: 16,
    });
    assert_eq!(
        call_err,
        KemProducerContractError::UnexpectedCallFailure {
            check: KemProducerContractCheck::SetupEmitsConformingProducts,
            disposition: KemDisposition::ValueRefusal,
            minimized_regression: expected_setup_regression.clone(),
        }
    );
    assert_eq!(
        corrupt_err,
        KemProducerContractError::OutputReceiptConformanceFailed {
            check: KemProducerContractCheck::SetupEmitsConformingProducts,
            output_slot: KemOutputSlot::ParameterSet,
            minimized_regression: expected_setup_regression,
        }
    );
    let expected_decap_regression = Box::new(KemContractRegressionCase {
        case_kind: KemContractCaseKind::ValidLifecycleAndRelatedTuples,
        operation: KemOperation::Decapsulate,
        identity_scope: IdentityScope::Asset,
        delivery_purpose: None,
        target_slot: None,
        sample_seed: 0xABCD_1234_u64,
        shrink_step: 16,
    });
    assert_eq!(
        mismatch_err,
        KemProducerContractError::DecapsulatedKeyAgreementMismatch {
            check: KemProducerContractCheck::DecapsulateAgreesAcrossIssuedAndReissuedCredentials,
            minimized_regression: expected_decap_regression.clone(),
        }
    );
    let replay_err = poll_ready(run_kem_producer_contract(
        &mismatch_deps,
        params,
        build_kem_producer_contract_payload(KemProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![(*expected_decap_regression).clone()]),
        }),
    ))
    .expect_err("replaying minimized regression must fail deterministically");
    assert_eq!(
        replay_err,
        KemProducerContractError::DecapsulatedKeyAgreementMismatch {
            check: KemProducerContractCheck::DecapsulateAgreesAcrossIssuedAndReissuedCredentials,
            minimized_regression: Box::new(KemContractRegressionCase {
                case_kind: KemContractCaseKind::ValidLifecycleAndRelatedTuples,
                operation: KemOperation::Decapsulate,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
                target_slot: None,
                sample_seed: 0xABCD_1234_u64,
                shrink_step: 32,
            }),
        }
    );
} // producer_contract_runner_detects_faults_shrinks_and_replays_persisted_regressions

/// Covers: CD-08@v3, CR-08@v3, BRANCH-PRODUCER-CONTRACT-SUCCESS
/// Contract: run_kem_producer_contract succeeds across all seven KemIdentifier::ALL members, replaying persisted regressions (including duplicate entries) before seeded cases and tallying exact counters.
/// Arrange: healthy DeterministicTestKemMember instances across all seven KemIdentifier::ALL variants and duplicate persisted regression cases.
/// Act: invoke run_kem_producer_contract on all seven members and verify mock_run_kem_producer_contract matches KemProducerContractFn.
/// Assert: every member resolves to Ok(KemProducerContractSuccessReturn) with exact replayed_regressions and executed_cases counts.
#[test]
fn producer_contract_runner_succeeds_across_all_seven_kem_identifiers() {
    // Arrange
    let runner_fn: KemProducerContractFn = run_kem_producer_contract;
    let mock_fn: KemProducerContractFn = mock_run_kem_producer_contract;
    let reg = build_kem_contract_regression_case(KemContractRegressionCaseOverrides::default());

    // Act
    let mut outcomes = Vec::with_capacity(KemIdentifier::ALL.len());
    for id in KemIdentifier::ALL {
        let decl = id.canonical_declaration().expect("canonical declaration");
        let scope_count = u32::try_from(decl.supported_scopes().as_slice().len())
            .expect("scope count fits in u32");
        let deps = build_kem_producer_contract_deps(KemProducerContractDepsOverrides {
            member: Some(Arc::new(DeterministicTestKemMember::new(id))),
        });
        let params = build_kem_producer_contract_params(KemProducerContractParamsOverrides {
            declaration: Some(decl),
            cases_per_scope: Some(1),
            deterministic_seed: Some(0x55AA_1122_u64),
        });
        let payload = build_kem_producer_contract_payload(KemProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![reg.clone(), reg.clone()]),
        });
        let outcome =
            poll_ready(runner_fn(&deps, params, payload)).expect("healthy member passes producer");
        outcomes.push((id, scope_count, outcome));
    }
    let mock_res = poll_ready(mock_fn(
        &build_kem_producer_contract_deps(KemProducerContractDepsOverrides::default()),
        build_kem_producer_contract_params(KemProducerContractParamsOverrides::default()),
        build_kem_producer_contract_payload(KemProducerContractPayloadOverrides::default()),
    ))
    .expect("mock_run_kem_producer_contract returns built default");

    // Assert
    for (id, scope_count, outcome) in outcomes {
        assert_eq!(
            outcome,
            build_kem_producer_contract_success_return(KemProducerContractSuccessReturnOverrides {
                identifier: Some(id),
                replayed_regressions: Some(2),
                executed_cases: Some(2_u32 + scope_count),
            })
        );
    }
    assert_eq!(mock_res.identifier, KemIdentifier::C12MpCat5);
} // producer_contract_runner_succeeds_across_all_seven_kem_identifiers
