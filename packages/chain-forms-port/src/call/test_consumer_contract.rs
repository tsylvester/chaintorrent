//! Unit tests for [`super::run_chain_forms_consumer_contract`] covering invalid declarations, zero `proptest_cases`, boundary/malformed/recovery fault detections, persisted regression replay, and full `Evm` and `Pq` consumer contract runs.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, arb_malformed_compatibility_statement_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, arb_malformed_signed_intent_product,
};

use crate::declaration::{
    ChainFormsDeclarationError, ChainFormsDeclarationOverrides, ChainFormsIdentifier,
    ChainFormsOperationKind, ChainWordLayout, EVM_CHAIN_FORMS_DECLARATION,
    PQ_CHAIN_FORMS_DECLARATION, build_chain_forms_declaration,
};
use crate::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContext,
    ChainFormsErrorParams, ChainFormsFailureClassification, ChainFormsInputSlot,
    ChainFormsMemberContext, ChainFormsPreEffectCause, ChainFormsPreEffectDisposition,
    ChainFormsRefusalDetail, ChainFormsStageKeyContext, SampleChainFormsMemberError,
    SampleChainFormsMemberErrorOverrides, build_sample_chain_forms_member_error,
};
use crate::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams, DerivePrincipalInput,
    EvmPrincipalBindingInputOverrides, ExtractSignedIntentTranscriptInputOverrides,
    ExtractSignedIntentTranscriptParamsOverrides, IChainFormsPort,
    build_evm_principal_binding_input, build_extract_signed_intent_transcript_input,
    build_extract_signed_intent_transcript_params,
};

use super::interface_contract::{ChainFormsConsumerContractCheck, ChainFormsConsumerContractError};
use super::mock::{
    ChainFormsConsumerContractDepsOverrides, ChainFormsConsumerContractParamsOverrides,
    ChainFormsConsumerContractPayloadOverrides, ChainFormsConsumerRegressionCaseOverrides,
    build_chain_forms_consumer_contract_deps, build_chain_forms_consumer_contract_params,
    build_chain_forms_consumer_contract_payload, build_chain_forms_consumer_regression_case,
};
use super::run_chain_forms_consumer_contract;
use super::test_fixture::{ReferenceTestChainFormsPort, TestPortFaultMode};

/// Covers: CR-09@v2, LC-13@v2, BRANCH-CONSUMER-CONTRACT-INVALID-DECLARATION-OR-PARAMS
/// Contract: run_chain_forms_consumer_contract fails closed with InvalidMemberDeclaration when params.declaration.validate() fails, and fails closed with ZeroProptestCases when params.proptest_cases == 0.
/// Arrange: compliant Pq member, one tampered Pq declaration carrying EvmWords256, and one valid Pq declaration with proptest_cases == 0.
/// Act: invoke run_chain_forms_consumer_contract on both parameter sets.
/// Assert: tampered declaration returns InvalidMemberDeclaration and zero cases returns ZeroProptestCases.
#[test]
fn consumer_contract_refuses_invalid_declaration_and_zero_proptest_cases() {
    // Arrange
    let member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Pq,
    ));
    let deps = build_chain_forms_consumer_contract_deps(
        member,
        ChainFormsConsumerContractDepsOverrides::default(),
    );
    let tampered_decl = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
        identifier: Some(ChainFormsIdentifier::Pq),
        word_layout: Some(ChainWordLayout::EvmWords256),
        ..ChainFormsDeclarationOverrides::default()
    });

    // Act
    let bad_decl_err = run_chain_forms_consumer_contract(
        &deps,
        build_chain_forms_consumer_contract_params(ChainFormsConsumerContractParamsOverrides {
            declaration: Some(tampered_decl),
            proptest_cases: Some(1),
            ..ChainFormsConsumerContractParamsOverrides::default()
        }),
        build_chain_forms_consumer_contract_payload(
            ChainFormsConsumerContractPayloadOverrides::default(),
        ),
    )
    .unwrap_err();
    let zero_cases_err = run_chain_forms_consumer_contract(
        &deps,
        build_chain_forms_consumer_contract_params(ChainFormsConsumerContractParamsOverrides {
            declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
            proptest_cases: Some(0),
            ..ChainFormsConsumerContractParamsOverrides::default()
        }),
        build_chain_forms_consumer_contract_payload(
            ChainFormsConsumerContractPayloadOverrides::default(),
        ),
    )
    .unwrap_err();

    // Assert
    assert_eq!(
        bad_decl_err,
        ChainFormsConsumerContractError::InvalidMemberDeclaration {
            identifier: ChainFormsIdentifier::Pq,
            source: ChainFormsDeclarationError::InconsistentDeclaration {
                identifier: ChainFormsIdentifier::Pq,
            },
        }
    );
    assert_eq!(
        zero_cases_err,
        ChainFormsConsumerContractError::ZeroProptestCases {
            identifier: ChainFormsIdentifier::Pq,
        }
    );
} // consumer_contract_refuses_invalid_declaration_and_zero_proptest_cases

/// Covers: CR-09@v2, LC-13@v2, BRANCH-CONSUMER-CONTRACT-ACCEPTED-BOUNDARY-REFUSED, BRANCH-CONSUMER-CONTRACT-UNACCEPTED-OR-OUT-OF-BOUND-ADMITTED@v2, BRANCH-CONSUMER-CONTRACT-MALFORMED-OR-RESUME-PASSED@v2, BRANCH-CONSUMER-CONTRACT-DISPOSITION-OR-SINGLE-USE-RECOVERY-VIOLATION
/// Contract: run_chain_forms_consumer_contract detects AcceptedBoundarySampleRefused, UnacceptedFormOrBoundAdmitted, MalformedOrResumeSamplePassed, UnexpectedErrorDispositionOrContext, and UnconsumedSingleUseRecoveryMismatch across faulty member implementations.
/// Arrange: faulty Evm ReferenceTestChainFormsPort instances (MemberFailure, AdmitOutOfBoundOrMalformed with OutsideDeclaredLimits and MalformedEncodingValueRefusal cases, WrongErrorDisposition, and DropRecoveredSingleUseOnError).
/// Act: invoke run_chain_forms_consumer_contract with proptest_cases = 1 on each faulty member.
/// Assert: each faulty member yields its exact whole expected ChainFormsConsumerContractError, and AcceptedBoundarySampleRefused preserves downcast_member_source::<SampleChainFormsMemberError>() intact.
#[test]
fn consumer_contract_detects_boundary_refusal_out_of_bound_admission_malformed_pass_and_recovery_violations()
 {
    // Arrange
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::TestRunner;

    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let expected_member_err =
        build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides::default());
    let params =
        build_chain_forms_consumer_contract_params(ChainFormsConsumerContractParamsOverrides {
            declaration: Some(EVM_CHAIN_FORMS_DECLARATION),
            proptest_cases: Some(1),
            ..ChainFormsConsumerContractParamsOverrides::default()
        });
    let member_refusing: Arc<dyn IChainFormsPort> =
        Arc::new(ReferenceTestChainFormsPort::with_fault(
            ChainFormsIdentifier::Evm,
            TestPortFaultMode::MemberFailure(expected_member_err.clone()),
        ));
    let member_admitting: Arc<dyn IChainFormsPort> =
        Arc::new(ReferenceTestChainFormsPort::with_fault(
            ChainFormsIdentifier::Evm,
            TestPortFaultMode::AdmitOutOfBoundOrMalformed,
        ));
    let member_wrong_disp: Arc<dyn IChainFormsPort> =
        Arc::new(ReferenceTestChainFormsPort::with_fault(
            ChainFormsIdentifier::Evm,
            TestPortFaultMode::WrongErrorDisposition,
        ));
    let member_drop_recovery: Arc<dyn IChainFormsPort> =
        Arc::new(ReferenceTestChainFormsPort::with_fault(
            ChainFormsIdentifier::Evm,
            TestPortFaultMode::DropRecoveredSingleUseOnError,
        ));

    let mut runner = TestRunner::deterministic();
    let malformed_compat = arb_malformed_compatibility_statement_product(
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
    )
    .new_tree(&mut runner)
    .expect("malformed compatibility tree")
    .current();
    let malformed_reg =
        build_chain_forms_consumer_regression_case(ChainFormsConsumerRegressionCaseOverrides {
            check: Some(ChainFormsConsumerContractCheck::MalformedEncodingValueRefusal),
            envelope: Some(ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::DerivePrincipal(DerivePrincipalInput::EvmAccount(
                    build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides {
                        compatibility_statement: Some(malformed_compat),
                        ..EvmPrincipalBindingInputOverrides::default()
                    }),
                )),
            )),
            ..ChainFormsConsumerRegressionCaseOverrides::default()
        });

    let bad_signed = arb_malformed_signed_intent_product(SignedIntentFormDescriptor::EvmEip712)
        .new_tree(&mut runner)
        .expect("malformed signed intent tree")
        .current();
    let recovery_reg =
        build_chain_forms_consumer_regression_case(ChainFormsConsumerRegressionCaseOverrides {
            check: Some(ChainFormsConsumerContractCheck::MalformedEncodingValueRefusal),
            operation_params: Some(ChainFormsOperationParams::ExtractSignedIntentTranscript(
                build_extract_signed_intent_transcript_params(
                    ExtractSignedIntentTranscriptParamsOverrides::default(),
                ),
            )),
            envelope: Some(ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::ExtractSignedIntentTranscript(
                    build_extract_signed_intent_transcript_input(
                        ExtractSignedIntentTranscriptInputOverrides {
                            signed_intent: Some(bad_signed),
                        },
                    ),
                ),
            )),
            expected_single_use_count: Some(1),
            ..ChainFormsConsumerRegressionCaseOverrides::default()
        });

    let expected_err_accepted_refused =
        ChainFormsConsumerContractError::AcceptedBoundarySampleRefused {
            check: ChainFormsConsumerContractCheck::AcceptedFormsAndBounds,
            identifier: ChainFormsIdentifier::Evm,
            operation: ChainFormsOperationKind::DerivePrincipal,
            source: ChainFormsError::new(ChainFormsErrorParams {
                context: ChainFormsErrorContext {
                    member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
                    operation: ChainFormsOperationKind::DerivePrincipal,
                    stage_key: ChainFormsStageKeyContext::Bound(stage_key),
                },
                classification: ChainFormsFailureClassification::PreEffectRecovered {
                    disposition: ChainFormsPreEffectDisposition::ValueRefusal,
                    cause: ChainFormsPreEffectCause::from_member_error(expected_member_err.clone()),
                    unconsumed_inputs: Vec::new(),
                },
            }),
        };
    let expected_err_wrong_disp =
        ChainFormsConsumerContractError::UnexpectedErrorDispositionOrContext {
            check: ChainFormsConsumerContractCheck::OutsideDeclaredLimits,
            identifier: ChainFormsIdentifier::Evm,
            operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
            expected_disposition: ChainFormsDisposition::ValueRefusal,
            actual_error: ChainFormsError::new(ChainFormsErrorParams {
                context: ChainFormsErrorContext {
                    member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
                    operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
                    stage_key: ChainFormsStageKeyContext::Bound(stage_key),
                },
                classification: ChainFormsFailureClassification::WithoutInputRecovery {
                    disposition: ChainFormsDisposition::SettledPostEffectFailure,
                    cause: ChainFormsErrorCause::RefusalDetail(
                        ChainFormsRefusalDetail::ReceiptFormRefusal {
                            expected_slot: ChainFormsInputSlot::IntentCallPayload,
                        },
                    ),
                },
            }),
        };
    let expected_err_recovery_mismatch =
        ChainFormsConsumerContractError::UnconsumedSingleUseRecoveryMismatch {
            check: ChainFormsConsumerContractCheck::MalformedEncodingValueRefusal,
            identifier: ChainFormsIdentifier::Evm,
            operation: ChainFormsOperationKind::ExtractSignedIntentTranscript,
            expected_inputs: 1,
            actual_error: ChainFormsError::new(ChainFormsErrorParams {
                context: ChainFormsErrorContext {
                    member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
                    operation: ChainFormsOperationKind::ExtractSignedIntentTranscript,
                    stage_key: ChainFormsStageKeyContext::Bound(stage_key),
                },
                classification: ChainFormsFailureClassification::WithoutInputRecovery {
                    disposition: ChainFormsDisposition::ValueRefusal,
                    cause: ChainFormsErrorCause::RefusalDetail(
                        ChainFormsRefusalDetail::ReceiptFormRefusal {
                            expected_slot: ChainFormsInputSlot::SignedIntent,
                        },
                    ),
                },
            }),
        };

    // Act
    let err_accepted_refused = run_chain_forms_consumer_contract(
        &build_chain_forms_consumer_contract_deps(
            Arc::clone(&member_refusing),
            ChainFormsConsumerContractDepsOverrides::default(),
        ),
        params,
        build_chain_forms_consumer_contract_payload(
            ChainFormsConsumerContractPayloadOverrides::default(),
        ),
    )
    .unwrap_err();
    let err_out_of_bound = run_chain_forms_consumer_contract(
        &build_chain_forms_consumer_contract_deps(
            Arc::clone(&member_admitting),
            ChainFormsConsumerContractDepsOverrides::default(),
        ),
        params,
        build_chain_forms_consumer_contract_payload(
            ChainFormsConsumerContractPayloadOverrides::default(),
        ),
    )
    .unwrap_err();
    let err_malformed_passed = run_chain_forms_consumer_contract(
        &build_chain_forms_consumer_contract_deps(
            member_admitting,
            ChainFormsConsumerContractDepsOverrides::default(),
        ),
        params,
        build_chain_forms_consumer_contract_payload(ChainFormsConsumerContractPayloadOverrides {
            regression_cases: Some(vec![malformed_reg]),
        }),
    )
    .unwrap_err();
    let err_wrong_disp = run_chain_forms_consumer_contract(
        &build_chain_forms_consumer_contract_deps(
            member_wrong_disp,
            ChainFormsConsumerContractDepsOverrides::default(),
        ),
        params,
        build_chain_forms_consumer_contract_payload(
            ChainFormsConsumerContractPayloadOverrides::default(),
        ),
    )
    .unwrap_err();
    let err_recovery_mismatch = run_chain_forms_consumer_contract(
        &build_chain_forms_consumer_contract_deps(
            member_drop_recovery,
            ChainFormsConsumerContractDepsOverrides::default(),
        ),
        params,
        build_chain_forms_consumer_contract_payload(ChainFormsConsumerContractPayloadOverrides {
            regression_cases: Some(vec![recovery_reg]),
        }),
    )
    .unwrap_err();

    // Assert
    assert_eq!(err_accepted_refused, expected_err_accepted_refused);
    if let ChainFormsConsumerContractError::AcceptedBoundarySampleRefused { ref source, .. } =
        err_accepted_refused
    {
        assert_eq!(
            source.downcast_member_source::<SampleChainFormsMemberError>(),
            Some(&expected_member_err)
        );
    }
    assert_eq!(
        err_out_of_bound,
        ChainFormsConsumerContractError::UnacceptedFormOrBoundAdmitted {
            check: ChainFormsConsumerContractCheck::OutsideDeclaredLimits,
            identifier: ChainFormsIdentifier::Evm,
            operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
        }
    );
    assert_eq!(
        err_malformed_passed,
        ChainFormsConsumerContractError::MalformedOrResumeSamplePassed {
            check: ChainFormsConsumerContractCheck::MalformedEncodingValueRefusal,
            identifier: ChainFormsIdentifier::Evm,
            operation: ChainFormsOperationKind::DerivePrincipal,
        }
    );
    assert_eq!(err_wrong_disp, expected_err_wrong_disp);
    assert_eq!(err_recovery_mismatch, expected_err_recovery_mismatch);
} // consumer_contract_detects_boundary_refusal_out_of_bound_admission_malformed_pass_and_recovery_violations

/// Covers: CR-09@v2, LC-13@v2, BRANCH-CONSUMER-CONTRACT-SUCCESS@v2
/// Contract: when declaration validates and proptest_cases >= 1, run_chain_forms_consumer_contract verifies persisted regressions, exact lower/upper bounds, unaccepted closed descriptor variants, out-of-bound values, shrinking arb_malformed_* encodings, and stateless ResumeByKey refusals with single-use recovery across both Evm and Pq.
/// Arrange: compliant Evm and Pq ReferenceTestChainFormsPort instances, persisted regression fixtures (AcceptedFormsAndBounds and StatelessResumeKeyMismatch), and proptest_cases = 1.
/// Act: invoke run_chain_forms_consumer_contract for EVM_CHAIN_FORMS_DECLARATION and PQ_CHAIN_FORMS_DECLARATION.
/// Assert: both runs succeed with matching identifier and cases_verified >= 15.
#[test]
fn consumer_contract_succeeds_across_persisted_regressions_bounds_malformed_and_resume_for_evm_and_pq()
 {
    // Arrange
    let evm_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Evm,
    ));
    let pq_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Pq,
    ));
    let evm_payload =
        build_chain_forms_consumer_contract_payload(ChainFormsConsumerContractPayloadOverrides {
            regression_cases: Some(vec![
                build_chain_forms_consumer_regression_case(
                    ChainFormsConsumerRegressionCaseOverrides::default(),
                ),
                build_chain_forms_consumer_regression_case(
                    ChainFormsConsumerRegressionCaseOverrides {
                        check: Some(ChainFormsConsumerContractCheck::StatelessResumeKeyMismatch),
                        envelope: Some(ChainFormsInvocationEnvelope::ResumeByKey),
                        ..ChainFormsConsumerRegressionCaseOverrides::default()
                    },
                ),
            ]),
        });

    // Act
    let evm_summary = run_chain_forms_consumer_contract(
        &build_chain_forms_consumer_contract_deps(
            evm_member,
            ChainFormsConsumerContractDepsOverrides::default(),
        ),
        build_chain_forms_consumer_contract_params(ChainFormsConsumerContractParamsOverrides {
            declaration: Some(EVM_CHAIN_FORMS_DECLARATION),
            proptest_cases: Some(1),
            ..ChainFormsConsumerContractParamsOverrides::default()
        }),
        evm_payload,
    )
    .expect("Evm consumer contract succeeds");
    let pq_summary = run_chain_forms_consumer_contract(
        &build_chain_forms_consumer_contract_deps(
            pq_member,
            ChainFormsConsumerContractDepsOverrides::default(),
        ),
        build_chain_forms_consumer_contract_params(ChainFormsConsumerContractParamsOverrides {
            declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
            proptest_cases: Some(1),
            ..ChainFormsConsumerContractParamsOverrides::default()
        }),
        build_chain_forms_consumer_contract_payload(
            ChainFormsConsumerContractPayloadOverrides::default(),
        ),
    )
    .expect("Pq consumer contract succeeds");

    // Assert
    assert_eq!(evm_summary.identifier, ChainFormsIdentifier::Evm);
    assert!(evm_summary.cases_verified >= 15);
    assert_eq!(pq_summary.identifier, ChainFormsIdentifier::Pq);
    assert!(pq_summary.cases_verified >= 15);
} // consumer_contract_succeeds_across_persisted_regressions_bounds_malformed_and_resume_for_evm_and_pq
