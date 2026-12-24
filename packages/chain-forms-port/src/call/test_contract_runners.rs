//! Unit tests for [`super::run_chain_forms_producer_contract`] and [`super::run_chain_forms_consumer_contract`] covering invalid declarations, zero `proptest_cases`, fault detections, persisted regression replay, and full seeded `Evm` and `Pq` contract runs.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    build_caip2_chain_id,
};
use protocol_products::key_commitment::{KeyCommitmentError, PqKeyCommitmentFormDescriptor};

use crate::declaration::{
    ChainFormsDeclarationError, ChainFormsDeclarationOverrides, ChainFormsIdentifier,
    ChainFormsOperationKind, ChainIntentTranscriptFormDescriptor,
    ChainUnsignedIntentInputFormsOverrides, ChainWordLayout, DeploymentAllocationSlotExpectation,
    EVM_CHAIN_FORMS_DECLARATION, PQ_CHAIN_FORMS_DECLARATION, build_chain_forms_declaration,
    build_chain_unsigned_intent_input_forms,
};
use crate::error::{
    ChainFormsError, ChainFormsErrorContext, ChainFormsErrorParams,
    ChainFormsFailureClassification, ChainFormsMemberContext, ChainFormsPreEffectCause,
    ChainFormsPreEffectDisposition, ChainFormsStageKeyContext, SampleChainFormsMemberError,
    SampleChainFormsMemberErrorOverrides, build_sample_chain_forms_member_error,
};
use crate::port::{
    ChainFormsInput, ChainFormsOperationParams, DerivePrincipalInput,
    DerivePrincipalParamsOverrides, EncodeUnsignedIntentTranscriptInputOverrides,
    EncodeUnsignedIntentTranscriptParamsOverrides, IChainFormsPort, IntentClaimVoucherAttachment,
    IntentDeploymentAllocationAttachment, IntentSingleUseAttachmentsOverrides,
    PqPrincipalBindingInputOverrides, build_derive_principal_params,
    build_encode_unsigned_intent_transcript_input, build_encode_unsigned_intent_transcript_params,
    build_intent_single_use_attachments, build_pq_principal_binding_input,
};

use super::interface_contract::{
    ChainFormsProducerContractCheck, ChainFormsProducerContractError, ChainFormsReceiptDecodeError,
};
use super::mock::{
    ChainFormsProducerContractDepsOverrides, ChainFormsProducerContractParamsOverrides,
    ChainFormsProducerContractPayloadOverrides, ChainFormsProducerRegressionCaseOverrides,
    build_chain_forms_producer_contract_deps, build_chain_forms_producer_contract_params,
    build_chain_forms_producer_contract_payload, build_chain_forms_producer_regression_case,
};
use super::run_chain_forms_producer_contract;
use super::test_fixture::{ReferenceTestChainFormsPort, TestPortFaultMode};

/// Covers: CR-09@v2, LC-13@v2, BRANCH-PRODUCER-CONTRACT-INVALID-DECLARATION-OR-PARAMS
/// Contract: run_chain_forms_producer_contract fails closed with InvalidMemberDeclaration when params.declaration.validate() fails, and fails closed with ZeroProptestCases when params.proptest_cases == 0.
/// Arrange: compliant Evm member, one tampered Evm declaration carrying PqWords512, and one valid Evm declaration with proptest_cases == 0.
/// Act: invoke run_chain_forms_producer_contract on both parameter sets.
/// Assert: tampered declaration returns InvalidMemberDeclaration and zero cases returns ZeroProptestCases.
#[test]
fn producer_contract_refuses_invalid_declaration_and_zero_proptest_cases() {
    // Arrange
    let member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Evm,
    ));
    let deps = build_chain_forms_producer_contract_deps(
        member,
        ChainFormsProducerContractDepsOverrides::default(),
    );
    let tampered_decl = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
        identifier: Some(ChainFormsIdentifier::Evm),
        word_layout: Some(ChainWordLayout::PqWords512),
        ..ChainFormsDeclarationOverrides::default()
    });

    // Act
    let bad_decl_err = run_chain_forms_producer_contract(
        &deps,
        build_chain_forms_producer_contract_params(ChainFormsProducerContractParamsOverrides {
            declaration: Some(tampered_decl),
            proptest_cases: Some(1),
            ..ChainFormsProducerContractParamsOverrides::default()
        }),
        build_chain_forms_producer_contract_payload(
            ChainFormsProducerContractPayloadOverrides::default(),
        ),
    )
    .unwrap_err();
    let zero_cases_err = run_chain_forms_producer_contract(
        &deps,
        build_chain_forms_producer_contract_params(ChainFormsProducerContractParamsOverrides {
            declaration: Some(EVM_CHAIN_FORMS_DECLARATION),
            proptest_cases: Some(0),
            ..ChainFormsProducerContractParamsOverrides::default()
        }),
        build_chain_forms_producer_contract_payload(
            ChainFormsProducerContractPayloadOverrides::default(),
        ),
    )
    .unwrap_err();

    // Assert
    assert_eq!(
        bad_decl_err,
        ChainFormsProducerContractError::InvalidMemberDeclaration {
            identifier: ChainFormsIdentifier::Evm,
            source: ChainFormsDeclarationError::InconsistentDeclaration {
                identifier: ChainFormsIdentifier::Evm,
            },
        }
    );
    assert_eq!(
        zero_cases_err,
        ChainFormsProducerContractError::ZeroProptestCases {
            identifier: ChainFormsIdentifier::Evm,
        }
    );
} // producer_contract_refuses_invalid_declaration_and_zero_proptest_cases

/// Covers: CR-09@v2, LC-13@v2, BRANCH-PRODUCER-CONTRACT-ACCEPTED-INPUT-REFUSED@v2, BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-OR-CUSTODY-VIOLATION
/// Contract: run_chain_forms_producer_contract detects AcceptedInputRefused when a member refuses an accepted input, and detects EmittedDescriptorMismatch, ReceiptConformanceFailed, SingleUseAttachmentLostOrMutated, and NonDeterministicOutputOrTxid across faulty member outputs.
/// Arrange: five faulty Pq ReferenceTestChainFormsPort instances (MemberFailure, WrongOutputDescriptor, ReceiptDecodeFailure, DropSingleUseAttachment with a persisted RegisterDeployment regression fixture carrying a 65-byte DeploymentId SingleUseWrapper, and NonDeterministicOutput).
/// Act: invoke run_chain_forms_producer_contract with proptest_cases = 1 on each faulty member.
/// Assert: each faulty member yields its exact whole expected ChainFormsProducerContractError, and AcceptedInputRefused preserves downcast_member_source::<SampleChainFormsMemberError>() intact.
#[test]
fn producer_contract_detects_refusals_descriptor_mismatches_receipt_failures_custody_loss_and_nondeterminism()
 {
    // Arrange
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let expected_member_err =
        build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides::default());
    let params =
        build_chain_forms_producer_contract_params(ChainFormsProducerContractParamsOverrides {
            declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
            proptest_cases: Some(1),
            ..ChainFormsProducerContractParamsOverrides::default()
        });
    let member_refusing: Arc<dyn IChainFormsPort> =
        Arc::new(ReferenceTestChainFormsPort::with_fault(
            ChainFormsIdentifier::Pq,
            TestPortFaultMode::MemberFailure(expected_member_err.clone()),
        ));
    let member_wrong_desc: Arc<dyn IChainFormsPort> =
        Arc::new(ReferenceTestChainFormsPort::with_fault(
            ChainFormsIdentifier::Pq,
            TestPortFaultMode::WrongOutputDescriptor,
        ));
    let member_bad_receipt: Arc<dyn IChainFormsPort> =
        Arc::new(ReferenceTestChainFormsPort::with_fault(
            ChainFormsIdentifier::Pq,
            TestPortFaultMode::ReceiptDecodeFailure,
        ));
    let member_drop_su: Arc<dyn IChainFormsPort> =
        Arc::new(ReferenceTestChainFormsPort::with_fault(
            ChainFormsIdentifier::Pq,
            TestPortFaultMode::DropSingleUseAttachment,
        ));
    let member_nondet: Arc<dyn IChainFormsPort> =
        Arc::new(ReferenceTestChainFormsPort::with_fault(
            ChainFormsIdentifier::Pq,
            TestPortFaultMode::NonDeterministicOutput,
        ));
    let mut alloc_bytes = vec![1_u8; VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES];
    alloc_bytes[1..].fill(0xD3);
    let alloc_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor(),
        material: SingleUseMaterial::Public(alloc_bytes),
    })
    .expect("valid deployment allocation wrapper");
    let pq_custody_reg =
        build_chain_forms_producer_regression_case(ChainFormsProducerRegressionCaseOverrides {
            check: Some(ChainFormsProducerContractCheck::UnsignedIntentDigest),
            operation_params: Some(ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
                build_encode_unsigned_intent_transcript_params(
                    EncodeUnsignedIntentTranscriptParamsOverrides {
                        input_forms: Some(build_chain_unsigned_intent_input_forms(
                            ChainUnsignedIntentInputFormsOverrides {
                                word_layout: Some(ChainWordLayout::PqWords512),
                                action_kind: Some(IntentActionKind::RegisterDeployment),
                                allocation_slot: Some(
                                    DeploymentAllocationSlotExpectation::SingleUseAllocation(
                                        DeploymentIdFormDescriptor::CanonicalBytes64,
                                    ),
                                ),
                                ..ChainUnsignedIntentInputFormsOverrides::default()
                            },
                        )),
                        expected_intent_transcript_form: Some(
                            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
                        ),
                        ..EncodeUnsignedIntentTranscriptParamsOverrides::default()
                    },
                ),
            )),
            input: Some(ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        caip2_chain_id: Some(build_caip2_chain_id(
                            Caip2ChainIdConstructorParamsOverrides {
                                namespace: Some(Caip2ChainNamespace::ChainPq),
                                chain_id: Some(512_001),
                            },
                        )),
                        action_kind: Some(IntentActionKind::RegisterDeployment),
                        single_use_attachments: Some(build_intent_single_use_attachments(
                            IntentSingleUseAttachmentsOverrides {
                                deployment_allocation: Some(
                                    IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                        alloc_wrapper,
                                    ),
                                ),
                                claim_voucher: Some(IntentClaimVoucherAttachment::Absent),
                            },
                        )),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                ),
            ))),
            ..ChainFormsProducerRegressionCaseOverrides::default()
        });
    let expected_err_refused = ChainFormsProducerContractError::AcceptedInputRefused {
        check: ChainFormsProducerContractCheck::PrincipalDerivation,
        identifier: ChainFormsIdentifier::Pq,
        operation: ChainFormsOperationKind::DerivePrincipal,
        source: ChainFormsError::new(ChainFormsErrorParams {
            context: ChainFormsErrorContext {
                member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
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
    let expected_err_receipt = ChainFormsProducerContractError::ReceiptConformanceFailed {
        check: ChainFormsProducerContractCheck::PrincipalDerivation,
        identifier: ChainFormsIdentifier::Pq,
        operation: ChainFormsOperationKind::DerivePrincipal,
        source: ChainFormsReceiptDecodeError::KeyAnchor(
            KeyCommitmentError::PqKeyCommitmentFormMismatch {
                expected_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
        ),
    };

    // Act
    let err_refused = run_chain_forms_producer_contract(
        &build_chain_forms_producer_contract_deps(
            member_refusing,
            ChainFormsProducerContractDepsOverrides::default(),
        ),
        params,
        build_chain_forms_producer_contract_payload(
            ChainFormsProducerContractPayloadOverrides::default(),
        ),
    )
    .unwrap_err();
    let err_desc = run_chain_forms_producer_contract(
        &build_chain_forms_producer_contract_deps(
            member_wrong_desc,
            ChainFormsProducerContractDepsOverrides::default(),
        ),
        params,
        build_chain_forms_producer_contract_payload(
            ChainFormsProducerContractPayloadOverrides::default(),
        ),
    )
    .unwrap_err();
    let err_receipt = run_chain_forms_producer_contract(
        &build_chain_forms_producer_contract_deps(
            member_bad_receipt,
            ChainFormsProducerContractDepsOverrides::default(),
        ),
        params,
        build_chain_forms_producer_contract_payload(
            ChainFormsProducerContractPayloadOverrides::default(),
        ),
    )
    .unwrap_err();
    let err_custody = run_chain_forms_producer_contract(
        &build_chain_forms_producer_contract_deps(
            member_drop_su,
            ChainFormsProducerContractDepsOverrides::default(),
        ),
        params,
        build_chain_forms_producer_contract_payload(ChainFormsProducerContractPayloadOverrides {
            regression_cases: Some(vec![pq_custody_reg]),
        }),
    )
    .unwrap_err();
    let err_nondet = run_chain_forms_producer_contract(
        &build_chain_forms_producer_contract_deps(
            member_nondet,
            ChainFormsProducerContractDepsOverrides::default(),
        ),
        params,
        build_chain_forms_producer_contract_payload(
            ChainFormsProducerContractPayloadOverrides::default(),
        ),
    )
    .unwrap_err();

    // Assert
    assert_eq!(err_refused, expected_err_refused);
    if let ChainFormsProducerContractError::AcceptedInputRefused { ref source, .. } = err_refused {
        assert_eq!(
            source.downcast_member_source::<SampleChainFormsMemberError>(),
            Some(&expected_member_err)
        );
    }
    assert_eq!(
        err_desc,
        ChainFormsProducerContractError::EmittedDescriptorMismatch {
            check: ChainFormsProducerContractCheck::PrincipalDerivation,
            identifier: ChainFormsIdentifier::Pq,
            operation: ChainFormsOperationKind::DerivePrincipal,
        }
    );
    assert_eq!(err_receipt, expected_err_receipt);
    assert_eq!(
        err_custody,
        ChainFormsProducerContractError::SingleUseAttachmentLostOrMutated {
            check: ChainFormsProducerContractCheck::UnsignedIntentDigest,
            identifier: ChainFormsIdentifier::Pq,
            operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
        }
    );
    assert_eq!(
        err_nondet,
        ChainFormsProducerContractError::NonDeterministicOutputOrTxid {
            check: ChainFormsProducerContractCheck::PrincipalDerivation,
            identifier: ChainFormsIdentifier::Pq,
            operation: ChainFormsOperationKind::DerivePrincipal,
        }
    );
} // producer_contract_detects_refusals_descriptor_mismatches_receipt_failures_custody_loss_and_nondeterminism

/// Covers: CR-09@v2, LC-13@v2, BRANCH-PRODUCER-CONTRACT-SUCCESS@v2
/// Contract: when declaration validates and proptest_cases >= 1, run_chain_forms_producer_contract replays persisted regression fixtures before cross-product-consistent seeded multi-sample verification across all accepted forms for both Evm and Pq and returns ChainFormsProducerContractSuccessReturn with checked cases_verified.
/// Arrange: compliant Evm and Pq ReferenceTestChainFormsPort instances (enforcing cross-product compatibility-statement, IC-09 admitted hash-card/release-set, RecipientPop registry_contract/pq_anchor, and ClaimEscrow chain_id invariants), persisted regression fixtures (including repeated checks), and proptest_cases = 8.
/// Act: invoke run_chain_forms_producer_contract for EVM_CHAIN_FORMS_DECLARATION and PQ_CHAIN_FORMS_DECLARATION.
/// Assert: both runs succeed with matching identifier, Evm cases_verified >= 42, and Pq cases_verified >= 41.
#[test]
fn producer_contract_succeeds_across_persisted_regressions_and_seeded_samples_for_evm_and_pq() {
    // Arrange
    let evm_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Evm,
    ));
    let pq_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Pq,
    ));
    let evm_payload =
        build_chain_forms_producer_contract_payload(ChainFormsProducerContractPayloadOverrides {
            regression_cases: Some(vec![
                build_chain_forms_producer_regression_case(
                    ChainFormsProducerRegressionCaseOverrides::default(),
                ),
                build_chain_forms_producer_regression_case(
                    ChainFormsProducerRegressionCaseOverrides::default(),
                ),
            ]),
        });
    let pq_reg =
        build_chain_forms_producer_regression_case(ChainFormsProducerRegressionCaseOverrides {
            check: Some(ChainFormsProducerContractCheck::PrincipalDerivation),
            operation_params: Some(ChainFormsOperationParams::DerivePrincipal(
                build_derive_principal_params(DerivePrincipalParamsOverrides {
                    expected_identity_form: Some(ChainFormsIdentifier::Pq.identity_form()),
                    ..DerivePrincipalParamsOverrides::default()
                }),
            )),
            input: Some(ChainFormsInput::DerivePrincipal(
                DerivePrincipalInput::PqNativePrincipal(build_pq_principal_binding_input(
                    PqPrincipalBindingInputOverrides::default(),
                )),
            )),
            ..ChainFormsProducerRegressionCaseOverrides::default()
        });

    // Act
    let evm_summary = run_chain_forms_producer_contract(
        &build_chain_forms_producer_contract_deps(
            evm_member,
            ChainFormsProducerContractDepsOverrides::default(),
        ),
        build_chain_forms_producer_contract_params(ChainFormsProducerContractParamsOverrides {
            declaration: Some(EVM_CHAIN_FORMS_DECLARATION),
            proptest_cases: Some(8),
            ..ChainFormsProducerContractParamsOverrides::default()
        }),
        evm_payload,
    )
    .expect("Evm producer contract succeeds");
    let pq_summary = run_chain_forms_producer_contract(
        &build_chain_forms_producer_contract_deps(
            pq_member,
            ChainFormsProducerContractDepsOverrides::default(),
        ),
        build_chain_forms_producer_contract_params(ChainFormsProducerContractParamsOverrides {
            declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
            proptest_cases: Some(8),
            ..ChainFormsProducerContractParamsOverrides::default()
        }),
        build_chain_forms_producer_contract_payload(ChainFormsProducerContractPayloadOverrides {
            regression_cases: Some(vec![pq_reg]),
        }),
    )
    .expect("Pq producer contract succeeds");

    // Assert
    assert_eq!(evm_summary.identifier, ChainFormsIdentifier::Evm);
    assert!(evm_summary.cases_verified >= 42);
    assert_eq!(pq_summary.identifier, ChainFormsIdentifier::Pq);
    assert!(pq_summary.cases_verified >= 41);
} // producer_contract_succeeds_across_persisted_regressions_and_seeded_samples_for_evm_and_pq
