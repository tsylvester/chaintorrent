//! Unit tests for post-dispatch output-form/commit-receipt/author-secret/verified-binding fail-closed verification, closed contract-check spellings, contract-error `Display` and `Error::source`, and `DeliveryProofReferencePort` execution and fault modes.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceiptOverrides, build_single_use_commit_receipt,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementsError,
};
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use crate::declaration::{
    DeliveryProofCrossSlotRelation, DeliveryProofIdentifier, DeliveryProofInputSlot,
    DeliveryProofMemberDeclarationOverrides, DeliveryProofOperationKind,
    DeliveryProofStagePlanParamsOverrides, build_delivery_proof_member_declaration,
    build_delivery_proof_stage_plan_params,
};
use crate::error::{
    DeliveryProofDisposition, DeliveryProofErrorOverrides, DeliveryProofFailureEnvelope,
    DeliveryProofSlotFormDescriptor, DeliveryProofUnconsumedInputs, build_delivery_proof_error,
};
use crate::port::{
    IDeliveryProofPort, ProveMintOutputOverrides, ProveMintParams, ProveMintPayload,
    ProveMintPortFuture, ProveTransferOutputOverrides, ProveTransferParams, ProveTransferPayload,
    ProveTransferPortFuture, VerifiedDeliveryBindingOverrides, VerifyDeliveryOutputOverrides,
    VerifyDeliveryParams, VerifyDeliveryPayload, VerifyDeliveryPortFuture, build_prove_mint_output,
    build_prove_transfer_output, build_verified_delivery_binding, build_verify_delivery_output,
};

use super::mock::block_on_future;
use super::{
    DeliveryProofCallCaseOverrides, DeliveryProofCallDepsOverrides,
    DeliveryProofCallParamsOverrides, DeliveryProofConsumerContractCheck,
    DeliveryProofConsumerContractError, DeliveryProofContractRegressionCaseOverrides,
    DeliveryProofProducerContractCheck, DeliveryProofProducerContractError,
    DeliveryProofReferenceFaultMode, DeliveryProofReferencePortConstructorParamsOverrides,
    DeliveryProofRegisteredMemberOverrides, build_delivery_proof_call_case,
    build_delivery_proof_call_deps, build_delivery_proof_call_params,
    build_delivery_proof_contract_regression_case, build_delivery_proof_reference_port,
    build_delivery_proof_registered_member, call_delivery_proof,
};

struct BadCommitAndBindingPort;

impl IDeliveryProofPort for BadCommitAndBindingPort {
    fn prove_mint<'a>(
        &'a self,
        _params: ProveMintParams,
        payload: ProveMintPayload,
    ) -> ProveMintPortFuture<'a> {
        drop(payload);
        Box::pin(async {
            let witness_form = build_prove_mint_output(ProveMintOutputOverrides::default())
                .witness_commit_receipt
                .form_descriptor;
            Ok(build_prove_mint_output(ProveMintOutputOverrides {
                witness_commit_receipt: Some(build_single_use_commit_receipt(
                    SingleUseCommitReceiptOverrides {
                        form_descriptor: Some(witness_form),
                        commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
                    },
                )),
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
        _payload: VerifyDeliveryPayload,
    ) -> VerifyDeliveryPortFuture<'a> {
        Box::pin(async {
            let bad_binding = build_verified_delivery_binding(VerifiedDeliveryBindingOverrides {
                purpose: Some(DeliveryPurpose::Resale),
                ..Default::default()
            });
            Ok(build_verify_delivery_output(
                VerifyDeliveryOutputOverrides {
                    statement_form: None,
                    proof_form: None,
                    binding: Some(Box::new(bad_binding)),
                },
            ))
        })
    }
}

/// Covers: CD-01@v3, CD-02@v3, CR-09@v3, BRANCH-CALL-EMITTED-OUTPUT-FORM-MISMATCH@v3
/// Contract: call_delivery_proof refuses post-dispatch member outputs fail-closed when emitted proof form, single-use OutputEmission commit receipt, transfer author-secret provenance, or VerifiedDeliveryBinding contradicts accepted_forms, returning ValueRefusal with ReceiptFormRefusal and empty unconsumed inputs.
/// Arrange: registries wired to DeliveryProofReferencePort under MismatchedEmittedProofForm and MismatchedAuthorSecretUsage plus BadCommitAndBindingPort injecting DurableStoreCustody witness receipt and mismatched Resale purpose on a Mint VerifyDeliveryOutput.
/// Act: invoke call_delivery_proof across ProveMint (mismatched proof form and DurableStoreCustody receipt), ProveTransfer (mismatched author-secret usage), and Verify (contradicting VerifiedDeliveryBinding purpose).
/// Assert: all four calls resolve to Err(DeliveryProofError) matching the whole expected ReceiptForm refusal under ValueRefusal with empty unconsumed inputs.
#[test]
fn call_delivery_proof_refuses_non_conforming_emitted_outputs_receipts_and_bindings_fail_closed() {
    // Arrange
    let decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides::default());

    let mut bad_proof_map = BTreeMap::new();
    bad_proof_map.insert(
        DeliveryProofIdentifier::Lnp22VeCat5,
        build_delivery_proof_registered_member(
            Box::new(build_delivery_proof_reference_port(
                DeliveryProofReferencePortConstructorParamsOverrides {
                    declaration: Some(decl.clone()),
                    fault_mode: Some(DeliveryProofReferenceFaultMode::MismatchedEmittedProofForm),
                },
            )),
            DeliveryProofRegisteredMemberOverrides {
                declaration: Some(decl.clone()),
            },
        ),
    );
    let bad_proof_deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides {
        members: Some(bad_proof_map),
    });
    let mint_case_1 = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides::default());
    let expected_proof_mismatch_err = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(mint_case_1.params.error_context()),
        envelope: Some(DeliveryProofFailureEnvelope::ReceiptForm {
            expected_slot: DeliveryProofInputSlot::DeliveryProof,
            violated_relation: Some(DeliveryProofCrossSlotRelation::StatementAndProofBinding),
            expected_form: Some(DeliveryProofSlotFormDescriptor::DeliveryProof(
                DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
            )),
            actual_form: Some(DeliveryProofSlotFormDescriptor::DeliveryProof(
                DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
            )),
            unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
        }),
    });

    let mut bad_author_map = BTreeMap::new();
    bad_author_map.insert(
        DeliveryProofIdentifier::Lnp22VeCat5,
        build_delivery_proof_registered_member(
            Box::new(build_delivery_proof_reference_port(
                DeliveryProofReferencePortConstructorParamsOverrides {
                    declaration: Some(decl.clone()),
                    fault_mode: Some(DeliveryProofReferenceFaultMode::MismatchedAuthorSecretUsage),
                },
            )),
            DeliveryProofRegisteredMemberOverrides {
                declaration: Some(decl.clone()),
            },
        ),
    );
    let bad_author_deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides {
        members: Some(bad_author_map),
    });
    let transfer_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: Some(build_delivery_proof_call_params(
            DeliveryProofCallParamsOverrides {
                identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
                plan_params: Some(build_delivery_proof_stage_plan_params(
                    DeliveryProofStagePlanParamsOverrides {
                        operation: Some(DeliveryProofOperationKind::ProveTransfer),
                        purpose: Some(DeliveryPurpose::Resale),
                        ..Default::default()
                    },
                )),
            },
        )),
        payload: None,
    });
    let expected_author_err = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(transfer_case.params.error_context()),
        envelope: Some(DeliveryProofFailureEnvelope::ReceiptForm {
            expected_slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
            violated_relation: Some(
                DeliveryProofCrossSlotRelation::AuthorSecretPreviousEnvelopeConsistency,
            ),
            expected_form: None,
            actual_form: Some(DeliveryProofSlotFormDescriptor::AuthorEnvelopeSecretKey(
                EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
            )),
            unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
        }),
    });

    let mut bad_receipt_map = BTreeMap::new();
    bad_receipt_map.insert(
        DeliveryProofIdentifier::Lnp22VeCat5,
        build_delivery_proof_registered_member(
            Box::new(BadCommitAndBindingPort),
            DeliveryProofRegisteredMemberOverrides {
                declaration: Some(decl),
            },
        ),
    );
    let bad_receipt_deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides {
        members: Some(bad_receipt_map),
    });
    let mint_case_2 = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides::default());
    let verify_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: Some(build_delivery_proof_call_params(
            DeliveryProofCallParamsOverrides {
                identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
                plan_params: Some(build_delivery_proof_stage_plan_params(
                    DeliveryProofStagePlanParamsOverrides {
                        operation: Some(DeliveryProofOperationKind::Verify),
                        purpose: Some(DeliveryPurpose::Mint),
                        ..Default::default()
                    },
                )),
            },
        )),
        payload: None,
    });

    // Act
    let proof_err = block_on_future(call_delivery_proof(
        &bad_proof_deps,
        mint_case_1.params,
        mint_case_1.payload,
    ))
    .expect_err("mismatched emitted proof form must refuse");
    let author_err = block_on_future(call_delivery_proof(
        &bad_author_deps,
        transfer_case.params,
        transfer_case.payload,
    ))
    .expect_err("mismatched author secret usage must refuse");
    let receipt_err = block_on_future(call_delivery_proof(
        &bad_receipt_deps,
        mint_case_2.params,
        mint_case_2.payload,
    ))
    .expect_err("DurableStoreCustody witness receipt must refuse");
    let binding_err = block_on_future(call_delivery_proof(
        &bad_receipt_deps,
        verify_case.params,
        verify_case.payload,
    ))
    .expect_err("contradicting VerifiedDeliveryBinding purpose must refuse");

    // Assert
    let expected_witness_form = build_prove_mint_output(ProveMintOutputOverrides::default())
        .witness_commit_receipt
        .form_descriptor;
    let expected_receipt_err = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(mint_case_2.params.error_context()),
        envelope: Some(DeliveryProofFailureEnvelope::ReceiptForm {
            expected_slot: DeliveryProofInputSlot::SingleUseWitness,
            violated_relation: Some(
                DeliveryProofCrossSlotRelation::WitnessCredentialAndOriginAgreement,
            ),
            expected_form: Some(DeliveryProofSlotFormDescriptor::SingleUseCustody(
                expected_witness_form,
            )),
            actual_form: Some(DeliveryProofSlotFormDescriptor::SingleUseCustody(
                expected_witness_form,
            )),
            unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
        }),
    });
    let expected_binding_err = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(verify_case.params.error_context()),
        envelope: Some(DeliveryProofFailureEnvelope::ReceiptForm {
            expected_slot: DeliveryProofInputSlot::DeliveryStatement,
            violated_relation: Some(DeliveryProofCrossSlotRelation::StatementAndProofBinding),
            expected_form: Some(DeliveryProofSlotFormDescriptor::DeliveryStatement(
                protocol_products::delivery_statements::DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
            )),
            actual_form: Some(DeliveryProofSlotFormDescriptor::DeliveryStatement(
                protocol_products::delivery_statements::DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
            )),
            unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
        }),
    });
    assert_eq!(proof_err, expected_proof_mismatch_err);
    assert!(proof_err.into_unconsumed_inputs().is_empty());
    assert_eq!(author_err, expected_author_err);
    assert!(author_err.into_unconsumed_inputs().is_empty());
    assert_eq!(receipt_err, expected_receipt_err);
    assert!(receipt_err.into_unconsumed_inputs().is_empty());
    assert_eq!(binding_err, expected_binding_err);
    assert!(binding_err.into_unconsumed_inputs().is_empty());
} // call_delivery_proof_refuses_non_conforming_emitted_outputs_receipts_and_bindings_fail_closed

/// Covers: CR-09@v3, BRANCH-CONTRACT-IDENTIFIER-SPELLING
/// Contract: DeliveryProofReferenceFaultMode::name, DeliveryProofProducerContractCheck::name, and DeliveryProofConsumerContractCheck::name map every closed variant to its distinct canonical lowercase snake-case spelling.
/// Arrange: ALL arrays for DeliveryProofReferenceFaultMode, DeliveryProofProducerContractCheck, and DeliveryProofConsumerContractCheck.
/// Act: project name() across every variant in all three sets.
/// Assert: projected spellings match exact canonical names and each set's spellings have 100% unique cardinality.
#[test]
fn contract_and_fault_closed_sets_map_to_distinct_canonical_snake_case_spellings() {
    // Arrange
    let fault_names: Vec<&'static str> = DeliveryProofReferenceFaultMode::ALL
        .into_iter()
        .map(DeliveryProofReferenceFaultMode::name)
        .collect();
    let producer_names: Vec<&'static str> = DeliveryProofProducerContractCheck::ALL
        .into_iter()
        .map(DeliveryProofProducerContractCheck::name)
        .collect();
    let consumer_names: Vec<&'static str> = DeliveryProofConsumerContractCheck::ALL
        .into_iter()
        .map(DeliveryProofConsumerContractCheck::name)
        .collect();

    // Act
    let unique_faults: BTreeSet<&'static str> = fault_names.iter().copied().collect();
    let unique_producer: BTreeSet<&'static str> = producer_names.iter().copied().collect();
    let unique_consumer: BTreeSet<&'static str> = consumer_names.iter().copied().collect();

    // Assert
    assert_eq!(
        fault_names,
        vec![
            "canonical",
            "pre_effect_member_failure",
            "value_refusal_member_failure",
            "mismatched_emitted_proof_form",
            "mismatched_author_secret_usage",
        ]
    );
    assert_eq!(
        producer_names,
        vec![
            "persisted_regression_replay",
            "prove_mint_emitted_form_and_receipt",
            "prove_transfer_emitted_form_and_receipt",
            "verify_emitted_binding",
        ]
    );
    assert_eq!(
        consumer_names,
        vec![
            "persisted_regression_replay",
            "accepted_forms_succeed",
            "unaccepted_descriptor_variants_refused",
            "wrapper_bounds_enforced",
            "malformed_encoding_and_cross_slot_value_refusal",
        ]
    );
    assert_eq!(
        unique_faults.len(),
        DeliveryProofReferenceFaultMode::ALL.len()
    );
    assert_eq!(
        unique_producer.len(),
        DeliveryProofProducerContractCheck::ALL.len()
    );
    assert_eq!(
        unique_consumer.len(),
        DeliveryProofConsumerContractCheck::ALL.len()
    );
} // contract_and_fault_closed_sets_map_to_distinct_canonical_snake_case_spellings

/// Covers: CR-09@v3, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: Display and std::error::Error::source on DeliveryProofProducerContractError and DeliveryProofConsumerContractError render secret-free canonical member, check, slot, disposition, and regression details, delegating source() to Some(source) on DeliveryProofProducerContractError::DeliveryStatements and None on every other variant.
/// Arrange: all six DeliveryProofProducerContractError variants and all eight DeliveryProofConsumerContractError variants constructed over canonical regression fixtures.
/// Act: render Display text and query Error::source() on every variant.
/// Assert: DeliveryStatements returns Some(&DeliveryStatementsError::ZeroChainId), every other producer and consumer error variant returns None from source(), and every rendered string names the canonical member, check, slot, or disposition spelling.
#[test]
fn producer_and_consumer_contract_errors_format_secret_free_diagnostics_and_delegate_source() {
    // Arrange
    let reg = Box::new(build_delivery_proof_contract_regression_case(
        DeliveryProofContractRegressionCaseOverrides {
            corrupted_slot: Some(Some(DeliveryProofInputSlot::ParameterSet)),
            ..Default::default()
        },
    ));
    let inner_ds = DeliveryStatementsError::ZeroChainId;
    let producer_variants = [
        DeliveryProofProducerContractError::UnregisteredTargetMember {
            identifier: DeliveryProofIdentifier::Lnp22VeCat5,
        },
        DeliveryProofProducerContractError::ZeroCasesPerAdmittedStage,
        DeliveryProofProducerContractError::ProducerCallRefused {
            check: DeliveryProofProducerContractCheck::ProveMintEmittedFormAndReceipt,
            minimized_regression: reg.clone(),
            disposition: DeliveryProofDisposition::ValueRefusal,
        },
        DeliveryProofProducerContractError::EmittedOutputFormViolation {
            check: DeliveryProofProducerContractCheck::ProveTransferEmittedFormAndReceipt,
            minimized_regression: reg.clone(),
        },
        DeliveryProofProducerContractError::DeliveryStatements {
            check: DeliveryProofProducerContractCheck::VerifyEmittedBinding,
            minimized_regression: reg.clone(),
            source: inner_ds.clone(),
        },
        DeliveryProofProducerContractError::VerifiedBindingMismatch {
            check: DeliveryProofProducerContractCheck::PersistedRegressionReplay,
            minimized_regression: reg.clone(),
        },
    ];
    let consumer_variants = [
        DeliveryProofConsumerContractError::UnregisteredTargetMember {
            identifier: DeliveryProofIdentifier::Lnp22VeCat3,
        },
        DeliveryProofConsumerContractError::ZeroCasesPerCheck,
        DeliveryProofConsumerContractError::AcceptedInputRefused {
            check: DeliveryProofConsumerContractCheck::AcceptedFormsSucceed,
            minimized_regression: reg.clone(),
            disposition: DeliveryProofDisposition::PreEffectFailure,
        },
        DeliveryProofConsumerContractError::UnacceptedDescriptorAccepted {
            check: DeliveryProofConsumerContractCheck::UnacceptedDescriptorVariantsRefused,
            minimized_regression: reg.clone(),
            slot: DeliveryProofInputSlot::ParameterSet,
        },
        DeliveryProofConsumerContractError::OutOfBoundsWrapperAccepted {
            check: DeliveryProofConsumerContractCheck::WrapperBoundsEnforced,
            minimized_regression: reg.clone(),
            slot: DeliveryProofInputSlot::SingleUseWitness,
        },
        DeliveryProofConsumerContractError::MalformedOrMismatchedInputAccepted {
            check: DeliveryProofConsumerContractCheck::MalformedEncodingAndCrossSlotValueRefusal,
            minimized_regression: reg.clone(),
            slot: DeliveryProofInputSlot::DeliveryProof,
        },
        DeliveryProofConsumerContractError::UnexpectedRefusalDisposition {
            check: DeliveryProofConsumerContractCheck::PersistedRegressionReplay,
            minimized_regression: reg.clone(),
            actual_disposition: DeliveryProofDisposition::AmbiguousInFlightFailure,
        },
        DeliveryProofConsumerContractError::MissingSingleUseInputRecovery {
            check: DeliveryProofConsumerContractCheck::MalformedEncodingAndCrossSlotValueRefusal,
            minimized_regression: reg,
        },
    ];

    // Act
    let ds_source = producer_variants[4]
        .source()
        .and_then(|err| err.downcast_ref::<DeliveryStatementsError>());

    // Assert
    assert_eq!(ds_source, Some(&inner_ds));
    for (idx, variant) in producer_variants.iter().enumerate() {
        let text = variant.to_string();
        assert!(!text.is_empty());
        if idx != 4 {
            assert!(variant.source().is_none());
        }
    }
    assert!(producer_variants[0].to_string().contains("lnp22_ve_cat5"));
    assert!(producer_variants[2].to_string().contains("value_refusal"));
    for variant in &consumer_variants {
        let text = variant.to_string();
        assert!(!text.is_empty());
        assert!(variant.source().is_none());
    }
    assert!(consumer_variants[3].to_string().contains("parameter_set"));
    assert!(
        consumer_variants[6]
            .to_string()
            .contains("ambiguous_in_flight_failure")
    );
} // producer_and_consumer_contract_errors_format_secret_free_diagnostics_and_delegate_source
