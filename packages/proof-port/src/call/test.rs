//! Unit tests for closed-set and parameter `Ord` total ordering, `DeliveryProofCallParams::error_context`, secret-free `Debug` / `Display` rendering, payload projections, single-use move recovery, and test-only constant-time equality.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialForm, ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor,
};

use crate::declaration::{
    DeliveryProofIdentifier, DeliveryProofInputSlot, DeliveryProofMemberDeclarationOverrides,
    DeliveryProofOperationKind, DeliveryProofStagePlanParamsOverrides,
    build_delivery_proof_member_declaration, build_delivery_proof_stage_plan_params,
};
use crate::error::{
    DeliveryProofErrorContext, DeliveryProofUnconsumedInputDescriptors,
    DeliveryProofUnconsumedInputs, DeliveryProofUnconsumedInputsOverrides,
    build_delivery_proof_unconsumed_inputs,
};
use crate::port::DeliveryProofInvocationEnvelope;

use super::{
    BuildValidEnvelopeParamsOverrides, BuildValidEnvelopePayloadOverrides,
    DeliveryProofCallDepsOverrides, DeliveryProofCallParams, DeliveryProofCallParamsOverrides,
    DeliveryProofCallPayloadOverrides, DeliveryProofConsumerContractCheck,
    DeliveryProofConsumerContractDepsOverrides, DeliveryProofConsumerContractParamsOverrides,
    DeliveryProofConsumerContractSuccessReturnOverrides,
    DeliveryProofContractRegressionCaseOverrides, DeliveryProofProducerContractCheck,
    DeliveryProofProducerContractDepsOverrides, DeliveryProofProducerContractParamsOverrides,
    DeliveryProofProducerContractSuccessReturnOverrides, DeliveryProofReferenceFaultMode,
    DeliveryProofReferencePortConstructorParamsOverrides, DeliveryProofRegisteredMemberOverrides,
    IDeliveryProofValidSampleSource, ProtocolProductsValidSampleSource,
    build_build_valid_envelope_params, build_build_valid_envelope_payload,
    build_delivery_proof_call_deps, build_delivery_proof_call_params,
    build_delivery_proof_call_payload, build_delivery_proof_consumer_contract_deps,
    build_delivery_proof_consumer_contract_params,
    build_delivery_proof_consumer_contract_success_return,
    build_delivery_proof_contract_regression_case, build_delivery_proof_producer_contract_deps,
    build_delivery_proof_producer_contract_params,
    build_delivery_proof_producer_contract_success_return, build_delivery_proof_reference_port,
    build_delivery_proof_registered_member,
};

/// Covers: CR-09@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: DeliveryProofReferenceFaultMode::ALL, DeliveryProofProducerContractCheck::ALL, DeliveryProofConsumerContractCheck::ALL, and structured call/contract parameter and return records sort deterministically in declared variant and field order under Ord and BTreeSet.
/// Arrange: reversed ALL slices for the three closed sets plus distinct pairs of DeliveryProofCallParams, BuildValidEnvelopeParams, BuildValidEnvelopePayload, DeliveryProofContractRegressionCase, DeliveryProofProducerContractParams, DeliveryProofProducerContractSuccessReturn, DeliveryProofConsumerContractParams, and DeliveryProofConsumerContractSuccessReturn differing in individual fields.
/// Act: collect reversed ALL slices into BTreeSet and compare structured parameter and return records under Ord and BTreeSet.
/// Assert: every closed set's BTreeSet iteration matches ALL in strictly ascending order, and every structured record orders deterministically by its declared fields.
#[test]
fn closed_sets_and_contract_parameter_records_order_deterministically_in_btreeset() {
    // Arrange
    let mut reversed_faults = DeliveryProofReferenceFaultMode::ALL;
    reversed_faults.reverse();
    let mut reversed_producer_checks = DeliveryProofProducerContractCheck::ALL;
    reversed_producer_checks.reverse();
    let mut reversed_consumer_checks = DeliveryProofConsumerContractCheck::ALL;
    reversed_consumer_checks.reverse();

    let call_params_low = build_delivery_proof_call_params(DeliveryProofCallParamsOverrides {
        identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
        ..Default::default()
    });
    let call_params_high = build_delivery_proof_call_params(DeliveryProofCallParamsOverrides {
        identifier: Some(DeliveryProofIdentifier::Lnp22VeCat3),
        ..Default::default()
    });

    let env_params_low = build_build_valid_envelope_params(BuildValidEnvelopeParamsOverrides {
        identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
        ..Default::default()
    });
    let env_params_high = build_build_valid_envelope_params(BuildValidEnvelopeParamsOverrides {
        identifier: Some(DeliveryProofIdentifier::Lnp22VeCat3),
        ..Default::default()
    });

    let env_payload_low = build_build_valid_envelope_payload(BuildValidEnvelopePayloadOverrides {
        sample_seed: Some(1_u64),
    });
    let env_payload_high = build_build_valid_envelope_payload(BuildValidEnvelopePayloadOverrides {
        sample_seed: Some(2_u64),
    });

    let reg_low = build_delivery_proof_contract_regression_case(
        DeliveryProofContractRegressionCaseOverrides {
            corrupted_slot: Some(None),
            ..Default::default()
        },
    );
    let reg_high = build_delivery_proof_contract_regression_case(
        DeliveryProofContractRegressionCaseOverrides {
            corrupted_slot: Some(Some(DeliveryProofInputSlot::ParameterSet)),
            ..Default::default()
        },
    );

    let prod_params_low = build_delivery_proof_producer_contract_params(
        DeliveryProofProducerContractParamsOverrides {
            cases_per_admitted_stage: Some(1_u32),
            ..Default::default()
        },
    );
    let prod_params_high = build_delivery_proof_producer_contract_params(
        DeliveryProofProducerContractParamsOverrides {
            cases_per_admitted_stage: Some(3_u32),
            ..Default::default()
        },
    );

    let prod_ret_low = build_delivery_proof_producer_contract_success_return(
        DeliveryProofProducerContractSuccessReturnOverrides {
            verified_outputs: Some(2_usize),
            ..Default::default()
        },
    );
    let prod_ret_high = build_delivery_proof_producer_contract_success_return(
        DeliveryProofProducerContractSuccessReturnOverrides {
            verified_outputs: Some(5_usize),
            ..Default::default()
        },
    );

    let cons_params_low = build_delivery_proof_consumer_contract_params(
        DeliveryProofConsumerContractParamsOverrides {
            cases_per_check: Some(1_u32),
            ..Default::default()
        },
    );
    let cons_params_high = build_delivery_proof_consumer_contract_params(
        DeliveryProofConsumerContractParamsOverrides {
            cases_per_check: Some(4_u32),
            ..Default::default()
        },
    );

    let cons_ret_low = build_delivery_proof_consumer_contract_success_return(
        DeliveryProofConsumerContractSuccessReturnOverrides {
            malformed_cases_refused: Some(2_usize),
            ..Default::default()
        },
    );
    let cons_ret_high = build_delivery_proof_consumer_contract_success_return(
        DeliveryProofConsumerContractSuccessReturnOverrides {
            malformed_cases_refused: Some(7_usize),
            ..Default::default()
        },
    );

    // Act
    let fault_set: BTreeSet<DeliveryProofReferenceFaultMode> =
        reversed_faults.into_iter().collect();
    let producer_check_set: BTreeSet<DeliveryProofProducerContractCheck> =
        reversed_producer_checks.into_iter().collect();
    let consumer_check_set: BTreeSet<DeliveryProofConsumerContractCheck> =
        reversed_consumer_checks.into_iter().collect();
    let call_params_set: BTreeSet<DeliveryProofCallParams> =
        [call_params_high, call_params_low].into_iter().collect();

    // Assert
    for window in DeliveryProofReferenceFaultMode::ALL.windows(2) {
        assert!(window[0] < window[1]);
    }
    for window in DeliveryProofProducerContractCheck::ALL.windows(2) {
        assert!(window[0] < window[1]);
    }
    for window in DeliveryProofConsumerContractCheck::ALL.windows(2) {
        assert!(window[0] < window[1]);
    }
    assert_eq!(
        fault_set.into_iter().collect::<Vec<_>>(),
        DeliveryProofReferenceFaultMode::ALL
    );
    assert_eq!(
        producer_check_set.into_iter().collect::<Vec<_>>(),
        DeliveryProofProducerContractCheck::ALL
    );
    assert_eq!(
        consumer_check_set.into_iter().collect::<Vec<_>>(),
        DeliveryProofConsumerContractCheck::ALL
    );
    assert_eq!(
        call_params_set.into_iter().collect::<Vec<_>>(),
        vec![call_params_low, call_params_high]
    );
    assert!(env_params_low < env_params_high);
    assert!(env_payload_low < env_payload_high);
    assert!(reg_low < reg_high);
    assert!(prod_params_low < prod_params_high);
    assert!(prod_ret_low < prod_ret_high);
    assert!(cons_params_low < cons_params_high);
    assert!(cons_ret_low < cons_ret_high);
} // closed_sets_and_contract_parameter_records_order_deterministically_in_btreeset

/// Covers: CR-09@v3, BRANCH-CALL-PARAMS-ERROR-CONTEXT
/// Contract: DeliveryProofCallParams::error_context populates all four closed-identifier stage context fields without allocation.
/// Arrange: DeliveryProofCallParams for DualLnp22SchnorrBls12_381 ProveTransfer Resale AlternativeDConjunctiveRegimeA.
/// Act: evaluate params.error_context().
/// Assert: member_identifier, operation, purpose, and verifier_form all equal the arranged Some(...) stage identifiers.
#[test]
fn call_params_error_context_populates_all_four_stage_fields() {
    // Arrange
    let plan_params =
        build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
            operation: Some(DeliveryProofOperationKind::ProveTransfer),
            purpose: Some(DeliveryPurpose::Resale),
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
            credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
        });
    let params = build_delivery_proof_call_params(DeliveryProofCallParamsOverrides {
        identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
        plan_params: Some(plan_params),
    });

    // Act
    let context = params.error_context();

    // Assert
    assert_eq!(
        context,
        DeliveryProofErrorContext {
            member_identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
            operation: Some(DeliveryProofOperationKind::ProveTransfer),
            purpose: Some(DeliveryPurpose::Resale),
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
        }
    );
} // call_params_error_context_populates_all_four_stage_fields

/// Covers: CR-09@v3, BRANCH-CALL-DEPS-SECRET-FREE-DEBUG
/// Contract: Debug on DeliveryProofRegisteredMember, DeliveryProofCallDeps, DeliveryProofProducerContractDeps, and DeliveryProofConsumerContractDeps formats member declarations in ascending DeliveryProofIdentifier order alongside static opaque handle placeholders.
/// Arrange: a 2-member registry inserted in reverse order (SchnorrBn254Halo2curves then Lnp22VeCat5) plus built producer and consumer contract deps.
/// Act: format the registered member, call_deps, producer_deps, and consumer_deps with std::fmt::Debug.
/// Assert: Debug outputs contain "<dyn IDeliveryProofPort>" and "<dyn IDeliveryProofValidSampleSource>", and Lnp22VeCat5 appears strictly before SchnorrBn254Halo2curves in call_deps Debug text.
#[test]
fn call_and_contract_deps_format_secret_free_ordered_debug_placeholders() {
    // Arrange
    let high_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            identifier: Some(DeliveryProofIdentifier::SchnorrBn254Halo2curves),
            ..Default::default()
        });
    let low_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
            ..Default::default()
        });
    let high_member = build_delivery_proof_registered_member(
        Box::new(build_delivery_proof_reference_port(
            DeliveryProofReferencePortConstructorParamsOverrides {
                declaration: Some(high_decl.clone()),
                fault_mode: None,
            },
        )),
        DeliveryProofRegisteredMemberOverrides {
            declaration: Some(high_decl),
        },
    );
    let low_member = build_delivery_proof_registered_member(
        Box::new(build_delivery_proof_reference_port(
            DeliveryProofReferencePortConstructorParamsOverrides {
                declaration: Some(low_decl.clone()),
                fault_mode: None,
            },
        )),
        DeliveryProofRegisteredMemberOverrides {
            declaration: Some(low_decl),
        },
    );
    let mut members = BTreeMap::new();
    members.insert(
        DeliveryProofIdentifier::SchnorrBn254Halo2curves,
        high_member,
    );
    members.insert(DeliveryProofIdentifier::Lnp22VeCat5, low_member);
    let call_deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides {
        members: Some(members),
    });
    let producer_deps = build_delivery_proof_producer_contract_deps(
        DeliveryProofProducerContractDepsOverrides::default(),
    );
    let consumer_deps = build_delivery_proof_consumer_contract_deps(
        DeliveryProofConsumerContractDepsOverrides::default(),
    );

    // Act
    let registered_low = call_deps
        .members
        .get(&DeliveryProofIdentifier::Lnp22VeCat5)
        .expect("call_deps contains Lnp22VeCat5");
    let member_debug = format!("{registered_low:?}");
    let call_debug = format!("{call_deps:?}");
    let producer_debug = format!("{producer_deps:?}");
    let consumer_debug = format!("{consumer_deps:?}");

    // Assert
    assert!(member_debug.contains("<dyn IDeliveryProofPort>"));
    assert!(call_debug.contains("<dyn IDeliveryProofPort>"));
    let low_pos = call_debug
        .find("Lnp22VeCat5")
        .expect("call_deps Debug contains Lnp22VeCat5");
    let high_pos = call_debug
        .find("SchnorrBn254Halo2curves")
        .expect("call_deps Debug contains SchnorrBn254Halo2curves");
    assert!(low_pos < high_pos);
    assert!(producer_debug.contains("<dyn IDeliveryProofValidSampleSource>"));
    assert!(consumer_debug.contains("<dyn IDeliveryProofValidSampleSource>"));
} // call_and_contract_deps_format_secret_free_ordered_debug_placeholders

/// Covers: CD-01@v3, CD-02@v3, CR-09@v3, BRANCH-CALL-PAYLOAD-PROJECTIONS
/// Contract: DeliveryProofCallPayload::operation_kind, input_form_set, and unconsumed_input_descriptors delegate non-consumingly to ProveMint, unchained/chained ProveTransfer, and Verify invocation envelopes.
/// Arrange: four DeliveryProofCallPayload instances covering Lnp22VeCat5 ProveMint, Lnp22VeCat5 unchained ProveTransfer, DualLnp22SchnorrBls12_381 chained ProveTransfer, and Lnp22VeCat5 Verify.
/// Act: evaluate operation_kind(), input_form_set(), and unconsumed_input_descriptors() on all four payloads.
/// Assert: operation kinds, slot form descriptors, optional author_envelope_secret_key_form, and unconsumed single-use descriptors match each stage's envelope without consuming self.
#[test]
fn call_payload_projects_operation_input_forms_and_unconsumed_descriptors() {
    // Arrange
    let mint_payload =
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides::default());
    let unchained_transfer_plan =
        build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
            operation: Some(DeliveryProofOperationKind::ProveTransfer),
            purpose: Some(DeliveryPurpose::Resale),
            ..Default::default()
        });
    let unchained_transfer_payload =
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides {
            context: None,
            envelope: Some(ProtocolProductsValidSampleSource.build_valid_envelope(
                build_build_valid_envelope_params(BuildValidEnvelopeParamsOverrides {
                    identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
                    plan_params: Some(unchained_transfer_plan),
                }),
                build_build_valid_envelope_payload(BuildValidEnvelopePayloadOverrides::default()),
            )),
        });
    let chained_transfer_plan =
        build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
            operation: Some(DeliveryProofOperationKind::ProveTransfer),
            purpose: Some(DeliveryPurpose::Resale),
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
            credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
        });
    let chained_transfer_payload =
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides {
            context: None,
            envelope: Some(ProtocolProductsValidSampleSource.build_valid_envelope(
                build_build_valid_envelope_params(BuildValidEnvelopeParamsOverrides {
                    identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
                    plan_params: Some(chained_transfer_plan),
                }),
                build_build_valid_envelope_payload(BuildValidEnvelopePayloadOverrides::default()),
            )),
        });
    let verify_plan =
        build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
            operation: Some(DeliveryProofOperationKind::Verify),
            purpose: Some(DeliveryPurpose::Mint),
            ..Default::default()
        });
    let verify_payload = build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides {
        context: None,
        envelope: Some(ProtocolProductsValidSampleSource.build_valid_envelope(
            build_build_valid_envelope_params(BuildValidEnvelopeParamsOverrides {
                identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
                plan_params: Some(verify_plan),
            }),
            build_build_valid_envelope_payload(BuildValidEnvelopePayloadOverrides::default()),
        )),
    });

    // Act
    let mint_forms = mint_payload.input_form_set();
    let mint_unconsumed = mint_payload.unconsumed_input_descriptors();
    let unchained_forms = unchained_transfer_payload.input_form_set();
    let chained_forms = chained_transfer_payload.input_form_set();
    let chained_unconsumed = chained_transfer_payload.unconsumed_input_descriptors();
    let verify_forms = verify_payload.input_form_set();
    let verify_unconsumed = verify_payload.unconsumed_input_descriptors();

    // Assert
    assert_eq!(
        mint_payload.operation_kind(),
        DeliveryProofOperationKind::ProveMint
    );
    assert_eq!(
        mint_forms.parameter_set_form,
        ParameterSetFormDescriptor::C12MpCat5Asset
    );
    assert_eq!(
        mint_forms.statement_form,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset
    );
    assert_eq!(
        mint_unconsumed,
        DeliveryProofUnconsumedInputDescriptors {
            witness_form: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
            credential_form: None,
            wrap_coins_form: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
            single_use_wrapper_form: None,
        }
    );
    assert_eq!(
        unchained_transfer_payload.operation_kind(),
        DeliveryProofOperationKind::ProveTransfer
    );
    assert_eq!(unchained_forms.author_envelope_secret_key_form, None);
    assert_eq!(
        chained_forms.author_envelope_secret_key_form,
        Some(EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient)
    );
    assert_eq!(
        chained_unconsumed.witness_form,
        Some(ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer)
    );
    assert_eq!(
        verify_payload.operation_kind(),
        DeliveryProofOperationKind::Verify
    );
    assert_eq!(
        verify_forms.delivery_proof_form,
        Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB)
    );
    assert_eq!(
        verify_unconsumed,
        DeliveryProofUnconsumedInputDescriptors {
            witness_form: None,
            credential_form: None,
            wrap_coins_form: None,
            single_use_wrapper_form: None,
        }
    );
} // call_payload_projects_operation_input_forms_and_unconsumed_descriptors

/// Covers: CD-01@v3, CD-02@v3, CR-09@v3, BRANCH-CALL-PAYLOAD-INTO-UNCONSUMED-INPUTS
/// Contract: DeliveryProofCallPayload::into_unconsumed_inputs preserves unconsumed witness and wrap_coins wrappers by move on ProveMint and ProveTransfer (dropping optional author_envelope_secret_key) and returns empty slots on Verify.
/// Arrange: deterministically paired ProveMint, chained ProveTransfer, and Verify DeliveryProofCallPayload instances alongside independently constructed expected witness and wrap_coins wrappers.
/// Act: consume each payload via into_unconsumed_inputs().
/// Assert: ProveMint and ProveTransfer return DeliveryProofUnconsumedInputs equal in form and secret content to the independent witness and wrap_coins fixtures with credential and single_use_wrapper None, and Verify returns DeliveryProofUnconsumedInputs::none().
#[test]
fn call_payload_into_unconsumed_inputs_recovers_single_use_wrappers_and_empties_verify() {
    // Arrange
    let mint_payload =
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides::default());
    let expected_mint_shadow =
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides::default());
    let expected_mint = match expected_mint_shadow.envelope {
        DeliveryProofInvocationEnvelope::ProveMint(i) => {
            build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
                witness: Some(Some(i.witness)),
                credential: Some(None),
                wrap_coins: Some(Some(i.wrap_coins)),
                single_use_wrapper: Some(None),
            })
        }
        DeliveryProofInvocationEnvelope::ProveTransfer(_)
        | DeliveryProofInvocationEnvelope::Verify(_) => DeliveryProofUnconsumedInputs::none(),
    };

    let transfer_env_params =
        build_build_valid_envelope_params(BuildValidEnvelopeParamsOverrides {
            identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
            plan_params: Some(build_delivery_proof_stage_plan_params(
                DeliveryProofStagePlanParamsOverrides {
                    operation: Some(DeliveryProofOperationKind::ProveTransfer),
                    purpose: Some(DeliveryPurpose::Resale),
                    verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                    credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                },
            )),
        });
    let transfer_env_payload =
        build_build_valid_envelope_payload(BuildValidEnvelopePayloadOverrides {
            sample_seed: Some(7_u64),
        });
    let transfer_payload = build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides {
        context: None,
        envelope: Some(
            ProtocolProductsValidSampleSource
                .build_valid_envelope(transfer_env_params, transfer_env_payload),
        ),
    });
    let expected_transfer = match ProtocolProductsValidSampleSource
        .build_valid_envelope(transfer_env_params, transfer_env_payload)
    {
        DeliveryProofInvocationEnvelope::ProveTransfer(i) => {
            build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
                witness: Some(Some(i.witness)),
                credential: Some(None),
                wrap_coins: Some(Some(i.wrap_coins)),
                single_use_wrapper: Some(None),
            })
        }
        DeliveryProofInvocationEnvelope::ProveMint(_)
        | DeliveryProofInvocationEnvelope::Verify(_) => DeliveryProofUnconsumedInputs::none(),
    };

    let verify_env_params = build_build_valid_envelope_params(BuildValidEnvelopeParamsOverrides {
        identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
        plan_params: Some(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::Verify),
                purpose: Some(DeliveryPurpose::Mint),
                ..Default::default()
            },
        )),
    });
    let verify_env_payload =
        build_build_valid_envelope_payload(BuildValidEnvelopePayloadOverrides {
            sample_seed: Some(3_u64),
        });
    let verify_payload = build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides {
        context: None,
        envelope: Some(
            ProtocolProductsValidSampleSource
                .build_valid_envelope(verify_env_params, verify_env_payload),
        ),
    });

    // Act
    let actual_mint = mint_payload.into_unconsumed_inputs();
    let actual_transfer = transfer_payload.into_unconsumed_inputs();
    let actual_verify = verify_payload.into_unconsumed_inputs();

    // Assert
    assert_eq!(actual_mint, expected_mint);
    assert_eq!(actual_transfer, expected_transfer);
    assert_eq!(actual_verify, DeliveryProofUnconsumedInputs::none());
    assert!(actual_verify.is_empty());
} // call_payload_into_unconsumed_inputs_recovers_single_use_wrappers_and_empties_verify
