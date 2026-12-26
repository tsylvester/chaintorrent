//! Unit tests for `call_chain` `< 4 KiB` state/event proofs, archive `E_n` recovery, and non-consuming borrow-capable resource estimation.

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalViewOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, build_evm_bytes20_principal_view,
    build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherReceiptParams, IntentActionKind, IntentNonceConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentReceiptParams, arb_malformed_signed_intent_product,
    build_intent_nonce,
};

use crate::declaration::{
    ChainInputForms, ChainInputSlot, ChainMemberDeclarationOverrides, ChainOperation,
    ChainOutputSlot, ChainStagePlanParamsOverrides, EstimateFeeAndResourcesInputFormsOverrides,
    ResourceEstimationInputForm, build_chain_member_declaration, build_chain_stage_plan_params,
    build_estimate_fee_and_resources_input_forms,
};
use crate::error::ChainReceiptSlot;
use crate::ledger_views::{
    ArchiveEnvelopeLookupKeyOverrides, ChainIdentifier, build_archive_envelope_lookup_key,
};
use crate::port::{
    ChainProofVerificationOutcome, ReceiptEventFilterQueryOverrides, ResourceEstimationTarget,
    StateProofSlotQueryOverrides, build_receipt_event_filter_query, build_state_proof_slot_query,
};

use super::call_chain;
use super::interface::{ChainCallInput, ChainCallOutput, ChainInvocationEnvelope};
use super::interface_contract::{OwnedChainCallInput, OwnedResourceEstimationTarget};
use super::mock::{
    ChainCallParamsOverrides, ChainCallPayloadOverrides,
    ChainEndpointOrdinalConstructorParamsOverrides, build_chain_call_params,
    build_chain_call_payload, build_chain_endpoint_ordinal,
};
use super::test_core_ops::{
    draw_sample, expected_contract_scope_error, expected_receipt_error, invoke_input_err,
    invoke_sample_err, invoke_sample_ok,
};
use super::test_port_fixture::{TestPortMode, build_single_endpoint_deps, poll_ready};

/// Covers: LC-06, LC-12, XA-06@v3, BS36, BRANCH-CALL-VERIFY-STATE-AND-EVENT-PROOFS-SUCCESS, BRANCH-CALL-PROOFS-SCOPE-BOUNDS-OR-CHAIN-REFUSAL
/// Contract: VerifyStateAndEventProofs returns BaseReceiptEvents on Base and ChainPqBundle on ChainPq, refuses state_slot_queries on Base and empty queries with ReceiptFormRefusal, and refuses out-of-scope emitting contracts with AccessScopeViolation.
/// Arrange: compliant Base[0] and ChainPq[0] deps, valid samples on both chains, a Base call supplying state_slot_queries, an empty-query Base call, and a Base call with an out-of-scope emitting_contract.
/// Act: invoke call_chain on all five fixtures.
/// Assert: Base returns BaseReceiptEvents, ChainPq returns ChainPqBundle, Base state_slot_queries and empty queries return whole ReceiptForm ChainError values, and out-of-scope contract returns whole AccessScopeViolation ChainError.
#[test]
fn verify_state_and_event_proofs_success_and_scope_or_bounds_refusals() {
    // Arrange
    let ord0 =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    let base_ok = build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant);
    let pq_ok = build_single_endpoint_deps(ChainIdentifier::ChainPq, TestPortMode::Compliant);
    let base_sample = draw_sample(
        ChainIdentifier::Base,
        ChainOperation::VerifyStateAndEventProofs,
        0x54,
    );
    let pq_sample = draw_sample(
        ChainIdentifier::ChainPq,
        ChainOperation::VerifyStateAndEventProofs,
        0x55,
    );
    let base_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides::default());
    let allowed_contract = base_decl.service_capabilities().registry_contract().clone();
    let disallowed_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0xCC_u8; 20]),
            }),
        )),
    });
    let base_state_slot_query = build_state_proof_slot_query(StateProofSlotQueryOverrides {
        account_principal: Some(allowed_contract),
        ..StateProofSlotQueryOverrides::default()
    });
    let disallowed_event_query =
        build_receipt_event_filter_query(ReceiptEventFilterQueryOverrides {
            emitting_contract: Some(disallowed_contract.clone()),
            ..ReceiptEventFilterQueryOverrides::default()
        });

    // Act
    let base_out = invoke_sample_ok(&base_ok, ord0, &base_sample);
    let pq_out = invoke_sample_ok(&pq_ok, ord0, &pq_sample);
    let base_state_slot_err = invoke_input_err(
        &base_ok,
        ord0,
        &base_sample,
        ChainCallInput::VerifyStateAndEventProofs {
            reference: *base_sample.observation_context.settlement_reference(),
            state_slot_queries: vec![base_state_slot_query],
            event_log_queries: Vec::new(),
            supplied_proof_bundle: None,
        },
    );
    let empty_queries_err = invoke_input_err(
        &base_ok,
        ord0,
        &base_sample,
        ChainCallInput::VerifyStateAndEventProofs {
            reference: *base_sample.observation_context.settlement_reference(),
            state_slot_queries: Vec::new(),
            event_log_queries: Vec::new(),
            supplied_proof_bundle: None,
        },
    );
    let scope_err = invoke_input_err(
        &base_ok,
        ord0,
        &base_sample,
        ChainCallInput::VerifyStateAndEventProofs {
            reference: *base_sample.observation_context.settlement_reference(),
            state_slot_queries: Vec::new(),
            event_log_queries: vec![disallowed_event_query],
            supplied_proof_bundle: None,
        },
    );

    // Assert
    match base_out {
        ChainCallOutput::VerifyStateAndEventProofs(out) => {
            assert!(matches!(
                out.verification,
                ChainProofVerificationOutcome::BaseReceiptEvents { .. }
            ));
        }
        other @ (ChainCallOutput::CurrentSettlementReference(_)
        | ChainCallOutput::InspectReferenceTier(_)
        | ChainCallOutput::EvaluateAuthorization(_)
        | ChainCallOutput::EvaluateAuthorizationBatch(_)
        | ChainCallOutput::ReadDeploymentAndLocators(_)
        | ChainCallOutput::ReadAssetSupplyAndParameterSets(_)
        | ChainCallOutput::ReadEntitlementTransitionsAndLocks(_)
        | ChainCallOutput::ReadGrantRequestsBatch(_)
        | ChainCallOutput::ReadAccountAndEnvelopeKeys(_)
        | ChainCallOutput::RecoverArchiveEnvelope(_)
        | ChainCallOutput::EstimateFeeAndResources(_)) => {
            panic!("expected VerifyStateAndEventProofs, got {other:?}");
        }
    }
    match pq_out {
        ChainCallOutput::VerifyStateAndEventProofs(out) => {
            assert!(matches!(
                out.verification,
                ChainProofVerificationOutcome::ChainPqBundle(_)
            ));
        }
        other @ (ChainCallOutput::CurrentSettlementReference(_)
        | ChainCallOutput::InspectReferenceTier(_)
        | ChainCallOutput::EvaluateAuthorization(_)
        | ChainCallOutput::EvaluateAuthorizationBatch(_)
        | ChainCallOutput::ReadDeploymentAndLocators(_)
        | ChainCallOutput::ReadAssetSupplyAndParameterSets(_)
        | ChainCallOutput::ReadEntitlementTransitionsAndLocks(_)
        | ChainCallOutput::ReadGrantRequestsBatch(_)
        | ChainCallOutput::ReadAccountAndEnvelopeKeys(_)
        | ChainCallOutput::RecoverArchiveEnvelope(_)
        | ChainCallOutput::EstimateFeeAndResources(_)) => {
            panic!("expected VerifyStateAndEventProofs, got {other:?}");
        }
    }
    let expected_query_err = expected_receipt_error(
        ChainIdentifier::Base,
        ChainOperation::VerifyStateAndEventProofs,
        ChainReceiptSlot::Input(ChainInputSlot::StateAndEventProofQuery),
        base_sample.observation_context,
    );
    assert_eq!(&base_state_slot_err, &expected_query_err);
    assert_eq!(empty_queries_err, expected_query_err);
    assert_eq!(
        scope_err,
        expected_contract_scope_error(
            &base_ok,
            ord0,
            ChainIdentifier::Base,
            ChainOperation::VerifyStateAndEventProofs,
            disallowed_contract,
            base_sample.observation_context,
        )
    );
} // verify_state_and_event_proofs_success_and_scope_or_bounds_refusals

/// Covers: CD-04, LC-05, LC-06, LC-11, XA-06@v3, BRANCH-CALL-RECOVER-ARCHIVE-ENVELOPE-SUCCESS, BRANCH-CALL-ARCHIVE-RECOVERY-SCOPE-DECODE-OR-SOURCE-REFUSAL
/// Contract: RecoverArchiveEnvelope succeeds on Base and ChainPq with verified recipient-delivery envelopes, refuses out-of-scope entitlement contracts with AccessScopeViolation, and refuses mismatched source/chain outputs with ReceiptFormRefusal.
/// Arrange: compliant ChainPq[0] and Base[0] deps, ReturnWrongChainOutput Base[0] deps, valid samples, and an out-of-scope lookup key contract.
/// Act: invoke call_chain on valid ChainPq sample, out-of-scope Base lookup key, and wrong-chain Base adapter output.
/// Assert: ChainPq succeeds with RecoverArchiveEnvelope; out-of-scope returns whole AccessScopeViolation ChainError; wrong-chain output returns whole ReceiptForm ChainError.
#[test]
fn recover_archive_envelope_success_and_scope_or_source_refusals() {
    // Arrange
    let ord0 =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    let pq_ok = build_single_endpoint_deps(ChainIdentifier::ChainPq, TestPortMode::Compliant);
    let base_ok = build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant);
    let base_wrong =
        build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::ReturnWrongChainOutput);
    let pq_sample = draw_sample(
        ChainIdentifier::ChainPq,
        ChainOperation::RecoverArchiveEnvelope,
        0x56,
    );
    let base_sample = draw_sample(
        ChainIdentifier::Base,
        ChainOperation::RecoverArchiveEnvelope,
        0x57,
    );
    let disallowed_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0xBB_u8; 20]),
            }),
        )),
    });
    let bad_key = match &base_sample.input {
        OwnedChainCallInput::RecoverArchiveEnvelope { lookup_key, .. } => {
            build_archive_envelope_lookup_key(ArchiveEnvelopeLookupKeyOverrides {
                chain_identifier: Some(ChainIdentifier::Base),
                entitlement_contract: Some(disallowed_contract.clone()),
                entitlement_id: Some(lookup_key.entitlement_id().clone()),
                interval_index: Some(lookup_key.interval_index().clone()),
            })
        }
        OwnedChainCallInput::CurrentSettlementReference { .. }
        | OwnedChainCallInput::InspectReferenceTier { .. }
        | OwnedChainCallInput::EvaluateAuthorization { .. }
        | OwnedChainCallInput::EvaluateAuthorizationBatch { .. }
        | OwnedChainCallInput::ReadDeploymentAndLocators { .. }
        | OwnedChainCallInput::ReadAssetSupplyAndParameterSets { .. }
        | OwnedChainCallInput::ReadEntitlementTransitionsAndLocks { .. }
        | OwnedChainCallInput::ReadGrantRequestsBatch { .. }
        | OwnedChainCallInput::ReadAccountAndEnvelopeKeys { .. }
        | OwnedChainCallInput::VerifyStateAndEventProofs { .. }
        | OwnedChainCallInput::EstimateFeeAndResources { .. } => {
            unreachable!("draw_sample for RecoverArchiveEnvelope yields RecoverArchiveEnvelope")
        }
    };

    // Act
    let pq_out = invoke_sample_ok(&pq_ok, ord0, &pq_sample);
    let scope_err = invoke_input_err(
        &base_ok,
        ord0,
        &base_sample,
        ChainCallInput::RecoverArchiveEnvelope {
            minimum_reference: Some(*base_sample.observation_context.settlement_reference()),
            lookup_key: bad_key,
        },
    );
    let source_err = invoke_sample_err(&base_wrong, ord0, &base_sample);

    // Assert
    assert!(matches!(pq_out, ChainCallOutput::RecoverArchiveEnvelope(_)));
    assert_eq!(
        scope_err,
        expected_contract_scope_error(
            &base_ok,
            ord0,
            ChainIdentifier::Base,
            ChainOperation::RecoverArchiveEnvelope,
            disallowed_contract,
            base_sample.observation_context,
        )
    );
    assert_eq!(
        source_err,
        expected_receipt_error(
            ChainIdentifier::Base,
            ChainOperation::RecoverArchiveEnvelope,
            ChainReceiptSlot::Output(ChainOutputSlot::RecoveredEnvelopeRecord),
            base_sample.observation_context,
        )
    );
} // recover_archive_envelope_success_and_scope_or_source_refusals

/// Covers: LC-05, LC-07, LC-10, LC-13, XA-06@v3, BRANCH-CALL-ESTIMATE-FEE-AND-RESOURCES-SUCCESS, BRANCH-CALL-ESTIMATE-RESOURCES-SCOPE-DECODE-OR-SPONSORSHIP-REFUSAL
/// Contract: EstimateFeeAndResources succeeds across UnsignedIntentCall, DeliveryStatementBundle, SignedIntentBorrow, and ClaimVoucherBorrow leaving borrowed single-use wrappers unconsumed, and refuses priced sponsorship attempts, empty calldata, or malformed borrowed intents while preserving borrowed custody.
/// Arrange: compliant Base[0] and ChainPq[0] deps, generated samples covering all four target variants (including SignedIntentOwned and ClaimVoucherOwned), an empty-calldata fixture, a malformed borrowed SignedIntentProduct fixture, and a priced-with-sponsorship refusal fixture.
/// Act: invoke call_chain on all valid targets, empty-calldata target, malformed borrowed SignedIntentProduct, and priced sponsorship target.
/// Assert: valid calls return EstimateFeeAndResources, borrowed single-use products remain intact after both valid and refused calls, and all three invalid cases return exact ValueRefusal ReceiptForm ChainError values.
#[test]
fn estimate_fee_and_resources_success_non_consuming_borrows_and_refusals() {
    // Arrange
    let ord0 =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    let base_ok = build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant);
    let pq_ok = build_single_endpoint_deps(ChainIdentifier::ChainPq, TestPortMode::Compliant);
    let valid_samples: Vec<_> = (1_u8..=24_u8)
        .map(|seed| {
            draw_sample(
                ChainIdentifier::Base,
                ChainOperation::EstimateFeeAndResources,
                seed,
            )
        })
        .collect();
    let base_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides::default());
    let base_unsigned_form = ResourceEstimationInputForm::UnsignedIntentTranscript(
        ChainIdentifier::Base
            .chain_forms_identifier()
            .intent_transcript_form(),
    );
    let base_est_sample = draw_sample(
        ChainIdentifier::Base,
        ChainOperation::EstimateFeeAndResources,
        0x61,
    );
    let base_unsigned_params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::Base),
        endpoint_ordinal: Some(ord0),
        plan_params: Some(base_est_sample.plan_params.clone()),
        input_forms: Some(ChainInputForms::EstimateFeeAndResources(
            build_estimate_fee_and_resources_input_forms(
                EstimateFeeAndResourcesInputFormsOverrides {
                    chain_identifier: Some(ChainIdentifier::Base),
                    action_kind: Some(IntentActionKind::Deliver),
                    target_form: Some(base_unsigned_form),
                    includes_sponsorship_evaluation: Some(false),
                    ..EstimateFeeAndResourcesInputFormsOverrides::default()
                },
            ),
        )),
    });
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x62_u8; 32]),
    );
    let malformed_signed_intent =
        arb_malformed_signed_intent_product(SignedIntentFormDescriptor::EvmEip712)
            .new_tree(&mut runner)
            .expect("malformed signed intent generated")
            .current();
    let borrowed_intent_form =
        ResourceEstimationInputForm::BorrowedSignedIntent(SignedIntentFormDescriptor::EvmEip712);
    let base_borrowed_params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::Base),
        endpoint_ordinal: Some(ord0),
        plan_params: Some(base_est_sample.plan_params.clone()),
        input_forms: Some(ChainInputForms::EstimateFeeAndResources(
            build_estimate_fee_and_resources_input_forms(
                EstimateFeeAndResourcesInputFormsOverrides {
                    chain_identifier: Some(ChainIdentifier::Base),
                    action_kind: Some(IntentActionKind::Deliver),
                    target_form: Some(borrowed_intent_form),
                    includes_sponsorship_evaluation: Some(false),
                    ..EstimateFeeAndResourcesInputFormsOverrides::default()
                },
            ),
        )),
    });
    let pq_sample = draw_sample(
        ChainIdentifier::ChainPq,
        ChainOperation::EstimateFeeAndResources,
        0x60,
    );
    let pq_target_form = ResourceEstimationInputForm::UnsignedIntentTranscript(
        ChainIdentifier::ChainPq
            .chain_forms_identifier()
            .intent_transcript_form(),
    );
    let pq_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::ChainPq),
        ..ChainMemberDeclarationOverrides::default()
    });
    let priced_params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::ChainPq),
        endpoint_ordinal: Some(ord0),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::EstimateFeeAndResources),
                expected_chain: Some(ChainIdentifier::ChainPq),
                required_access_scope: Some(pq_decl.access_scope().clone()),
                is_priced_deployment: Some(true),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
        input_forms: Some(ChainInputForms::EstimateFeeAndResources(
            build_estimate_fee_and_resources_input_forms(
                EstimateFeeAndResourcesInputFormsOverrides {
                    chain_identifier: Some(ChainIdentifier::ChainPq),
                    action_kind: Some(IntentActionKind::Deliver),
                    target_form: Some(pq_target_form),
                    includes_sponsorship_evaluation: Some(true),
                    ..EstimateFeeAndResourcesInputFormsOverrides::default()
                },
            ),
        )),
    });

    // Act
    let valid_outcomes: Vec<_> = valid_samples
        .iter()
        .map(|sample| invoke_sample_ok(&base_ok, ord0, sample))
        .collect();
    let ref_base = *base_est_sample.observation_context.settlement_reference();
    let empty_calldata_err = poll_ready(call_chain(
        &base_ok,
        base_unsigned_params,
        build_chain_call_payload(
            ChainInvocationEnvelope::Fresh(Box::new(ChainCallInput::EstimateFeeAndResources {
                input_form: base_unsigned_form,
                is_priced_settlement: false,
                reference: ref_base,
                target: ResourceEstimationTarget::UnsignedIntentCall {
                    action_kind: IntentActionKind::Deliver,
                    caip2_chain_id: base_decl.service_capabilities().caip2_chain_id().clone(),
                    acting_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(ChainIdentifier::Base.principal_form()),
                        view: None,
                    }),
                    target_contract: base_decl.service_capabilities().registry_contract().clone(),
                    intent_nonce: build_intent_nonce(
                        IntentNonceConstructorParamsOverrides::default(),
                    ),
                    call_payload_bytes: Vec::new(),
                },
            })),
            ChainCallPayloadOverrides {
                observation_context: Some(base_est_sample.observation_context),
            },
        ),
    ))
    .expect_err("empty calldata must be refused");
    let malformed_borrowed_err = poll_ready(call_chain(
        &base_ok,
        base_borrowed_params,
        build_chain_call_payload(
            ChainInvocationEnvelope::Fresh(Box::new(ChainCallInput::EstimateFeeAndResources {
                input_form: borrowed_intent_form,
                is_priced_settlement: false,
                reference: ref_base,
                target: ResourceEstimationTarget::SignedIntentBorrow {
                    signed_intent: &malformed_signed_intent,
                },
            })),
            ChainCallPayloadOverrides {
                observation_context: Some(base_est_sample.observation_context),
            },
        ),
    ))
    .expect_err("malformed borrowed SignedIntentProduct must be refused");
    let ref_pq = *pq_sample.observation_context.settlement_reference();
    let priced_err = poll_ready(call_chain(
        &pq_ok,
        priced_params,
        build_chain_call_payload(
            ChainInvocationEnvelope::Fresh(Box::new(ChainCallInput::EstimateFeeAndResources {
                input_form: pq_target_form,
                is_priced_settlement: true,
                reference: ref_pq,
                target: ResourceEstimationTarget::UnsignedIntentCall {
                    action_kind: IntentActionKind::Deliver,
                    caip2_chain_id: pq_decl.service_capabilities().caip2_chain_id().clone(),
                    acting_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(ChainIdentifier::ChainPq.principal_form()),
                        view: None,
                    }),
                    target_contract: pq_decl.service_capabilities().registry_contract().clone(),
                    intent_nonce: build_intent_nonce(
                        IntentNonceConstructorParamsOverrides::default(),
                    ),
                    call_payload_bytes: vec![0xAA_u8; 8],
                },
            })),
            ChainCallPayloadOverrides {
                observation_context: Some(pq_sample.observation_context),
            },
        ),
    ))
    .expect_err("priced settlement with sponsorship evaluation must be refused");

    // Assert
    let mut saw_signed_intent = false;
    let mut saw_claim_voucher = false;
    for (sample, out) in valid_samples.iter().zip(valid_outcomes) {
        assert!(matches!(out, ChainCallOutput::EstimateFeeAndResources(_)));
        if let OwnedChainCallInput::EstimateFeeAndResources { ref target, .. } = sample.input {
            match target {
                OwnedResourceEstimationTarget::SignedIntentOwned { signed_intent } => {
                    saw_signed_intent = true;
                    assert!(
                        signed_intent
                            .decode_receipt(SignedIntentReceiptParams {
                                accepted_form: signed_intent.form_descriptor(),
                            })
                            .is_ok()
                    );
                }
                OwnedResourceEstimationTarget::ClaimVoucherOwned { claim_voucher } => {
                    saw_claim_voucher = true;
                    assert!(
                        claim_voucher
                            .decode_receipt(ClaimVoucherReceiptParams {
                                accepted_form: claim_voucher.form_descriptor(),
                            })
                            .is_ok()
                    );
                }
                OwnedResourceEstimationTarget::UnsignedIntentCall { .. }
                | OwnedResourceEstimationTarget::DeliveryStatementBundle { .. } => {}
            }
        }
    }
    assert!(saw_signed_intent);
    assert!(saw_claim_voucher);
    assert!(malformed_signed_intent.expose_for_custody().is_ok());
    let expected_base_est_err = expected_receipt_error(
        ChainIdentifier::Base,
        ChainOperation::EstimateFeeAndResources,
        ChainReceiptSlot::Input(ChainInputSlot::ResourceEstimationTarget),
        base_est_sample.observation_context,
    );
    assert_eq!(&empty_calldata_err, &expected_base_est_err);
    assert_eq!(malformed_borrowed_err, expected_base_est_err);
    assert_eq!(
        priced_err,
        expected_receipt_error(
            ChainIdentifier::ChainPq,
            ChainOperation::EstimateFeeAndResources,
            ChainReceiptSlot::Input(ChainInputSlot::ResourceEstimationTarget),
            pq_sample.observation_context,
        )
    );
} // estimate_fee_and_resources_success_non_consuming_borrows_and_refusals
