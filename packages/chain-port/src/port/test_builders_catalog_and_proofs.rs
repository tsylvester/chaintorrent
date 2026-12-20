//! Unit tests verifying default construction and explicit field overrides for Operations 6–13 and query-struct `test-support` builders across `Base` and `Chain_PQ` in [`super`].

use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryStatementConstructorParamsOverrides,
    build_delivery_proof_product, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    DeploymentIdConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
    build_compatibility_suite_id, build_deployment_id, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    ClaimVoucherConstructorParamsOverrides, IntentActionKind,
    IntentNonceConstructorParamsOverrides, SignedIntentConstructorParamsOverrides,
    build_caip2_chain_id, build_claim_voucher_product, build_intent_nonce,
    build_signed_intent_product,
};

use crate::declaration::{
    ChainOperation, ChainStagePlanParamsOverrides, ResourceEstimationInputForm,
    build_chain_stage_plan_params,
};
use crate::ledger_views::{
    ChainIdentifier, ChainReadObservationContextOverrides, ChainResourceEstimateOverrides,
    SettlementReferenceOverrides, VerifiedChainProofBundleOverrides,
    build_chain_read_observation_context, build_chain_resource_estimate,
    build_settlement_reference, build_verified_chain_proof_bundle,
};

use super::interface_catalog_and_proofs::{
    AssetLedgerQueryTarget, ChainProofVerificationOutcome, ResourceEstimationTarget,
};
use super::mock_catalog::{
    ReadAccountAndEnvelopeKeysOutputOverrides, ReadAccountAndEnvelopeKeysParamsOverrides,
    ReadAccountAndEnvelopeKeysPayloadOverrides, ReadAssetSupplyAndParameterSetsOutputOverrides,
    ReadAssetSupplyAndParameterSetsParamsOverrides,
    ReadAssetSupplyAndParameterSetsPayloadOverrides, ReadDeploymentAndLocatorsOutputOverrides,
    ReadDeploymentAndLocatorsParamsOverrides, ReadDeploymentAndLocatorsPayloadOverrides,
    ReadEntitlementTransitionsAndLocksOutputOverrides,
    ReadEntitlementTransitionsAndLocksParamsOverrides,
    ReadEntitlementTransitionsAndLocksPayloadOverrides, ReadGrantRequestsBatchOutputOverrides,
    ReadGrantRequestsBatchParamsOverrides, ReadGrantRequestsBatchPayloadOverrides,
    build_read_account_and_envelope_keys_output, build_read_account_and_envelope_keys_params,
    build_read_account_and_envelope_keys_payload,
    build_read_asset_supply_and_parameter_sets_output,
    build_read_asset_supply_and_parameter_sets_params,
    build_read_asset_supply_and_parameter_sets_payload, build_read_deployment_and_locators_output,
    build_read_deployment_and_locators_params, build_read_deployment_and_locators_payload,
    build_read_entitlement_transitions_and_locks_output,
    build_read_entitlement_transitions_and_locks_params,
    build_read_entitlement_transitions_and_locks_payload, build_read_grant_requests_batch_output,
    build_read_grant_requests_batch_params, build_read_grant_requests_batch_payload,
};
use super::mock_proofs_and_estimate::{
    EstimateFeeAndResourcesOutputOverrides, EstimateFeeAndResourcesParamsOverrides,
    EstimateFeeAndResourcesPayloadOverrides, ReceiptEventFilterQueryOverrides,
    RecoverArchiveEnvelopeOutputOverrides, RecoverArchiveEnvelopeParamsOverrides,
    RecoverArchiveEnvelopePayloadOverrides, StateProofSlotQueryOverrides,
    VerifyStateAndEventProofsOutputOverrides, VerifyStateAndEventProofsParamsOverrides,
    VerifyStateAndEventProofsPayloadOverrides, build_estimate_fee_and_resources_output,
    build_estimate_fee_and_resources_params, build_estimate_fee_and_resources_payload,
    build_receipt_event_filter_query, build_recover_archive_envelope_output,
    build_recover_archive_envelope_params, build_recover_archive_envelope_payload,
    build_state_proof_slot_query, build_verify_state_and_event_proofs_output,
    build_verify_state_and_event_proofs_params, build_verify_state_and_event_proofs_payload,
};

/// Covers: LC-01, LC-02, LC-03, LC-05, LC-06, LC-07, LC-08, LC-09, LC-10, LC-11, LC-12, LC-13, FF-04, LI-01, R10, BS20
/// Contract: Operations 6–10 builders align default plan_params with their respective ChainOperation variants and honor explicit AliasKey, pagination, suite_filter, and transition/deployment overrides.
/// Arrange: default and overridden parameter, payload, and output overrides across ReadDeploymentAndLocators, ReadAssetSupplyAndParameterSets, ReadEntitlementTransitionsAndLocks, ReadGrantRequestsBatch, and ReadAccountAndEnvelopeKeys.
/// Act: invoke every Operation 6–10 builder with defaults and explicit overrides.
/// Assert: default operations match their exact ChainOperation variants and every overridden field matches its expected value without clobbering unoverridden defaults.
#[test]
fn catalog_entitlement_grant_and_account_builders_apply_defaults_and_overrides() {
    // Arrange
    let alias_query = AssetLedgerQueryTarget::AliasKey {
        namespace: "crates.io".to_owned(),
        opaque_version_key: vec![0x01, 0x02, 0x03],
    };
    let custom_deployments = vec![build_deployment_id(
        DeploymentIdConstructorParamsOverrides::default(),
    )];
    let suite_filter =
        build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default());
    let requester = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [0x7A_u8; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    });

    // Act
    let dep_params = build_read_deployment_and_locators_params(
        ReadDeploymentAndLocatorsParamsOverrides::default(),
    );
    let dep_payload = build_read_deployment_and_locators_payload(
        ReadDeploymentAndLocatorsPayloadOverrides::default(),
    );
    let dep_output = build_read_deployment_and_locators_output(
        ReadDeploymentAndLocatorsOutputOverrides::default(),
    );
    let asset_params = build_read_asset_supply_and_parameter_sets_params(
        ReadAssetSupplyAndParameterSetsParamsOverrides::default(),
    );
    let asset_payload = build_read_asset_supply_and_parameter_sets_payload(
        ReadAssetSupplyAndParameterSetsPayloadOverrides {
            query: Some(alias_query.clone()),
            ..ReadAssetSupplyAndParameterSetsPayloadOverrides::default()
        },
    );
    let asset_output = build_read_asset_supply_and_parameter_sets_output(
        ReadAssetSupplyAndParameterSetsOutputOverrides {
            registered_deployments: Some(custom_deployments.clone()),
            ..ReadAssetSupplyAndParameterSetsOutputOverrides::default()
        },
    );
    let ent_params = build_read_entitlement_transitions_and_locks_params(
        ReadEntitlementTransitionsAndLocksParamsOverrides::default(),
    );
    let ent_payload = build_read_entitlement_transitions_and_locks_payload(
        ReadEntitlementTransitionsAndLocksPayloadOverrides {
            target_interval: Some(None),
            ..ReadEntitlementTransitionsAndLocksPayloadOverrides::default()
        },
    );
    let ent_output = build_read_entitlement_transitions_and_locks_output(
        ReadEntitlementTransitionsAndLocksOutputOverrides {
            active_or_latest_lock: Some(None),
            transitions: Some(Vec::new()),
            ..ReadEntitlementTransitionsAndLocksOutputOverrides::default()
        },
    );
    let grant_params =
        build_read_grant_requests_batch_params(ReadGrantRequestsBatchParamsOverrides {
            include_closed_requests: Some(true),
            ..ReadGrantRequestsBatchParamsOverrides::default()
        });
    let grant_payload =
        build_read_grant_requests_batch_payload(ReadGrantRequestsBatchPayloadOverrides {
            requester_filter: Some(Some(requester.clone())),
            page_offset: Some(12),
            max_page_items: Some(64),
            ..ReadGrantRequestsBatchPayloadOverrides::default()
        });
    let grant_output =
        build_read_grant_requests_batch_output(ReadGrantRequestsBatchOutputOverrides::default());
    let acct_params =
        build_read_account_and_envelope_keys_params(ReadAccountAndEnvelopeKeysParamsOverrides {
            suite_filter: Some(Some(suite_filter.clone())),
            ..ReadAccountAndEnvelopeKeysParamsOverrides::default()
        });
    let acct_payload =
        build_read_account_and_envelope_keys_payload(ReadAccountAndEnvelopeKeysPayloadOverrides {
            account_principal: Some(requester.clone()),
            ..ReadAccountAndEnvelopeKeysPayloadOverrides::default()
        });
    let acct_output = build_read_account_and_envelope_keys_output(
        ReadAccountAndEnvelopeKeysOutputOverrides::default(),
    );

    // Assert
    assert_eq!(
        dep_params.plan_params.operation(),
        ChainOperation::ReadDeploymentAndLocators
    );
    assert_eq!(
        dep_payload.reference.chain_identifier(),
        ChainIdentifier::Base
    );
    assert!(
        !dep_output
            .deployment
            .locators_view()
            .ciphertext_locators()
            .is_empty()
    );
    assert_eq!(
        asset_params.plan_params.operation(),
        ChainOperation::ReadAssetSupplyAndParameterSets
    );
    assert_eq!(asset_payload.query, alias_query);
    assert!(
        !asset_output
            .asset_state
            .supply_state()
            .has_protocol_supply_cap()
    );
    assert_eq!(asset_output.registered_deployments, custom_deployments);
    assert_eq!(
        ent_params.plan_params.operation(),
        ChainOperation::ReadEntitlementTransitionsAndLocks
    );
    assert_eq!(ent_payload.target_interval, None);
    assert_eq!(ent_output.active_or_latest_lock, None);
    assert!(ent_output.transitions.is_empty());
    assert_eq!(
        grant_params.plan_params.operation(),
        ChainOperation::ReadGrantRequestsBatch
    );
    assert!(grant_params.include_closed_requests);
    assert_eq!(grant_payload.requester_filter, Some(requester.clone()));
    assert_eq!(grant_payload.page_offset, 12);
    assert_eq!(grant_payload.max_page_items, 64);
    assert!(!grant_output.page.requests().is_empty());
    assert_eq!(
        acct_params.plan_params.operation(),
        ChainOperation::ReadAccountAndEnvelopeKeys
    );
    assert_eq!(acct_params.suite_filter, Some(suite_filter));
    assert_eq!(acct_payload.account_principal, requester);
    assert!(!acct_output.account_state.device_signers().is_empty());
} // catalog_entitlement_grant_and_account_builders_apply_defaults_and_overrides

/// Covers: LC-05, LC-06, LC-07, LC-10, LC-11, LC-12, LC-13, CD-04, BS36, BRANCH-PROOF-OUTCOME-BASE-RECEIPT-EVENTS, BRANCH-PROOF-OUTCOME-CHAIN-PQ-BUNDLE
/// Contract: Proof-verification query/operation builders, RecoverArchiveEnvelope builders, and EstimateFeeAndResources builders (taking handed ResourceEstimationTarget<'a>) honor Base defaults and Chain_PQ overrides across all four ResourceEstimationTarget variants.
/// Arrange: Chain_PQ principal, slot/event queries, VerifiedChainProofBundle, Chain_PQ ChainResourceEstimate, and all four ResourceEstimationTarget<'a> variants (UnsignedIntentCall, DeliveryStatementBundle, SignedIntentBorrow, ClaimVoucherBorrow).
/// Act: invoke default and overridden query, proof-verification, archive-recovery, and resource-estimation builders.
/// Assert: default VerifyStateAndEventProofsOutput projects ChainIdentifier::Base with None bundle, overridden Chain_PQ VerifyStateAndEventProofsOutput projects ChainIdentifier::ChainPq with Some(&bundle), archive defaults bind RecoverArchiveEnvelope, and estimate builders preserve all four target variants and Chain_PQ overrides.
#[test]
fn proof_archive_and_estimate_builders_apply_defaults_and_chain_pq_overrides() {
    // Arrange
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [0x91_u8; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    });
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..SettlementReferenceOverrides::default()
    });
    let pq_ctx = build_chain_read_observation_context(ChainReadObservationContextOverrides {
        settlement_reference: Some(pq_ref),
        ..ChainReadObservationContextOverrides::default()
    });
    let pq_bundle = build_verified_chain_proof_bundle(VerifiedChainProofBundleOverrides::default());
    let slot_query = build_state_proof_slot_query(StateProofSlotQueryOverrides {
        account_principal: Some(pq_principal.clone()),
        storage_slot_key_64b: Some([0x7E_u8; BYTES64_IDENTIFIER_BYTES]),
    });
    let event_query = build_receipt_event_filter_query(ReceiptEventFilterQueryOverrides {
        emitting_contract: Some(pq_principal.clone()),
        topic_filters: Some(vec![[0x8F_u8; BYTES64_IDENTIFIER_BYTES]]),
    });
    let pq_est_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::EstimateFeeAndResources),
        expected_chain: Some(ChainIdentifier::ChainPq),
        ..ChainStagePlanParamsOverrides::default()
    });
    let pq_estimate = build_chain_resource_estimate(ChainResourceEstimateOverrides {
        settlement_reference: Some(pq_ref),
        ..ChainResourceEstimateOverrides::default()
    });
    let unsigned_target = ResourceEstimationTarget::UnsignedIntentCall {
        action_kind: IntentActionKind::Deliver,
        caip2_chain_id: build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::ChainPq),
            chain_id: Some(9_001),
        }),
        acting_principal: pq_principal.clone(),
        target_contract: pq_principal.clone(),
        intent_nonce: build_intent_nonce(IntentNonceConstructorParamsOverrides::default()),
        call_payload_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };
    let delivery_target = ResourceEstimationTarget::DeliveryStatementBundle {
        action_kind: IntentActionKind::Deliver,
        statement: build_delivery_statement_product(
            DeliveryStatementConstructorParamsOverrides::default(),
        ),
        proof: build_delivery_proof_product(DeliveryProofConstructorParamsOverrides::default()),
    };
    let signed_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let claim_voucher =
        build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides::default());

    // Act
    let def_proof_params = build_verify_state_and_event_proofs_params(
        VerifyStateAndEventProofsParamsOverrides::default(),
    );
    let ovr_proof_payload =
        build_verify_state_and_event_proofs_payload(VerifyStateAndEventProofsPayloadOverrides {
            observation_context: Some(pq_ctx),
            reference: Some(pq_ref),
            state_slot_queries: Some(vec![slot_query.clone()]),
            event_log_queries: Some(vec![event_query.clone()]),
            supplied_proof_bundle: Some(Some(pq_bundle.clone())),
        });
    let def_proof_output = build_verify_state_and_event_proofs_output(
        VerifyStateAndEventProofsOutputOverrides::default(),
    );
    let pq_proof_output =
        build_verify_state_and_event_proofs_output(VerifyStateAndEventProofsOutputOverrides {
            verification: Some(ChainProofVerificationOutcome::ChainPqBundle(
                pq_bundle.clone(),
            )),
        });
    let arch_params =
        build_recover_archive_envelope_params(RecoverArchiveEnvelopeParamsOverrides::default());
    let arch_payload =
        build_recover_archive_envelope_payload(RecoverArchiveEnvelopePayloadOverrides {
            minimum_reference: Some(None),
            ..RecoverArchiveEnvelopePayloadOverrides::default()
        });
    let arch_output =
        build_recover_archive_envelope_output(RecoverArchiveEnvelopeOutputOverrides::default());
    let est_params =
        build_estimate_fee_and_resources_params(EstimateFeeAndResourcesParamsOverrides {
            plan_params: Some(pq_est_plan.clone()),
            input_form: Some(ResourceEstimationInputForm::UnsignedIntentTranscript(
                ChainIdentifier::ChainPq
                    .chain_forms_identifier()
                    .intent_transcript_form(),
            )),
            is_priced_settlement: Some(true),
        });
    let est_unsigned = build_estimate_fee_and_resources_payload(
        unsigned_target,
        EstimateFeeAndResourcesPayloadOverrides {
            observation_context: Some(pq_ctx),
            reference: Some(pq_ref),
        },
    );
    let est_delivery = build_estimate_fee_and_resources_payload(
        delivery_target,
        EstimateFeeAndResourcesPayloadOverrides::default(),
    );
    let est_signed = build_estimate_fee_and_resources_payload(
        ResourceEstimationTarget::SignedIntentBorrow {
            signed_intent: &signed_intent,
        },
        EstimateFeeAndResourcesPayloadOverrides::default(),
    );
    let est_voucher = build_estimate_fee_and_resources_payload(
        ResourceEstimationTarget::ClaimVoucherBorrow {
            claim_voucher: &claim_voucher,
        },
        EstimateFeeAndResourcesPayloadOverrides::default(),
    );
    let est_output =
        build_estimate_fee_and_resources_output(EstimateFeeAndResourcesOutputOverrides {
            resource_estimate: Some(pq_estimate.clone()),
        });

    // Assert
    assert_eq!(
        def_proof_params.plan_params.operation(),
        ChainOperation::VerifyStateAndEventProofs
    );
    assert_eq!(ovr_proof_payload.observation_context, pq_ctx);
    assert_eq!(ovr_proof_payload.reference, pq_ref);
    assert_eq!(ovr_proof_payload.state_slot_queries, vec![slot_query]);
    assert_eq!(ovr_proof_payload.event_log_queries, vec![event_query]);
    assert_eq!(
        ovr_proof_payload.supplied_proof_bundle,
        Some(pq_bundle.clone())
    );
    assert_eq!(
        def_proof_output.verification.chain_identifier(),
        ChainIdentifier::Base
    );
    assert_eq!(def_proof_output.verification.chain_pq_bundle(), None);
    assert_eq!(
        pq_proof_output.verification.chain_identifier(),
        ChainIdentifier::ChainPq
    );
    assert_eq!(
        pq_proof_output.verification.settlement_reference(),
        *pq_bundle.settlement_reference()
    );
    assert_eq!(
        pq_proof_output.verification.chain_pq_bundle(),
        Some(&pq_bundle)
    );
    assert_eq!(
        arch_params.plan_params.operation(),
        ChainOperation::RecoverArchiveEnvelope
    );
    assert_eq!(arch_payload.minimum_reference, None);
    assert_eq!(
        arch_output
            .recovered_envelope
            .settlement_reference()
            .chain_identifier(),
        ChainIdentifier::Base
    );
    assert_eq!(est_params.plan_params, pq_est_plan);
    assert_eq!(
        est_params.input_form,
        ResourceEstimationInputForm::UnsignedIntentTranscript(
            ChainIdentifier::ChainPq
                .chain_forms_identifier()
                .intent_transcript_form()
        )
    );
    assert!(est_params.is_priced_settlement);
    assert_eq!(est_unsigned.observation_context, pq_ctx);
    assert_eq!(est_unsigned.reference, pq_ref);
    assert!(matches!(
        est_unsigned.target,
        ResourceEstimationTarget::UnsignedIntentCall { .. }
    ));
    assert!(matches!(
        est_delivery.target,
        ResourceEstimationTarget::DeliveryStatementBundle { .. }
    ));
    assert!(matches!(
        est_signed.target,
        ResourceEstimationTarget::SignedIntentBorrow { .. }
    ));
    assert!(matches!(
        est_voucher.target,
        ResourceEstimationTarget::ClaimVoucherBorrow { .. }
    ));
    assert_eq!(est_output.resource_estimate, pq_estimate);
} // proof_archive_and_estimate_builders_apply_defaults_and_chain_pq_overrides
