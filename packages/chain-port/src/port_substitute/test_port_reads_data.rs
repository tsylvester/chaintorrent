//! Unit tests for post-admission authorization, catalog, proof-verification, archive-recovery, and non-consuming single-use estimation reads on [`super::ChainPortSubstitute`].

use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherReceiptParams, SignedIntentReceiptParams,
};

use crate::declaration::{
    ChainOperation, ChainStagePlanParamsOverrides, ResourceEstimationInputForm,
    build_chain_stage_plan_params,
};
use crate::error::{
    ChainError, ChainPreEffectDisposition, ChainValidErrorParams, ChainValidFailureEnvelope,
};
use crate::ledger_views::{
    AuthorizationDecision, AuthorizationDenialReason, AuthorizationEvaluationOutcome,
    AuthorizationItemEvaluationOverrides, ChainIdentifier, build_authorization_item_evaluation,
};
use crate::port::{
    AssetLedgerQueryTarget, EstimateFeeAndResourcesParams, EstimateFeeAndResourcesPayload,
    EvaluateAuthorizationBatchParams, EvaluateAuthorizationBatchPayload,
    EvaluateAuthorizationParams, EvaluateAuthorizationPayload, IChainPort,
    ReadAccountAndEnvelopeKeysParams, ReadAccountAndEnvelopeKeysPayload,
    ReadAssetSupplyAndParameterSetsParams, ReadAssetSupplyAndParameterSetsPayload,
    ReadDeploymentAndLocatorsParams, ReadDeploymentAndLocatorsPayload,
    ReadEntitlementTransitionsAndLocksParams, ReadEntitlementTransitionsAndLocksPayload,
    ReadGrantRequestsBatchParams, ReadGrantRequestsBatchPayload, RecoverArchiveEnvelopeParams,
    RecoverArchiveEnvelopePayload, ResourceEstimationTarget, VerifyStateAndEventProofsParams,
    VerifyStateAndEventProofsPayload,
};

use super::test::poll_ready;
use super::{
    ChainPortContractPayloadOverrides, ChainPortSubstituteOverrides, ChainSubstituteActivePosture,
    ChainSubstituteDivergentOverlay, ChainSubstituteMemberError, ConfigureEndpointPostureParams,
    ConfigureEndpointPosturePayload, build_chain_port_contract_payload,
    build_chain_port_substitute,
};

/// Covers: XA-06@v3, EC-08, BRANCH-PORT-AUTHORIZATION-SINGLE-AND-BATCH-LIFECYCLE, BRANCH-PORT-DEPLOYMENT-ASSET-TRANSITION-GRANT-AND-ACCOUNT-READS, BRANCH-PORT-PROOFS-ARCHIVE-ENVELOPE-AND-NON-CONSUMING-ESTIMATE
/// Contract: all post-admission data, proof, archive, and non-consuming single-use estimation reads execute read-only across Chain_PQ, respect DivergentOverlay conflicting evaluation and proof corruption, and leave borrowed SignedIntentProduct and ClaimVoucherProduct unconsumed.
/// Arrange: seeded Chain_PQ ChainPortSubstitute and coherent ChainPortContractPayload carrying borrowed SignedIntentProduct and ClaimVoucherProduct plus a Denied DivergentOverlay evaluation.
/// Act: invoke evaluate_authorization, evaluate_authorization_batch, read_deployment_and_locators, read_asset_supply_and_parameter_sets (alias), read_entitlement_transitions_and_locks, read_grant_requests_batch, read_account_and_envelope_keys, verify_state_and_event_proofs, recover_archive_envelope, estimate_fee_and_resources (both borrows), then enable DivergentOverlay conflicting evaluation and proof corruption and re-run evaluate_authorization and verify_state_and_event_proofs.
/// Assert: every healthy read returns Ok with matching keys, borrowed wrappers decode cleanly afterward, DivergentOverlay serves conflicting_eval, and corrupted proof returns whole-error ChainError carrying EndpointDataCorruption.
#[test]
fn all_post_admission_data_proof_archive_and_estimate_reads_preserve_single_use_and_overlay() {
    // Arrange
    let sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..Default::default()
    });
    let seed = build_chain_port_contract_payload(ChainPortContractPayloadOverrides {
        expected_chain: Some(ChainIdentifier::ChainPq),
        ..Default::default()
    });
    let decl = poll_ready(
        sub.read_service_declaration(seed.pre_fold_params.clone(), seed.pre_fold_payload.clone()),
    )
    .expect("ChainPq pre-fold declaration")
    .member_declaration;
    let scope = decl.access_scope().clone();
    let conflicting_eval =
        build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
            attempt_context: Some(seed.attempt_context.clone()),
            outcome: Some(AuthorizationEvaluationOutcome::Denied {
                reason: AuthorizationDenialReason::PrincipalNotCurrentHolder,
                active_interval: None,
            }),
            ..Default::default()
        });
    let auth_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::EvaluateAuthorization),
        expected_chain: Some(ChainIdentifier::ChainPq),
        required_access_scope: Some(scope.clone()),
        ..Default::default()
    });
    let proofs_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::VerifyStateAndEventProofs),
        expected_chain: Some(ChainIdentifier::ChainPq),
        required_access_scope: Some(scope.clone()),
        ..Default::default()
    });
    let estimate_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::EstimateFeeAndResources),
        expected_chain: Some(ChainIdentifier::ChainPq),
        required_access_scope: Some(scope.clone()),
        ..Default::default()
    });

    // Act
    let auth = poll_ready(sub.evaluate_authorization(
        EvaluateAuthorizationParams {
            plan_params: auth_plan.clone(),
        },
        EvaluateAuthorizationPayload {
            observation_context: seed.observation_context,
            reference: seed.active_reference,
            attempt_context: seed.attempt_context.clone(),
        },
    ))
    .expect("evaluate_authorization");
    let batch = poll_ready(sub.evaluate_authorization_batch(
        EvaluateAuthorizationBatchParams {
            plan_params: build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::EvaluateAuthorizationBatch),
                expected_chain: Some(ChainIdentifier::ChainPq),
                required_access_scope: Some(scope.clone()),
                ..Default::default()
            }),
        },
        EvaluateAuthorizationBatchPayload {
            observation_context: seed.observation_context,
            batch_request: seed.batch_request.clone(),
        },
    ))
    .expect("evaluate_authorization_batch");
    let dep = poll_ready(sub.read_deployment_and_locators(
        ReadDeploymentAndLocatorsParams {
            plan_params: build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadDeploymentAndLocators),
                expected_chain: Some(ChainIdentifier::ChainPq),
                required_access_scope: Some(scope.clone()),
                ..Default::default()
            }),
        },
        ReadDeploymentAndLocatorsPayload {
            observation_context: seed.observation_context,
            reference: seed.active_reference,
            deployment_id: seed.deployment_id.clone(),
        },
    ))
    .expect("read_deployment_and_locators");
    let asset_alias = poll_ready(sub.read_asset_supply_and_parameter_sets(
        ReadAssetSupplyAndParameterSetsParams {
            plan_params: build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadAssetSupplyAndParameterSets),
                expected_chain: Some(ChainIdentifier::ChainPq),
                required_access_scope: Some(scope.clone()),
                ..Default::default()
            }),
        },
        ReadAssetSupplyAndParameterSetsPayload {
            observation_context: seed.observation_context,
            reference: seed.active_reference,
            query: AssetLedgerQueryTarget::AliasKey {
                namespace: "crates.io".to_owned(),
                opaque_version_key: b"v1.0.0".to_vec(),
            },
        },
    ))
    .expect("read_asset_supply_and_parameter_sets via alias");
    let trans = poll_ready(sub.read_entitlement_transitions_and_locks(
        ReadEntitlementTransitionsAndLocksParams {
            plan_params: build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadEntitlementTransitionsAndLocks),
                expected_chain: Some(ChainIdentifier::ChainPq),
                required_access_scope: Some(scope.clone()),
                ..Default::default()
            }),
        },
        ReadEntitlementTransitionsAndLocksPayload {
            observation_context: seed.observation_context,
            reference: seed.active_reference,
            entitlement_contract: seed.entitlement_contract.clone(),
            entitlement_id: seed.entitlement_id.clone(),
            target_interval: seed.target_interval.clone(),
        },
    ))
    .expect("read_entitlement_transitions_and_locks");
    let grants = poll_ready(sub.read_grant_requests_batch(
        ReadGrantRequestsBatchParams {
            plan_params: build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadGrantRequestsBatch),
                expected_chain: Some(ChainIdentifier::ChainPq),
                required_access_scope: Some(scope.clone()),
                ..Default::default()
            }),
            include_closed_requests: seed.grant_include_closed,
        },
        ReadGrantRequestsBatchPayload {
            observation_context: seed.observation_context,
            reference: seed.active_reference,
            asset_root: seed.grant_asset_root,
            requester_filter: seed.grant_requester_filter.clone(),
            page_offset: seed.grant_page_offset,
            max_page_items: seed.grant_max_page_items,
        },
    ))
    .expect("read_grant_requests_batch");
    let acct = poll_ready(sub.read_account_and_envelope_keys(
        ReadAccountAndEnvelopeKeysParams {
            plan_params: build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadAccountAndEnvelopeKeys),
                expected_chain: Some(ChainIdentifier::ChainPq),
                required_access_scope: Some(scope.clone()),
                ..Default::default()
            }),
            suite_filter: seed.account_suite_filter.clone(),
        },
        ReadAccountAndEnvelopeKeysPayload {
            observation_context: seed.observation_context,
            reference: seed.active_reference,
            account_principal: seed.account_principal.clone(),
        },
    ))
    .expect("read_account_and_envelope_keys");
    let proofs = poll_ready(sub.verify_state_and_event_proofs(
        VerifyStateAndEventProofsParams {
            plan_params: proofs_plan.clone(),
        },
        VerifyStateAndEventProofsPayload {
            observation_context: seed.observation_context,
            reference: seed.active_reference,
            state_slot_queries: seed.proof_state_slot_queries.clone(),
            event_log_queries: seed.proof_event_log_queries.clone(),
            supplied_proof_bundle: seed.proof_supplied_bundle.clone(),
        },
    ))
    .expect("verify_state_and_event_proofs");
    let archive = poll_ready(sub.recover_archive_envelope(
        RecoverArchiveEnvelopeParams {
            plan_params: build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::RecoverArchiveEnvelope),
                expected_chain: Some(ChainIdentifier::ChainPq),
                required_access_scope: Some(scope),
                ..Default::default()
            }),
        },
        RecoverArchiveEnvelopePayload {
            observation_context: seed.observation_context,
            minimum_reference: seed.archive_minimum_reference,
            lookup_key: seed.archive_lookup_key.clone(),
        },
    ))
    .expect("recover_archive_envelope");
    let est_intent = poll_ready(sub.estimate_fee_and_resources(
        EstimateFeeAndResourcesParams {
            plan_params: estimate_plan.clone(),
            input_form: ResourceEstimationInputForm::BorrowedSignedIntent(
                seed.estimate_signed_intent.form_descriptor(),
            ),
            is_priced_settlement: seed.estimate_is_priced_settlement,
        },
        EstimateFeeAndResourcesPayload {
            observation_context: seed.observation_context,
            reference: seed.active_reference,
            target: ResourceEstimationTarget::SignedIntentBorrow {
                signed_intent: &seed.estimate_signed_intent,
            },
        },
    ))
    .expect("estimate signed intent borrow");
    let est_voucher = poll_ready(sub.estimate_fee_and_resources(
        EstimateFeeAndResourcesParams {
            plan_params: estimate_plan,
            input_form: ResourceEstimationInputForm::BorrowedClaimVoucher(
                seed.estimate_claim_voucher.form_descriptor(),
            ),
            is_priced_settlement: seed.estimate_is_priced_settlement,
        },
        EstimateFeeAndResourcesPayload {
            observation_context: seed.observation_context,
            reference: seed.active_reference,
            target: ResourceEstimationTarget::ClaimVoucherBorrow {
                claim_voucher: &seed.estimate_claim_voucher,
            },
        },
    ))
    .expect("estimate claim voucher borrow");

    let _ = sub
        .configure_endpoint_posture(
            ConfigureEndpointPostureParams {
                expected_chain: ChainIdentifier::ChainPq,
            },
            ConfigureEndpointPosturePayload {
                posture: ChainSubstituteActivePosture::DivergentOverlay(Box::new(
                    ChainSubstituteDivergentOverlay {
                        target_reference: seed.active_reference,
                        conflicting_evaluation: Some(conflicting_eval.clone()),
                        conflicting_batch_page: None,
                        conflicting_interval_state: None,
                        corrupt_proof_verification: true,
                    },
                )),
            },
        )
        .expect("configure corrupt proof overlay");
    let overlay_auth = poll_ready(sub.evaluate_authorization(
        EvaluateAuthorizationParams {
            plan_params: auth_plan,
        },
        EvaluateAuthorizationPayload {
            observation_context: seed.observation_context,
            reference: seed.active_reference,
            attempt_context: seed.attempt_context,
        },
    ))
    .expect("evaluate_authorization under DivergentOverlay");
    let corrupt_err = poll_ready(sub.verify_state_and_event_proofs(
        VerifyStateAndEventProofsParams {
            plan_params: proofs_plan,
        },
        VerifyStateAndEventProofsPayload {
            observation_context: seed.observation_context,
            reference: seed.active_reference,
            state_slot_queries: seed.proof_state_slot_queries,
            event_log_queries: seed.proof_event_log_queries,
            supplied_proof_bundle: None,
        },
    ))
    .expect_err("corrupt proof returns EndpointDataCorruption");

    // Assert
    assert_eq!(
        auth.evaluation.decision(),
        AuthorizationDecision::Authorized
    );
    assert_eq!(batch.page.evaluations().len(), 1);
    assert_eq!(dep.deployment.deployment_id(), &seed.deployment_id);
    assert_eq!(asset_alias.asset_state.asset_root(), &seed.grant_asset_root);
    assert_eq!(trans.interval_state.entitlement_id(), &seed.entitlement_id);
    assert_eq!(grants.page.requests().len(), 1);
    assert_eq!(
        acct.account_state.account_principal(),
        &seed.account_principal
    );
    assert_eq!(
        proofs.verification.chain_identifier(),
        ChainIdentifier::ChainPq
    );
    assert_eq!(
        archive.recovered_envelope.lookup_key(),
        &seed.archive_lookup_key
    );
    assert_eq!(
        est_intent.resource_estimate.settlement_reference(),
        &seed.active_reference
    );
    assert_eq!(
        est_voucher.resource_estimate.settlement_reference(),
        &seed.active_reference
    );
    assert!(
        seed.estimate_signed_intent
            .decode_receipt(SignedIntentReceiptParams {
                accepted_form: seed.estimate_signed_intent.form_descriptor(),
            })
            .is_ok()
    );
    assert!(
        seed.estimate_claim_voucher
            .decode_receipt(ClaimVoucherReceiptParams {
                accepted_form: seed.estimate_claim_voucher.form_descriptor(),
            })
            .is_ok()
    );
    assert_eq!(overlay_auth.evaluation, conflicting_eval);
    let expected_corrupt_source = ChainSubstituteMemberError::EndpointDataCorruption {
        chain: ChainIdentifier::ChainPq,
        operation: ChainOperation::VerifyStateAndEventProofs,
    };
    assert_eq!(
        corrupt_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::PreEffectMember {
                disposition: ChainPreEffectDisposition::ValueRefusal,
                member: ChainIdentifier::ChainPq,
                operation: ChainOperation::VerifyStateAndEventProofs,
                source: Box::new(expected_corrupt_source),
                recovered_input: None,
            },
            observation_context: Some(seed.observation_context),
        })
    );
    assert_eq!(
        corrupt_err.downcast_member_source_ref::<ChainSubstituteMemberError>(),
        Some(&expected_corrupt_source)
    );
} // all_post_admission_data_proof_archive_and_estimate_reads_preserve_single_use_and_overlay
