//! Unit tests verifying default construction and explicit field overrides for Operations 1–5 `test-support` builders across `Base` and `Chain_PQ` in [`super`].

use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration::{
    ChainAccessScopeOverrides, ChainMemberDeclarationOverrides, ChainOperation,
    ChainStagePlanParamsOverrides, build_chain_access_scope, build_chain_member_declaration,
    build_chain_stage_plan_params,
};
use crate::ledger_views::{
    AttemptContextOverrides, AuthorizationBatchPageViewOverrides,
    AuthorizationEvaluationBatchRequestOverrides, AuthorizationItemEvaluationOverrides,
    ChainIdentifier, ChainReadObservationContextOverrides, ReferenceTierInspectionViewOverrides,
    SettlementReferenceOverrides, build_attempt_context, build_authorization_batch_page_view,
    build_authorization_evaluation_batch_request, build_authorization_item_evaluation,
    build_chain_read_observation_context, build_reference_tier_inspection_view,
    build_settlement_reference,
};

use super::mock::{
    CurrentSettlementReferenceOutputOverrides, CurrentSettlementReferenceParamsOverrides,
    CurrentSettlementReferencePayloadOverrides, EvaluateAuthorizationBatchOutputOverrides,
    EvaluateAuthorizationBatchParamsOverrides, EvaluateAuthorizationBatchPayloadOverrides,
    EvaluateAuthorizationOutputOverrides, EvaluateAuthorizationParamsOverrides,
    EvaluateAuthorizationPayloadOverrides, InspectReferenceTierOutputOverrides,
    InspectReferenceTierParamsOverrides, InspectReferenceTierPayloadOverrides,
    ReadServiceDeclarationOutputOverrides, ReadServiceDeclarationParamsOverrides,
    ReadServiceDeclarationPayloadOverrides, build_current_settlement_reference_output,
    build_current_settlement_reference_params, build_current_settlement_reference_payload,
    build_evaluate_authorization_batch_output, build_evaluate_authorization_batch_params,
    build_evaluate_authorization_batch_payload, build_evaluate_authorization_output,
    build_evaluate_authorization_params, build_evaluate_authorization_payload,
    build_inspect_reference_tier_output, build_inspect_reference_tier_params,
    build_inspect_reference_tier_payload, build_read_service_declaration_output,
    build_read_service_declaration_params, build_read_service_declaration_payload,
};

/// Covers: LC-01, LC-03, LC-06, LC-09, LC-11, FF-04, LI-01, R10
/// Contract: ReadServiceDeclaration Params, Payload, and Output builders produce aligned Base defaults and honor Chain_PQ and explicit field overrides without clobbering unoverridden fields.
/// Arrange: default Base overrides and explicit Chain_PQ overrides across ReadServiceDeclarationParamsOverrides, ReadServiceDeclarationPayloadOverrides, and ReadServiceDeclarationOutputOverrides.
/// Act: invoke build_read_service_declaration_params, build_read_service_declaration_payload, and build_read_service_declaration_output for both Base default and Chain_PQ overridden rows.
/// Assert: Base defaults emit Base / DualStage / WebPki / Soft / eip155:8453 with Some release set and TLS profile, while Chain_PQ overrides apply expected_chain, PostQuantumOnly, Pinned, Hard, None optional products, and Chain_PQ declaration/head.
#[test]
fn read_service_declaration_builders_apply_base_defaults_and_chain_pq_overrides() {
    // Arrange
    let pq_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..ChainAccessScopeOverrides::default()
    });
    let pq_caip2 = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(9_001),
    });
    let pq_decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(ChainIdentifier::ChainPq),
        ..ChainMemberDeclarationOverrides::default()
    });
    let pq_head = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        settlement_tier: Some(SettlementTierIdentifier::Hard),
        ..SettlementReferenceOverrides::default()
    });

    // Act
    let base_params =
        build_read_service_declaration_params(ReadServiceDeclarationParamsOverrides::default());
    let pq_params = build_read_service_declaration_params(ReadServiceDeclarationParamsOverrides {
        expected_chain: Some(ChainIdentifier::ChainPq),
        required_access_scope: Some(pq_scope.clone()),
        release_compatibility_form: None,
        expected_tls_profile_form: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        target_minimum_tier: Some(SettlementTierIdentifier::Hard),
    });
    let base_payload =
        build_read_service_declaration_payload(ReadServiceDeclarationPayloadOverrides::default());
    let pq_payload =
        build_read_service_declaration_payload(ReadServiceDeclarationPayloadOverrides {
            expected_caip2_chain_id: Some(pq_caip2.clone()),
            release_compatibility_set: Some(None),
            active_tls_profile: Some(None),
            observed_now_unix_seconds: Some(1_700_000_500),
        });
    let base_output =
        build_read_service_declaration_output(ReadServiceDeclarationOutputOverrides::default());
    let pq_output = build_read_service_declaration_output(ReadServiceDeclarationOutputOverrides {
        member_declaration: Some(pq_decl.clone()),
        observed_head_reference: Some(pq_head),
    });

    // Assert
    assert_eq!(base_params.expected_chain, ChainIdentifier::Base);
    assert_eq!(
        base_params.release_compatibility_form,
        ReleaseCompatibilitySetFormDescriptor::DualStage
    );
    assert_eq!(
        base_params.expected_tls_profile_form,
        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint
    );
    assert_eq!(
        base_params.target_minimum_tier,
        SettlementTierIdentifier::Soft
    );
    assert_eq!(pq_params.expected_chain, ChainIdentifier::ChainPq);
    assert_eq!(pq_params.required_access_scope, pq_scope);
    assert_eq!(
        pq_params.release_compatibility_form,
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly
    );
    assert_eq!(
        pq_params.expected_tls_profile_form,
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
    );
    assert_eq!(
        pq_params.target_minimum_tier,
        SettlementTierIdentifier::Hard
    );
    assert_eq!(
        base_payload.expected_caip2_chain_id.as_caip2_text(),
        "eip155:8453"
    );
    assert!(base_payload.release_compatibility_set.is_some());
    assert!(base_payload.active_tls_profile.is_some());
    assert_eq!(base_payload.observed_now_unix_seconds, 1_700_000_060);
    assert_eq!(pq_payload.expected_caip2_chain_id, pq_caip2);
    assert_eq!(pq_payload.release_compatibility_set, None);
    assert_eq!(pq_payload.active_tls_profile, None);
    assert_eq!(pq_payload.observed_now_unix_seconds, 1_700_000_500);
    assert_eq!(
        base_output.member_declaration.identifier(),
        ChainIdentifier::Base
    );
    assert_eq!(
        base_output.observed_head_reference.chain_identifier(),
        ChainIdentifier::Base
    );
    assert_eq!(pq_output.member_declaration, pq_decl);
    assert_eq!(pq_output.observed_head_reference, pq_head);
} // read_service_declaration_builders_apply_base_defaults_and_chain_pq_overrides

/// Covers: LC-04
/// Contract: CurrentSettlementReference and InspectReferenceTier builders default plan_params to their matching ChainOperation and honor explicit Chain_PQ, tier, checkpoint, timestamp, and replacement_reference overrides.
/// Arrange: default Base overrides alongside Chain_PQ SettlementReference, ChainReadObservationContext, ReferenceTierInspectionView, and ChainStagePlanParams overrides.
/// Act: build default and overridden Params, Payload, and Output structs for CurrentSettlementReference and InspectReferenceTier.
/// Assert: default operations equal CurrentSettlementReference and InspectReferenceTier with None replacement_reference, while overridden structs reflect every explicit Chain_PQ field.
#[test]
fn settlement_reference_and_tier_inspection_builders_apply_defaults_and_overrides() {
    // Arrange
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        block_height: Some(2_048),
        settlement_tier: Some(SettlementTierIdentifier::Settled),
        ..SettlementReferenceOverrides::default()
    });
    let pq_replacement = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        block_height: Some(2_049),
        settlement_tier: Some(SettlementTierIdentifier::Hard),
        ..SettlementReferenceOverrides::default()
    });
    let pq_ctx = build_chain_read_observation_context(ChainReadObservationContextOverrides {
        settlement_reference: Some(pq_ref),
        ..ChainReadObservationContextOverrides::default()
    });
    let pq_cur_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::CurrentSettlementReference),
        expected_chain: Some(ChainIdentifier::ChainPq),
        ..ChainStagePlanParamsOverrides::default()
    });
    let pq_insp_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::InspectReferenceTier),
        expected_chain: Some(ChainIdentifier::ChainPq),
        ..ChainStagePlanParamsOverrides::default()
    });
    let pq_inspection =
        build_reference_tier_inspection_view(ReferenceTierInspectionViewOverrides {
            read_reference: Some(pq_ref),
            ..ReferenceTierInspectionViewOverrides::default()
        });

    // Act
    let def_cur_params = build_current_settlement_reference_params(
        CurrentSettlementReferenceParamsOverrides::default(),
    );
    let ovr_cur_params =
        build_current_settlement_reference_params(CurrentSettlementReferenceParamsOverrides {
            plan_params: Some(pq_cur_plan.clone()),
            target_tier: Some(SettlementTierIdentifier::Settled),
        });
    let ovr_cur_payload =
        build_current_settlement_reference_payload(CurrentSettlementReferencePayloadOverrides {
            observation_context: Some(pq_ctx),
        });
    let ovr_cur_output =
        build_current_settlement_reference_output(CurrentSettlementReferenceOutputOverrides {
            reference: Some(pq_ref),
        });
    let def_insp_params =
        build_inspect_reference_tier_params(InspectReferenceTierParamsOverrides::default());
    let ovr_insp_params =
        build_inspect_reference_tier_params(InspectReferenceTierParamsOverrides {
            plan_params: Some(pq_insp_plan.clone()),
        });
    let def_insp_payload =
        build_inspect_reference_tier_payload(InspectReferenceTierPayloadOverrides::default());
    let ovr_insp_payload =
        build_inspect_reference_tier_payload(InspectReferenceTierPayloadOverrides {
            observation_context: Some(pq_ctx),
            checkpoint: Some(pq_ref),
            observed_now_unix_seconds: Some(1_700_000_180),
        });
    let def_insp_output =
        build_inspect_reference_tier_output(InspectReferenceTierOutputOverrides::default());
    let ovr_insp_output =
        build_inspect_reference_tier_output(InspectReferenceTierOutputOverrides {
            inspection: Some(pq_inspection.clone()),
            replacement_reference: Some(Some(pq_replacement)),
        });

    // Assert
    assert_eq!(
        def_cur_params.plan_params.operation(),
        ChainOperation::CurrentSettlementReference
    );
    assert_eq!(def_cur_params.target_tier, SettlementTierIdentifier::Soft);
    assert_eq!(ovr_cur_params.plan_params, pq_cur_plan);
    assert_eq!(
        ovr_cur_params.target_tier,
        SettlementTierIdentifier::Settled
    );
    assert_eq!(ovr_cur_payload.observation_context, pq_ctx);
    assert_eq!(ovr_cur_output.reference, pq_ref);
    assert_eq!(
        def_insp_params.plan_params.operation(),
        ChainOperation::InspectReferenceTier
    );
    assert_eq!(ovr_insp_params.plan_params, pq_insp_plan);
    assert_eq!(def_insp_payload.observed_now_unix_seconds, 1_700_000_060);
    assert_eq!(ovr_insp_payload.observation_context, pq_ctx);
    assert_eq!(ovr_insp_payload.checkpoint, pq_ref);
    assert_eq!(ovr_insp_payload.observed_now_unix_seconds, 1_700_000_180);
    assert_eq!(def_insp_output.replacement_reference, None);
    assert_eq!(ovr_insp_output.inspection, pq_inspection);
    assert_eq!(ovr_insp_output.replacement_reference, Some(pq_replacement));
} // settlement_reference_and_tier_inspection_builders_apply_defaults_and_overrides

/// Covers: LC-02, LC-04, LC-06, LC-11, LC-12, LC-13, BS36
/// Contract: EvaluateAuthorization and EvaluateAuthorizationBatch builders default plan_params to their matching ChainOperation and apply Chain_PQ context, batch request, evaluation, and page overrides.
/// Arrange: Chain_PQ SettlementReference, AttemptContext, AuthorizationItemEvaluation, AuthorizationEvaluationBatchRequest, and AuthorizationBatchPageView fixtures.
/// Act: invoke default and overridden single and batch authorization builders.
/// Assert: default builders bind EvaluateAuthorization and EvaluateAuthorizationBatch on Base, and overridden builders carry the exact Chain_PQ fixtures.
#[test]
fn authorization_and_batch_builders_apply_defaults_and_chain_pq_overrides() {
    // Arrange
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..SettlementReferenceOverrides::default()
    });
    let pq_ctx = build_chain_read_observation_context(ChainReadObservationContextOverrides {
        settlement_reference: Some(pq_ref),
        ..ChainReadObservationContextOverrides::default()
    });
    let pq_attempt = build_attempt_context(AttemptContextOverrides {
        settlement_reference: Some(pq_ref),
        ..AttemptContextOverrides::default()
    });
    let pq_eval = build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
        attempt_context: Some(pq_attempt.clone()),
        ..AuthorizationItemEvaluationOverrides::default()
    });
    let pq_batch_req = build_authorization_evaluation_batch_request(
        AuthorizationEvaluationBatchRequestOverrides {
            settlement_reference: Some(pq_ref),
            contexts: Some(vec![pq_attempt.clone()]),
            ..AuthorizationEvaluationBatchRequestOverrides::default()
        },
    );
    let pq_page = build_authorization_batch_page_view(AuthorizationBatchPageViewOverrides {
        settlement_reference: Some(pq_ref),
        evaluations: Some(vec![pq_eval.clone()]),
        total_requested_items: Some(1),
        next_page_offset: Some(None),
        ..AuthorizationBatchPageViewOverrides::default()
    });
    let pq_auth_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::EvaluateAuthorization),
        expected_chain: Some(ChainIdentifier::ChainPq),
        ..ChainStagePlanParamsOverrides::default()
    });
    let pq_batch_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(ChainOperation::EvaluateAuthorizationBatch),
        expected_chain: Some(ChainIdentifier::ChainPq),
        ..ChainStagePlanParamsOverrides::default()
    });

    // Act
    let def_auth_params =
        build_evaluate_authorization_params(EvaluateAuthorizationParamsOverrides::default());
    let ovr_auth_params =
        build_evaluate_authorization_params(EvaluateAuthorizationParamsOverrides {
            plan_params: Some(pq_auth_plan.clone()),
        });
    let ovr_auth_payload =
        build_evaluate_authorization_payload(EvaluateAuthorizationPayloadOverrides {
            observation_context: Some(pq_ctx),
            reference: Some(pq_ref),
            attempt_context: Some(pq_attempt.clone()),
        });
    let ovr_auth_output =
        build_evaluate_authorization_output(EvaluateAuthorizationOutputOverrides {
            evaluation: Some(pq_eval.clone()),
        });
    let def_batch_params = build_evaluate_authorization_batch_params(
        EvaluateAuthorizationBatchParamsOverrides::default(),
    );
    let ovr_batch_params =
        build_evaluate_authorization_batch_params(EvaluateAuthorizationBatchParamsOverrides {
            plan_params: Some(pq_batch_plan.clone()),
        });
    let ovr_batch_payload =
        build_evaluate_authorization_batch_payload(EvaluateAuthorizationBatchPayloadOverrides {
            observation_context: Some(pq_ctx),
            batch_request: Some(pq_batch_req.clone()),
        });
    let ovr_batch_output =
        build_evaluate_authorization_batch_output(EvaluateAuthorizationBatchOutputOverrides {
            page: Some(pq_page.clone()),
        });

    // Assert
    assert_eq!(
        def_auth_params.plan_params.operation(),
        ChainOperation::EvaluateAuthorization
    );
    assert_eq!(ovr_auth_params.plan_params, pq_auth_plan);
    assert_eq!(ovr_auth_payload.observation_context, pq_ctx);
    assert_eq!(ovr_auth_payload.reference, pq_ref);
    assert_eq!(ovr_auth_payload.attempt_context, pq_attempt);
    assert_eq!(ovr_auth_output.evaluation, pq_eval);
    assert_eq!(
        def_batch_params.plan_params.operation(),
        ChainOperation::EvaluateAuthorizationBatch
    );
    assert_eq!(ovr_batch_params.plan_params, pq_batch_plan);
    assert_eq!(ovr_batch_payload.observation_context, pq_ctx);
    assert_eq!(ovr_batch_payload.batch_request, pq_batch_req);
    assert_eq!(ovr_batch_output.page, pq_page);
} // authorization_and_batch_builders_apply_defaults_and_chain_pq_overrides
