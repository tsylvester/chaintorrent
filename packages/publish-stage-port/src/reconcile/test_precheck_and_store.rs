//! Unit tests for pre-dispatch member selection and pre-reconcile form acceptance in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, SidecarEntryFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialForm, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage,
    PublishKeyHierarchyFormOverrides, PublishStageIdentifier, PublishStageInputFormsOverrides,
    PublishStageInputSlotRole, PublishStageMemberDeclarationOverrides, PublishStageOperationKind,
    PublishStagePlanParamsOverrides, build_publish_key_hierarchy_form,
    build_publish_stage_input_forms, build_publish_stage_member_declaration,
    build_publish_stage_plan_params,
};
use crate::error::{
    PreEffectRefusalErrorParams, PublishStageError, PublishStageFailedCapability,
    PublishStagePreEffectDisposition, PublishStagePreEffectRefusalDetail,
    PublishStageRecoveryAction,
};

use super::test_harness::{
    ScriptedPublishPort, StoreHarness, block_on_future, build_payload_at_initial_clock,
};
use super::test_telemetry::with_captured_telemetry;
use super::{
    PublishStageReconcileDepsOverrides, PublishStageReconcileParamsOverrides,
    PublishStageReconcilePayloadOverrides, build_publish_stage_reconcile_deps,
    reconcile_publish_stage,
};

/// Covers: XA-03, BRANCH-RECONCILE-UNSELECTED-IDENTIFIER
/// Contract: reconcile_publish_stage refuses an unregistered PublishStageIdentifier ahead of acceptance, store, or port calls with ValueRefusal/FamilyDispatch/UnselectedIdentifier and zero duration_millis outcome event.
/// Boundary: in-process family reconciliation entrypoint ahead of store and port boundaries.
/// Mocked: empty member map in PublishStageReconcileDeps.
/// Arrange: PublishStageReconcileDeps with zero registered publish-stage members and default params/payload.
/// Act: invoke reconcile_publish_stage inside captured tracing telemetry.
/// Assert: returns whole-error-equal UnselectedIdentifier ValueRefusal and emits publish_stage_reconcile span with stage_id, member_identifier, run_key_scope, run_key_issued_at_unix_millis, and stage_namespace fields plus outcome event with duration_millis = 0.
#[test]
fn unselected_identifier_refuses_before_store_or_port_dispatch() {
    // Arrange
    let store = StoreHarness::new();
    let deps = build_publish_stage_reconcile_deps(PublishStageReconcileDepsOverrides {
        store_deps: Some(store.store_deps.clone()),
        members: Some(BTreeMap::new()),
    });
    let params = store.build_params(PublishStageReconcileParamsOverrides::default());
    let payload = build_payload_at_initial_clock(PublishStageReconcilePayloadOverrides::default());
    let expected_err = PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: PublishStagePreEffectDisposition::ValueRefusal,
        operation: PublishStageOperationKind::PublishDeployment,
        failed_capability: PublishStageFailedCapability::FamilyDispatch,
        recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
        detail: PublishStagePreEffectRefusalDetail::UnselectedIdentifier {
            identifier: PublishStageIdentifier::ExplicitPublisher,
        },
        unconsumed_single_use_inputs: Vec::new(),
    });

    // Act
    let (result, telemetry) = with_captured_telemetry(|| {
        block_on_future(reconcile_publish_stage(&deps, params, payload))
    });

    // Assert
    assert_eq!(result, Err(expected_err));
    let span = telemetry
        .spans
        .iter()
        .find(|s| s.name == "publish_stage_reconcile")
        .expect("publish_stage_reconcile span must be emitted");
    assert_eq!(
        span.fields.get("stage_id").map(String::as_str),
        Some("publish_deployment")
    );
    assert_eq!(
        span.fields.get("member_identifier").map(String::as_str),
        Some("explicit_publisher")
    );
    assert!(span.fields.contains_key("run_key_scope"));
    assert!(span.fields.contains_key("run_key_issued_at_unix_millis"));
    assert!(span.fields.contains_key("stage_namespace"));
    assert!(telemetry.events.iter().any(|e| {
        e.get("duration_millis").map(String::as_str) == Some("0")
            && e.get("disposition").map(String::as_str) == Some("value_refusal")
            && e.get("refusal_detail_kind").map(String::as_str) == Some("unselected_identifier")
    }));
} // unselected_identifier_refuses_before_store_or_port_dispatch

/// Covers: PC-01, PC-02, PC-03, FF-09, XA-03, BRANCH-RECONCILE-ACCEPTANCE-REFUSED
/// Contract: reconcile_publish_stage maps every PublishStageCompositionRefusal family onto its owning PublishStageInputSlotRole under ValueRefusal/ReceiptValidation ahead of store or port calls.
/// Boundary: pre-reconcile form acceptance ahead of idempotency-store-port and IPublishStagePort.
/// Mocked: ScriptedPublishPort asserting zero observe_settlement or invoke calls.
/// Arrange: thirteen distinct acceptance-refusal cases spanning ContentTerms, CompatibilityStatement, PieceGeometry, MerkleCommitments, PublisherDerivationSecret, CredentialAndSidecar, EnvelopeAndDelivery, SignedIntentAndLocators, DependencyClosurePlan, PublisherAuthorityProof, and DeploymentAllocation.
/// Act: invoke reconcile_publish_stage on each refusal case.
/// Assert: each case returns exact whole-error ReceiptFormRefusal naming its owning PublishStageInputSlotRole with zero port calls.
#[test]
fn acceptance_refusals_map_each_slot_role_before_store_or_port_calls() {
    // Arrange
    let store = StoreHarness::new();
    let cases: Vec<(
        PublishStageMemberDeclarationOverrides,
        PublishStagePlanParamsOverrides,
        PublishStageInputFormsOverrides,
        PublishStageInputSlotRole,
    )> = vec![
        (
            Default::default(),
            Default::default(),
            PublishStageInputFormsOverrides {
                payment_asset_form: Some(None),
                ..Default::default()
            },
            PublishStageInputSlotRole::ContentTerms,
        ),
        (
            Default::default(),
            Default::default(),
            PublishStageInputFormsOverrides {
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::HybridDualCombiner,
                ),
                ..Default::default()
            },
            PublishStageInputSlotRole::CompatibilityStatement,
        ),
        (
            Default::default(),
            Default::default(),
            PublishStageInputFormsOverrides {
                piece_geometry_form: Some(PieceGeometryForm::EvmAbi {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    extent_width: ExtentWireWidth::SixtyFour,
                }),
                group_index_form: Some(
                    protocol_products::piece_geometry::GroupIndexForm::FieldFrame,
                ),
                ..Default::default()
            },
            PublishStageInputSlotRole::PieceGeometry,
        ),
        (
            Default::default(),
            Default::default(),
            PublishStageInputFormsOverrides {
                plaintext_root_form: Some(MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                ..Default::default()
            },
            PublishStageInputSlotRole::MerkleCommitments,
        ),
        (
            Default::default(),
            Default::default(),
            PublishStageInputFormsOverrides {
                publisher_seed_form: Some(None),
                ..Default::default()
            },
            PublishStageInputSlotRole::PublisherDerivationSecret,
        ),
        (
            PublishStageMemberDeclarationOverrides {
                accepted_credential_forms: Some(BTreeSet::from([
                    CredentialForm::BonehBoyenBls12_381Asset,
                ])),
                ..Default::default()
            },
            Default::default(),
            Default::default(),
            PublishStageInputSlotRole::CredentialAndSidecar,
        ),
        (
            Default::default(),
            PublishStagePlanParamsOverrides {
                chain_namespace: Some(Caip2ChainNamespace::Eip155),
                catalog_pricing_tier: Some(CatalogPricingTier::ExplicitZeroPricePublic),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                require_day_one_pq_key_commitment: Some(true),
                ..Default::default()
            },
            PublishStageInputFormsOverrides {
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                payment_asset_form: Some(None),
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
                issuance_secret_form: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
                capsule_form: Some(CapsuleFormDescriptor::BonehBoyenBls12_381Asset),
                encapsulated_key_form: Some(
                    EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
                ),
                sidecar_entry_form: Some(
                    SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256,
                ),
                envelope_public_key_form: Some(
                    EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                ),
                envelope_product_form: Some(
                    EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                ),
                pop_statement_form: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
                delivery_statement_form: Some(
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
                ),
                delivery_proof_form: Some(DeliveryProofFormDescriptor::SchnorrG2DirectTransfer),
                signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
                claim_voucher_form: Some(Some(ClaimVoucherFormDescriptor::BaseDualSigned)),
                ..Default::default()
            },
            PublishStageInputSlotRole::EnvelopeAndDelivery,
        ),
        (
            Default::default(),
            Default::default(),
            PublishStageInputFormsOverrides {
                signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
                ..Default::default()
            },
            PublishStageInputSlotRole::SignedIntentAndLocators,
        ),
        (
            PublishStageMemberDeclarationOverrides {
                accepted_closure_modes: Some(BTreeSet::from([
                    DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
                ])),
                ..Default::default()
            },
            Default::default(),
            Default::default(),
            PublishStageInputSlotRole::DependencyClosurePlan,
        ),
        (
            Default::default(),
            Default::default(),
            PublishStageInputFormsOverrides {
                pq_key_commitment_form: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                ..Default::default()
            },
            PublishStageInputSlotRole::PublisherAuthorityProof,
        ),
        (
            Default::default(),
            Default::default(),
            PublishStageInputFormsOverrides {
                sidecar_root_form: Some(MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                ..Default::default()
            },
            PublishStageInputSlotRole::MerkleCommitments,
        ),
        (
            PublishStageMemberDeclarationOverrides {
                supported_operations: Some(BTreeSet::from([
                    PublishStageOperationKind::DerivePublisherKeys,
                ])),
                ..Default::default()
            },
            Default::default(),
            Default::default(),
            PublishStageInputSlotRole::DeploymentAllocation,
        ),
        (
            Default::default(),
            PublishStagePlanParamsOverrides {
                operation: Some(PublishStageOperationKind::BootstrapDependencyClosure),
                chain_namespace: Some(Caip2ChainNamespace::ChainPq),
                catalog_pricing_tier: Some(CatalogPricingTier::EscrowZeroPricePublic),
                key_hierarchy_form: Some(build_publish_key_hierarchy_form(
                    PublishKeyHierarchyFormOverrides {
                        lineage: Some(KeyDerivationLineage::FirstFinderRandom),
                        publisher_seed_form: Some(None),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
            PublishStageInputFormsOverrides {
                payment_asset_form: Some(None),
                publisher_seed_form: Some(None),
                authority_proof_class: Some(Some(ClaimProofClassIdentifier::Provenance)),
                claim_voucher_form: Some(None),
                swarm_locator_form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                }),
                ..Default::default()
            },
            PublishStageInputSlotRole::PublisherAuthorityProof,
        ),
    ];

    // Act & Assert
    for (decl_ov, plan_ov, input_ov, expected_slot) in cases {
        let (port, port_state) = ScriptedPublishPort::new(None, None);
        let plan_params = build_publish_stage_plan_params(plan_ov);
        let expected_operation = plan_params.operation();
        let deps =
            store.build_deps_with_port(port, Some(build_publish_stage_member_declaration(decl_ov)));
        let params = store.build_params(PublishStageReconcileParamsOverrides {
            plan_params: Some(plan_params),
            input_forms: Some(build_publish_stage_input_forms(input_ov)),
            ..Default::default()
        });
        let payload = build_payload_at_initial_clock(Default::default());
        let expected_err =
            PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                disposition: PublishStagePreEffectDisposition::ValueRefusal,
                operation: expected_operation,
                failed_capability: PublishStageFailedCapability::ReceiptValidation,
                recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
                detail: PublishStagePreEffectRefusalDetail::ReceiptFormRefusal { expected_slot },
                unconsumed_single_use_inputs: Vec::new(),
            });

        let result = block_on_future(reconcile_publish_stage(&deps, params, payload));
        assert_eq!(result, Err(expected_err));
        let guard = port_state.lock().unwrap();
        assert!(guard.observe_calls.is_empty());
        assert!(guard.invoke_calls.is_empty());
    }
} // acceptance_refusals_map_each_slot_role_before_store_or_port_calls
