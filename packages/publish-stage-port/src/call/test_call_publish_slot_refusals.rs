//! Unit tests for `call_publish_stage` `Fresh` non-decoding slot-alignment refusals on `PublishDeployment` in [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU128;

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, HashCardUpstreamAttestationView,
    PayloadCipherIvOverrides, UpstreamAttestationPresence, build_payload_cipher_iv,
    build_signed_upstream_attestation_view,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, ContentTermsProductConstructorParamsOverrides,
    PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor,
    build_content_terms_product, build_payment_asset_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ClaimProofClassIdentifier,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_caip2_chain_id,
    build_signed_intent_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, PieceGeometryForm, PieceGeometryProductOverrides,
    build_piece_geometry_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product,
};

use crate::declaration::{
    CatalogPricingTier, PublishStageIdentifier, PublishStageInputSlotRole,
    PublishStageOperationKind,
};
use crate::error::{
    ContentTermsRejectionReason, PreEffectRefusalErrorParams, PublishStageError,
    PublishStageFailedCapability, PublishStagePreEffectDisposition,
    PublishStagePreEffectRefusalDetail, PublishStageRecoveryAction,
};
use crate::port::{
    PublishDeploymentInputOverrides, PublishInvocationEnvelope, PublishPricingSpecification,
    PublishStageInput, PublishStagePayloadOverrides, build_dependency_closure_entry,
    build_publish_deployment_input, build_publish_stage_payload,
};

use super::test_harness::{PanicOnInvokePort, poll_ready};
use super::{
    PublishStageCallDepsOverrides, PublishStageCallParamsOverrides,
    PublishStageMemberBindingOverrides, build_publish_stage_call_deps,
    build_publish_stage_call_params, build_publish_stage_member_binding, call_publish_stage,
};

/// Covers: PC-01@v3, PC-03@v3, CR-05@v3, LC-03@v3, LI-01@v3, FF-09@v3, R10@v3, BRANCH-CALL-FRESH-PUBLISH-DEPLOYMENT-SLOT-REFUSED@v3
/// Contract: call_publish_stage refuses mismatched PublishDeploymentInput slots across catalog policy, authority proof, Day-1 PQ anchor, content terms, upstream attestation, locators, IV layout, and dependency closure count/root without invoking the port and preserves all single-use inputs in exact slot order.
/// Arrange: PanicOnInvokePort deps and mismatched PublishDeployment payloads covering each refusal class.
/// Act: invoke call_publish_stage for each mismatched payload.
/// Assert: every case matches its whole expected PublishStageError and recovers all 5 single-use inputs unchanged by constant-time equality.
#[test]
fn call_publish_stage_refuses_mismatched_publish_deployment_slots_without_invoking_port() {
    // Arrange
    let deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(PanicOnInvokePort),
                PublishStageMemberBindingOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let params = build_publish_stage_call_params(PublishStageCallParamsOverrides::default());
    let chain_pq = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(1),
    });
    let evm_geom = build_piece_geometry_product(PieceGeometryProductOverrides {
        form: Some(PieceGeometryForm::EvmAbi {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        }),
        view: None,
    });
    let cases = [
        (
            "wrong_chain_namespace",
            "BRANCH-CALL-FRESH-PUBLISH-DEPLOYMENT-SLOT-REFUSED@v3",
            build_publish_deployment_input(PublishDeploymentInputOverrides {
                chain_id: Some(build_caip2_chain_id(
                    Caip2ChainIdConstructorParamsOverrides {
                        namespace: Some(Caip2ChainNamespace::Eip155),
                        chain_id: Some(8453),
                    },
                )),
                piece_geometry: Some(evm_geom.clone()),
                ..Default::default()
            }),
            None,
            PublishStageFailedCapability::CatalogPolicyAdmission,
            PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq,
            PublishStagePreEffectRefusalDetail::CatalogPolicyRefused {
                chain_namespace: Caip2ChainNamespace::Eip155,
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
                disclosure_mode: PlaintextRootDisclosureMode::Public,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            },
        ),
        (
            "zero_price_on_priced_plan",
            "BRANCH-CALL-FRESH-PUBLISH-DEPLOYMENT-SLOT-REFUSED@v3",
            build_publish_deployment_input(PublishDeploymentInputOverrides {
                chain_id: Some(chain_pq.clone()),
                piece_geometry: Some(evm_geom.clone()),
                pricing: Some(PublishPricingSpecification::ZeroPrice),
                ..Default::default()
            }),
            None,
            PublishStageFailedCapability::CatalogPolicyAdmission,
            PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq,
            PublishStagePreEffectRefusalDetail::CatalogPolicyRefused {
                chain_namespace: Caip2ChainNamespace::ChainPq,
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
                disclosure_mode: PlaintextRootDisclosureMode::Public,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            },
        ),
        (
            "non_caip19_payment_asset",
            "BRANCH-CALL-FRESH-PUBLISH-DEPLOYMENT-SLOT-REFUSED@v3",
            build_publish_deployment_input(PublishDeploymentInputOverrides {
                chain_id: Some(chain_pq.clone()),
                piece_geometry: Some(evm_geom.clone()),
                pricing: Some(PublishPricingSpecification::PricedCatalog {
                    payment_asset: build_payment_asset_id(
                        PaymentAssetIdConstructorParamsOverrides {
                            form_descriptor: Some(PaymentAssetIdFormDescriptor::Digest),
                            view: None,
                        },
                    ),
                    unit_price: NonZeroU128::MIN,
                }),
                ..Default::default()
            }),
            None,
            PublishStageFailedCapability::CatalogPolicyAdmission,
            PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq,
            PublishStagePreEffectRefusalDetail::CatalogPolicyRefused {
                chain_namespace: Caip2ChainNamespace::ChainPq,
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
                disclosure_mode: PlaintextRootDisclosureMode::Public,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            },
        ),
        (
            "wrong_authority_proof_class",
            "BRANCH-CALL-FRESH-PUBLISH-DEPLOYMENT-SLOT-REFUSED@v3",
            build_publish_deployment_input(PublishDeploymentInputOverrides {
                chain_id: Some(chain_pq.clone()),
                piece_geometry: Some(evm_geom.clone()),
                authority_proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
                ..Default::default()
            }),
            None,
            PublishStageFailedCapability::PublisherAuthorityVerification,
            PublishStageRecoveryAction::ObtainValidPublisherAuthorityProof,
            PublishStagePreEffectRefusalDetail::PublisherAuthorityRejected {
                proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
            },
        ),
        (
            "non_initial_pq_key_commitment",
            "BRANCH-CALL-FRESH-PUBLISH-DEPLOYMENT-SLOT-REFUSED@v3",
            build_publish_deployment_input(PublishDeploymentInputOverrides {
                chain_id: Some(chain_pq.clone()),
                piece_geometry: Some(evm_geom.clone()),
                authority_pq_key_commitment: Some(build_pq_key_commitment(
                    PqKeyCommitmentConstructorParamsOverrides {
                        form_descriptor: Some(
                            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                        ),
                        view: None,
                    },
                )),
                ..Default::default()
            }),
            None,
            PublishStageFailedCapability::MetadataAndSidecarRegistration,
            PublishStageRecoveryAction::RegisterDayOnePqKeyCommitmentAndRetry,
            PublishStagePreEffectRefusalDetail::MissingDayOnePqKeyCommitment {
                chain_namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "wrong_content_terms_form",
            "BRANCH-CALL-FRESH-PUBLISH-DEPLOYMENT-SLOT-REFUSED@v3",
            build_publish_deployment_input(PublishDeploymentInputOverrides {
                chain_id: Some(chain_pq.clone()),
                piece_geometry: Some(evm_geom.clone()),
                content_terms: Some(build_content_terms_product(
                    ContentTermsProductConstructorParamsOverrides {
                        form_descriptor: Some(ContentTermsFormDescriptor::ProjectPackage),
                        view: None,
                    },
                )),
                ..Default::default()
            }),
            None,
            PublishStageFailedCapability::ContentTermsBinding,
            PublishStageRecoveryAction::AttachCompliantContentTermsAndRetry,
            PublishStagePreEffectRefusalDetail::ContentTermsRejected {
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
                content_terms_form: Some(ContentTermsFormDescriptor::ProjectPackage),
                reason: ContentTermsRejectionReason::PolicyIncompatibleWithTier,
            },
        ),
        (
            "wrong_upstream_attestation_presence",
            "BRANCH-CALL-FRESH-PUBLISH-DEPLOYMENT-SLOT-REFUSED@v3",
            build_publish_deployment_input(PublishDeploymentInputOverrides {
                chain_id: Some(chain_pq.clone()),
                piece_geometry: Some(evm_geom.clone()),
                upstream_attestation: Some(HashCardUpstreamAttestationView::SignedSourceStatement(
                    build_signed_upstream_attestation_view(Default::default()),
                )),
                ..Default::default()
            }),
            None,
            PublishStageFailedCapability::ReceiptValidation,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            PublishStagePreEffectRefusalDetail::UpstreamAttestationRefused {
                presence: UpstreamAttestationPresence::SignedSourceStatement,
            },
        ),
        (
            "wrong_iv_counter_layout",
            "BRANCH-CALL-FRESH-PUBLISH-DEPLOYMENT-SLOT-REFUSED@v3",
            build_publish_deployment_input(PublishDeploymentInputOverrides {
                chain_id: Some(chain_pq.clone()),
                piece_geometry: Some(evm_geom.clone()),
                initialization_vector: Some(build_payload_cipher_iv(PayloadCipherIvOverrides {
                    counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
                    bytes: Some(vec![0x22_u8; 12]),
                })),
                ..Default::default()
            }),
            None,
            PublishStageFailedCapability::ReceiptValidation,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::PieceGeometry,
            },
        ),
        (
            "wrong_ciphertext_locator_form",
            "BRANCH-CALL-FRESH-PUBLISH-DEPLOYMENT-SLOT-REFUSED@v3",
            build_publish_deployment_input(PublishDeploymentInputOverrides {
                chain_id: Some(chain_pq.clone()),
                piece_geometry: Some(evm_geom.clone()),
                ciphertext_locators: Some(vec![build_swarm_locator_product(
                    SwarmLocatorProductConstructorParamsOverrides {
                        form: Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: SwarmCodecKind::EvmAbi,
                        }),
                        view: None,
                    },
                )]),
                ..Default::default()
            }),
            None,
            PublishStageFailedCapability::ReceiptValidation,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::SignedIntentAndLocators,
            },
        ),
        (
            "wrong_signed_intent_form",
            "BRANCH-CALL-FRESH-PUBLISH-DEPLOYMENT-SLOT-REFUSED@v3",
            build_publish_deployment_input(PublishDeploymentInputOverrides {
                chain_id: Some(chain_pq.clone()),
                piece_geometry: Some(evm_geom.clone()),
                signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                        view: None,
                    },
                )),
                ..Default::default()
            }),
            Some(
                PublishStageInput::PublishDeployment(Box::new(build_publish_deployment_input(
                    PublishDeploymentInputOverrides {
                        signed_intent: Some(build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides {
                                form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                                view: None,
                            },
                        )),
                        ..Default::default()
                    },
                )))
                .into_unconsumed_single_use_inputs(),
            ),
            PublishStageFailedCapability::ReceiptValidation,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::SignedIntentAndLocators,
            },
        ),
        (
            "wrong_dependency_closure_count",
            "BRANCH-CALL-FRESH-PUBLISH-DEPLOYMENT-SLOT-REFUSED@v3",
            build_publish_deployment_input(PublishDeploymentInputOverrides {
                chain_id: Some(chain_pq),
                piece_geometry: Some(evm_geom),
                dependency_closure_entries: Some(vec![build_dependency_closure_entry(
                    Default::default(),
                )]),
                ..Default::default()
            }),
            None,
            PublishStageFailedCapability::ReceiptValidation,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::DependencyClosurePlan,
            },
        ),
    ];

    // Act
    let results: Vec<(&str, &str, PublishStageError, PublishStageError)> = cases
        .into_iter()
        .map(
            |(
                case_name,
                branch_tag,
                input,
                override_expected_inputs,
                expected_cap,
                expected_action,
                expected_detail,
            )| {
                let payload = build_publish_stage_payload(PublishStagePayloadOverrides {
                    envelope: Some(PublishInvocationEnvelope::Fresh(
                        PublishStageInput::PublishDeployment(Box::new(input)),
                    )),
                    ..Default::default()
                });
                let expected_inputs = override_expected_inputs.unwrap_or_else(|| {
                    PublishStageInput::PublishDeployment(Box::new(build_publish_deployment_input(
                        PublishDeploymentInputOverrides::default(),
                    )))
                    .into_unconsumed_single_use_inputs()
                });
                let expected_err =
                    PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                        disposition: PublishStagePreEffectDisposition::ValueRefusal,
                        operation: PublishStageOperationKind::PublishDeployment,
                        failed_capability: expected_cap,
                        recovery_action: expected_action,
                        detail: expected_detail,
                        unconsumed_single_use_inputs: expected_inputs,
                    });
                let actual_err = poll_ready(call_publish_stage(&deps, params, payload))
                    .expect_err("mismatched PublishDeployment slot must refuse");
                (case_name, branch_tag, actual_err, expected_err)
            },
        )
        .collect();

    // Assert
    for (case_name, branch_tag, actual_err, expected_err) in results {
        assert_eq!(
            actual_err, expected_err,
            "case {case_name} ({branch_tag}): outer PublishStageError mismatch"
        );
        assert_eq!(
            actual_err.into_unconsumed_single_use_inputs(),
            expected_err.into_unconsumed_single_use_inputs(),
            "case {case_name} ({branch_tag}): recovered single-use inputs must match by constant-time equality"
        );
    }
} // call_publish_stage_refuses_mismatched_publish_deployment_slots_without_invoking_port
