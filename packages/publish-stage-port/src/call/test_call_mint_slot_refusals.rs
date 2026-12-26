//! Unit tests for `call_publish_stage` `Fresh` slot-alignment refusals on `SetDynamicPricingAndMint` in [`super`].

use std::collections::BTreeMap;

use protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, ContentTermsProductConstructorParamsOverrides,
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_content_terms_product,
    build_interval_index, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_caip2_chain_id,
    build_signed_intent_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use crate::declaration::{
    CatalogPricingTier, PublishStageIdentifier, PublishStageInputSlotRole,
    PublishStageOperationKind, PublishStagePlanParamsOverrides, build_publish_stage_plan_params,
};
use crate::error::{
    ContentTermsRejectionReason, PreEffectRefusalErrorParams, PublishStageError,
    PublishStageFailedCapability, PublishStagePreEffectDisposition,
    PublishStagePreEffectRefusalDetail, PublishStageRecoveryAction,
};
use crate::port::{
    PublishInvocationEnvelope, PublishPricingSpecification, PublishStageInput,
    PublishStagePayloadOverrides, SetDynamicPricingAndMintInputOverrides,
    build_publish_stage_payload, build_set_dynamic_pricing_and_mint_input,
};

use super::test_harness::{PanicOnInvokePort, poll_ready};
use super::{
    PublishStageCallDepsOverrides, PublishStageCallParamsOverrides,
    PublishStageMemberBindingOverrides, build_publish_stage_call_deps,
    build_publish_stage_call_params, build_publish_stage_member_binding, call_publish_stage,
};

/// Covers: R10@v3, LC-03@v3, LI-01@v3, PC-01@v3, BRANCH-CALL-FRESH-SET-PRICING-AND-MINT-SLOT-REFUSED@v3
/// Contract: call_publish_stage refuses mismatched SetDynamicPricingAndMintInput slots (catalog policy, content terms, recipient PQ anchor, principal form, PostGenesisPositive interval index, wrap coins envelope form, and signed intent) without invoking the port and moves issuance_secret, wrap_coins, and signed_intent intact.
/// Arrange: PanicOnInvokePort deps, coherent SetDynamicPricingAndMint params, and mismatched Fresh payloads.
/// Act: invoke call_publish_stage for each mismatched payload.
/// Assert: every case matches its whole expected PublishStageError and recovers all 3 single-use inputs unchanged by constant-time equality.
#[test]
fn call_publish_stage_refuses_mismatched_set_pricing_and_mint_slots_without_invoking_port() {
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
    let params = build_publish_stage_call_params(PublishStageCallParamsOverrides {
        plan_params: Some(build_publish_stage_plan_params(
            PublishStagePlanParamsOverrides {
                operation: Some(PublishStageOperationKind::SetDynamicPricingAndMint),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let chain_pq = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(1),
    });
    let cases = [
        (
            "zero_price_on_priced_mint_plan",
            "BRANCH-CALL-FRESH-SET-PRICING-AND-MINT-SLOT-REFUSED@v3",
            build_set_dynamic_pricing_and_mint_input(SetDynamicPricingAndMintInputOverrides {
                chain_id: Some(chain_pq.clone()),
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
            "wrong_content_terms_form",
            "BRANCH-CALL-FRESH-SET-PRICING-AND-MINT-SLOT-REFUSED@v3",
            build_set_dynamic_pricing_and_mint_input(SetDynamicPricingAndMintInputOverrides {
                chain_id: Some(chain_pq.clone()),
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
            "non_initial_recipient_pq_anchor",
            "BRANCH-CALL-FRESH-SET-PRICING-AND-MINT-SLOT-REFUSED@v3",
            build_set_dynamic_pricing_and_mint_input(SetDynamicPricingAndMintInputOverrides {
                chain_id: Some(chain_pq.clone()),
                recipient_pq_key_commitment: Some(build_pq_key_commitment(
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
            "wrong_authority_principal_form",
            "BRANCH-CALL-FRESH-SET-PRICING-AND-MINT-SLOT-REFUSED@v3",
            build_set_dynamic_pricing_and_mint_input(SetDynamicPricingAndMintInputOverrides {
                chain_id: Some(chain_pq.clone()),
                authority_principal: Some(build_principal_id(
                    PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                        view: None,
                    },
                )),
                ..Default::default()
            }),
            None,
            PublishStageFailedCapability::ReceiptValidation,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::DeploymentAllocation,
            },
        ),
        (
            "post_genesis_interval_index",
            "BRANCH-CALL-FRESH-SET-PRICING-AND-MINT-SLOT-REFUSED@v3",
            build_set_dynamic_pricing_and_mint_input(SetDynamicPricingAndMintInputOverrides {
                chain_id: Some(chain_pq.clone()),
                interval_index: Some(build_interval_index(
                    IntervalIndexConstructorParamsOverrides {
                        form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                        view: None,
                    },
                )),
                ..Default::default()
            }),
            None,
            PublishStageFailedCapability::ReceiptValidation,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::DeploymentAllocation,
            },
        ),
        (
            "wrong_wrap_coins_envelope_form",
            "BRANCH-CALL-FRESH-SET-PRICING-AND-MINT-SLOT-REFUSED@v3",
            build_set_dynamic_pricing_and_mint_input(SetDynamicPricingAndMintInputOverrides {
                chain_id: Some(chain_pq.clone()),
                wrap_coins: Some(build_wrap_coins_product(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat3AssetMlwe),
                        view: None,
                    },
                )),
                ..Default::default()
            }),
            Some(
                PublishStageInput::SetDynamicPricingAndMint(Box::new(
                    build_set_dynamic_pricing_and_mint_input(
                        SetDynamicPricingAndMintInputOverrides {
                            wrap_coins: Some(build_wrap_coins_product(
                                WrapCoinsProductConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
                                    ),
                                    view: None,
                                },
                            )),
                            ..Default::default()
                        },
                    ),
                ))
                .into_unconsumed_single_use_inputs(),
            ),
            PublishStageFailedCapability::ReceiptValidation,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::EnvelopeAndDelivery,
            },
        ),
        (
            "wrong_signed_intent_form",
            "BRANCH-CALL-FRESH-SET-PRICING-AND-MINT-SLOT-REFUSED@v3",
            build_set_dynamic_pricing_and_mint_input(SetDynamicPricingAndMintInputOverrides {
                chain_id: Some(chain_pq),
                signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                        view: None,
                    },
                )),
                ..Default::default()
            }),
            Some(
                PublishStageInput::SetDynamicPricingAndMint(Box::new(
                    build_set_dynamic_pricing_and_mint_input(
                        SetDynamicPricingAndMintInputOverrides {
                            signed_intent: Some(build_signed_intent_product(
                                SignedIntentConstructorParamsOverrides {
                                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                                    view: None,
                                },
                            )),
                            ..Default::default()
                        },
                    ),
                ))
                .into_unconsumed_single_use_inputs(),
            ),
            PublishStageFailedCapability::ReceiptValidation,
            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::SignedIntentAndLocators,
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
                        PublishStageInput::SetDynamicPricingAndMint(Box::new(input)),
                    )),
                    ..Default::default()
                });
                let expected_inputs = override_expected_inputs.unwrap_or_else(|| {
                    PublishStageInput::SetDynamicPricingAndMint(Box::new(
                        build_set_dynamic_pricing_and_mint_input(
                            SetDynamicPricingAndMintInputOverrides::default(),
                        ),
                    ))
                    .into_unconsumed_single_use_inputs()
                });
                let expected_err =
                    PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                        disposition: PublishStagePreEffectDisposition::ValueRefusal,
                        operation: PublishStageOperationKind::SetDynamicPricingAndMint,
                        failed_capability: expected_cap,
                        recovery_action: expected_action,
                        detail: expected_detail,
                        unconsumed_single_use_inputs: expected_inputs,
                    });
                let actual_err = poll_ready(call_publish_stage(&deps, params, payload))
                    .expect_err("mismatched SetDynamicPricingAndMint slot must refuse");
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
} // call_publish_stage_refuses_mismatched_set_pricing_and_mint_slots_without_invoking_port
