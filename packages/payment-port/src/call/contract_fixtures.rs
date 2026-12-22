//! Shared validation, plan admission, closed input-form enumeration, and unbound asset helpers for [`super::run_payment_producer_contract`] and [`super::run_payment_consumer_contract`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides, EntitlementIdFormDescriptor,
    PaymentAssetId, PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor,
    PaymentAssetIdView, PaymentAssetKindIdentifier, PrincipalIdFormDescriptor,
    SettlementTierIdentifier, build_caip19_payment_asset_view, build_payment_asset_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use crate::acceptance::{
    DownstreamRefusalPosture, PaymentAcceptanceDeps, PaymentAcceptanceParams,
    PaymentAcceptancePayload, PaymentAcceptedForms, PaymentStageFinalityWiring,
    admit_payment_composition,
};
use crate::declaration::{
    CheckedPaymentAmount, ExpiryRefundTrigger, PaymentFundingMode, PaymentIdentifier,
    PaymentInputFormDescriptor, PaymentMemberDeclaration, PaymentOperationKind, PaymentPlanParams,
};

use super::interface_contract::PaymentContractViolation;

pub(super) fn validate_declaration_and_chains(
    declaration: &PaymentMemberDeclaration,
    chain_ids_by_namespace: &BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
) -> Result<(), PaymentContractViolation> {
    declaration
        .validate()
        .map_err(PaymentContractViolation::Declaration)?;
    for &chain_namespace in &declaration.supported_chain_namespaces {
        match chain_ids_by_namespace.get(&chain_namespace) {
            Some(chain_id) if chain_id.namespace() == chain_namespace => {}
            Some(_) | None => {
                return Err(PaymentContractViolation::MissingChainIdForNamespace {
                    chain_namespace,
                });
            }
        }
    }
    Ok(())
}

pub(super) const fn finality_wiring_for_operation(
    operation_kind: PaymentOperationKind,
) -> PaymentStageFinalityWiring {
    match operation_kind {
        PaymentOperationKind::CreateLock => PaymentStageFinalityWiring {
            finalizer_operation: Some(PaymentOperationKind::ReleaseOnDelivery),
            compensation_operation: Some(PaymentOperationKind::RefundOnExpiry),
            downstream_refusal_posture: DownstreamRefusalPosture::Isolated,
        },
        PaymentOperationKind::ReleaseOnDelivery | PaymentOperationKind::RefundOnExpiry => {
            PaymentStageFinalityWiring {
                finalizer_operation: None,
                compensation_operation: None,
                downstream_refusal_posture: DownstreamRefusalPosture::Isolated,
            }
        }
    }
}

pub(super) struct PlanSpec<'a> {
    pub(super) declaration: &'a PaymentMemberDeclaration,
    pub(super) input_form: PaymentInputFormDescriptor,
    pub(super) chain_id: Caip2ChainId,
    pub(super) payment_asset_id: PaymentAssetId,
    pub(super) max_lock_expiry_window_seconds: u64,
    pub(super) call_deadline_millis: u64,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
}

pub(super) fn build_plan_params_from_spec(spec: &PlanSpec<'_>) -> PaymentPlanParams {
    PaymentPlanParams {
        member_id: spec.declaration.member_id,
        operation_kind: spec.input_form.operation_kind(),
        funding_mode: PaymentFundingMode::BuyerSelfFunded,
        chain_id: spec.chain_id.clone(),
        payment_asset_id: spec.payment_asset_id.clone(),
        minimum_settlement_tier: spec.input_form.minimum_settlement_tier(),
        max_lock_expiry_window_seconds: spec.max_lock_expiry_window_seconds,
        call_deadline_millis: spec.call_deadline_millis,
        outcome_record_version: spec.outcome_record_version,
    }
}

pub(super) fn admit_case(
    declaration: &PaymentMemberDeclaration,
    plan_params: &PaymentPlanParams,
    min_payment_amount: CheckedPaymentAmount,
    max_payment_amount: CheckedPaymentAmount,
    input_form: PaymentInputFormDescriptor,
    declared_amount: Option<CheckedPaymentAmount>,
) -> Result<PaymentAcceptedForms, PaymentContractViolation> {
    admit_payment_composition(
        &PaymentAcceptanceDeps {},
        PaymentAcceptanceParams {
            declaration: declaration.clone(),
            plan_params: plan_params.clone(),
            min_payment_amount,
            max_payment_amount,
            finality_wiring: finality_wiring_for_operation(plan_params.operation_kind),
        },
        PaymentAcceptancePayload {
            input_form,
            declared_amount,
        },
    )
    .map_err(PaymentContractViolation::Composition)
}

pub(super) fn find_matching_lock_form(
    declaration: &PaymentMemberDeclaration,
    target_form: PaymentInputFormDescriptor,
) -> Option<PaymentInputFormDescriptor> {
    let mut fallback: Option<PaymentInputFormDescriptor> = None;
    for &candidate in &declaration.accepted_input_forms {
        if let PaymentInputFormDescriptor::LockCreation {
            payment_identifier,
            chain_namespace,
            principal_form,
            entitlement_form,
            payment_asset_form,
            signed_intent_form,
            minimum_settlement_tier,
        } = candidate
            && payment_identifier == target_form.payment_identifier()
            && chain_namespace == target_form.chain_namespace()
            && principal_form == target_form.principal_form()
            && entitlement_form == target_form.entitlement_form()
            && payment_asset_form == target_form.payment_asset_form()
            && signed_intent_form == target_form.signed_intent_form()
        {
            if minimum_settlement_tier == target_form.minimum_settlement_tier() {
                return Some(candidate);
            }
            if fallback.is_none() {
                fallback = Some(candidate);
            }
        }
    }
    fallback
}

pub(super) fn all_valid_closed_input_forms() -> Vec<PaymentInputFormDescriptor> {
    let priced_tiers = [
        SettlementTierIdentifier::Soft,
        SettlementTierIdentifier::Hard,
        SettlementTierIdentifier::Settled,
    ];
    let mut forms = Vec::new();
    for member_id in PaymentIdentifier::ALL {
        let payment_asset_form = member_id.expected_payment_asset_form();
        for chain_namespace in Caip2ChainNamespace::ALL {
            let (principal_form, entitlement_form, signed_intent_form) = match chain_namespace {
                Caip2ChainNamespace::Eip155 => (
                    PrincipalIdFormDescriptor::EvmBytes20,
                    EntitlementIdFormDescriptor::EvmUint256,
                    SignedIntentFormDescriptor::EvmEip712,
                ),
                Caip2ChainNamespace::ChainPq => (
                    PrincipalIdFormDescriptor::ProtocolBytes64,
                    EntitlementIdFormDescriptor::ProtocolBytes64,
                    SignedIntentFormDescriptor::PqNativeMlDsa87,
                ),
            };
            for minimum_settlement_tier in priced_tiers {
                forms.push(PaymentInputFormDescriptor::LockCreation {
                    payment_identifier: member_id,
                    chain_namespace,
                    principal_form,
                    entitlement_form,
                    payment_asset_form,
                    signed_intent_form,
                    minimum_settlement_tier,
                });
                for statement_form in DeliveryStatementFormDescriptor::ALL {
                    forms.push(PaymentInputFormDescriptor::DeliveryRelease {
                        payment_identifier: member_id,
                        chain_namespace,
                        principal_form,
                        entitlement_form,
                        payment_asset_form,
                        signed_intent_form,
                        delivery_statement_form: statement_form,
                        delivery_proof_form: statement_form.expected_proof_form(),
                        minimum_settlement_tier,
                    });
                }
                for refund_trigger in ExpiryRefundTrigger::ALL {
                    if refund_trigger.is_supported_on_namespace(chain_namespace) {
                        forms.push(PaymentInputFormDescriptor::ExpiryRefund {
                            payment_identifier: member_id,
                            chain_namespace,
                            principal_form,
                            entitlement_form,
                            payment_asset_form,
                            signed_intent_form,
                            refund_trigger,
                            minimum_settlement_tier,
                        });
                    }
                }
            }
        }
    }
    forms
}

pub(super) fn build_unbound_asset_for_member(
    declaration: &PaymentMemberDeclaration,
) -> PaymentAssetId {
    let mut candidate_key = [0xEE_u8; BYTES64_IDENTIFIER_BYTES];
    let mut bump: u8 = 1;
    while declaration
        .admitted_payment_assets
        .contains_key(&candidate_key)
    {
        candidate_key[0] = bump.max(1);
        candidate_key[1] = candidate_key[1].wrapping_add(1).max(1);
        bump = bump.wrapping_add(1).max(1);
    }
    match declaration.member_id {
        PaymentIdentifier::Native => {
            build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
                form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
                view: Some(PaymentAssetIdView::Caip19Native(
                    build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                        asset_kind: Some(PaymentAssetKindIdentifier::Native),
                        asset_id: Some(candidate_key),
                        caip19_asset_type: Some("eip155:1/slip44:60".to_owned()),
                    }),
                )),
            })
        }
        PaymentIdentifier::ContractAsset => {
            build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
                form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset),
                view: Some(PaymentAssetIdView::Caip19ContractAsset(
                    build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                        asset_kind: Some(PaymentAssetKindIdentifier::ContractAsset),
                        asset_id: Some(candidate_key),
                        caip19_asset_type: Some(
                            "eip155:1/erc20:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48".to_owned(),
                        ),
                    }),
                )),
            })
        }
    }
}
