//! Pure deterministic payment asset-id, checked-amount, and `compensable`/`terminal` finality acceptance entrypoint [`admit_payment_composition`] for [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use protocol_products::deployment_identity::{PaymentAssetIdReceiptParams, PaymentAssetIdView};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::declaration::{
    CheckedPaymentAmount, PaymentDeclarationError, PaymentFinalityMode, PaymentMemberDeclaration,
    PaymentOperationKind, PaymentPlanParams,
};

use super::interface::{
    DownstreamRefusalPosture, PaymentAcceptanceDeps, PaymentAcceptanceParams,
    PaymentAcceptancePayload, PaymentAcceptanceReturn, PaymentAcceptedForms,
    PaymentCompositionRefusal, PaymentStageFinalityWiring,
};

fn validate_declaration_and_plan(
    declaration: &PaymentMemberDeclaration,
    plan_params: &PaymentPlanParams,
) -> Result<Caip2ChainNamespace, PaymentCompositionRefusal> {
    declaration
        .validate()
        .map_err(PaymentCompositionRefusal::Declaration)?;
    plan_params
        .validate()
        .map_err(PaymentCompositionRefusal::Declaration)?;
    if plan_params.member_id != declaration.member_id {
        return Err(PaymentCompositionRefusal::PlanMemberMismatch {
            declaration_member: declaration.member_id,
            plan_member: plan_params.member_id,
        });
    }
    let plan_namespace = plan_params.chain_id.namespace();
    if !declaration
        .supported_chain_namespaces
        .contains(&plan_namespace)
    {
        return Err(PaymentCompositionRefusal::UnsupportedChainNamespace {
            member_id: declaration.member_id,
            chain_namespace: plan_namespace,
        });
    }
    let expected_asset_form = declaration.member_id.expected_payment_asset_form();
    let decoded_asset = plan_params
        .payment_asset_id
        .decode_receipt(PaymentAssetIdReceiptParams {
            accepted_form: expected_asset_form,
        })
        .map_err(|err| {
            PaymentCompositionRefusal::Declaration(PaymentDeclarationError::DeploymentIdentity(err))
        })?;
    let asset_admitted = match decoded_asset {
        PaymentAssetIdView::Caip19Native(view) | PaymentAssetIdView::Caip19ContractAsset(view) => {
            declaration.admitted_payment_assets.get(&view.asset_id)
                == Some(&plan_params.payment_asset_id)
        }
        PaymentAssetIdView::Digest(_) => false,
    };
    if !asset_admitted {
        return Err(PaymentCompositionRefusal::UnadmittedPaymentAsset {
            member_id: declaration.member_id,
            payment_asset_id: plan_params.payment_asset_id.clone(),
        });
    }
    if plan_params.max_lock_expiry_window_seconds > declaration.max_lock_expiry_window_seconds {
        return Err(
            PaymentCompositionRefusal::ExpiryWindowExceedsDeclarationCap {
                plan_max_seconds: plan_params.max_lock_expiry_window_seconds,
                declaration_max_seconds: declaration.max_lock_expiry_window_seconds,
            },
        );
    }
    if plan_params.call_deadline_millis > declaration.max_call_deadline_millis {
        return Err(
            PaymentCompositionRefusal::CallDeadlineExceedsDeclarationCap {
                plan_deadline_millis: plan_params.call_deadline_millis,
                declaration_max_millis: declaration.max_call_deadline_millis,
            },
        );
    }
    Ok(plan_namespace)
}

fn validate_amount_bounds(
    min_payment_amount: CheckedPaymentAmount,
    max_payment_amount: CheckedPaymentAmount,
    declared_amount: Option<CheckedPaymentAmount>,
) -> Result<(), PaymentCompositionRefusal> {
    if max_payment_amount
        .checked_remaining_after_debit(min_payment_amount)
        .is_err()
    {
        return Err(PaymentCompositionRefusal::InvertedAmountBounds {
            min_payment_amount,
            max_payment_amount,
        });
    }
    if let Some(declared) = declared_amount {
        if declared
            .checked_remaining_after_debit(min_payment_amount)
            .is_err()
        {
            return Err(PaymentCompositionRefusal::DeclaredAmountBelowMinimum {
                declared_amount: declared,
                min_payment_amount,
            });
        }
        if max_payment_amount
            .checked_remaining_after_debit(declared)
            .is_err()
        {
            return Err(PaymentCompositionRefusal::DeclaredAmountExceedsMaximum {
                declared_amount: declared,
                max_payment_amount,
            });
        }
    }
    Ok(())
}

fn validate_input_form_alignment(
    declaration: &PaymentMemberDeclaration,
    plan_params: &PaymentPlanParams,
    plan_namespace: Caip2ChainNamespace,
    payload: PaymentAcceptancePayload,
) -> Result<(), PaymentCompositionRefusal> {
    payload
        .input_form
        .validate_form()
        .map_err(PaymentCompositionRefusal::Declaration)?;
    let input_member = payload.input_form.payment_identifier();
    if input_member != declaration.member_id {
        return Err(PaymentCompositionRefusal::InputFormMemberMismatch {
            declaration_member: declaration.member_id,
            input_member,
        });
    }
    let input_operation = payload.input_form.operation_kind();
    if input_operation != plan_params.operation_kind {
        return Err(PaymentCompositionRefusal::InputFormOperationMismatch {
            plan_operation: plan_params.operation_kind,
            input_operation,
        });
    }
    let input_namespace = payload.input_form.chain_namespace();
    if input_namespace != plan_namespace {
        return Err(PaymentCompositionRefusal::InputFormChainNamespaceMismatch {
            plan_namespace,
            input_namespace,
        });
    }
    let input_tier = payload.input_form.minimum_settlement_tier();
    if !input_tier.satisfies_minimum(plan_params.minimum_settlement_tier) {
        return Err(PaymentCompositionRefusal::InputFormTierBelowPlanMinimum {
            plan_minimum_tier: plan_params.minimum_settlement_tier,
            input_tier,
        });
    }
    if !declaration
        .accepted_input_forms
        .contains(&payload.input_form)
    {
        return Err(PaymentCompositionRefusal::UnacceptedInputForm {
            member_id: declaration.member_id,
            input_form: payload.input_form,
        });
    }
    Ok(())
}

fn validate_finality_wiring(
    operation_kind: PaymentOperationKind,
    finality_mode: PaymentFinalityMode,
    finality_wiring: PaymentStageFinalityWiring,
) -> Result<(), PaymentCompositionRefusal> {
    match finality_mode {
        PaymentFinalityMode::Compensable => {
            if finality_mode.requires_finalizer_and_compensation() {
                if finality_wiring.finalizer_operation
                    != Some(PaymentOperationKind::ReleaseOnDelivery)
                {
                    return Err(PaymentCompositionRefusal::InvalidCompensableFinalizer {
                        operation_kind,
                        wired_finalizer: finality_wiring.finalizer_operation,
                    });
                }
                if finality_wiring.compensation_operation
                    != Some(PaymentOperationKind::RefundOnExpiry)
                {
                    return Err(PaymentCompositionRefusal::InvalidCompensableCompensation {
                        operation_kind,
                        wired_compensation: finality_wiring.compensation_operation,
                    });
                }
            }
            match finality_wiring.downstream_refusal_posture {
                DownstreamRefusalPosture::Isolated
                | DownstreamRefusalPosture::UpstreamOfRefusal => Ok(()),
            }
        }
        PaymentFinalityMode::Terminal => {
            if finality_mode.is_terminal_settlement()
                && (finality_wiring.finalizer_operation.is_some()
                    || finality_wiring.compensation_operation.is_some())
            {
                return Err(PaymentCompositionRefusal::TerminalWiringDisallowed {
                    operation_kind,
                    wired_finalizer: finality_wiring.finalizer_operation,
                    wired_compensation: finality_wiring.compensation_operation,
                });
            }
            match finality_wiring.downstream_refusal_posture {
                DownstreamRefusalPosture::Isolated => Ok(()),
                DownstreamRefusalPosture::UpstreamOfRefusal => Err(
                    PaymentCompositionRefusal::TerminalPrecedesRefusalCapableStage {
                        operation_kind,
                    },
                ),
            }
        }
    }
}

/// Evaluates pure deterministic pre-run fold and pre-decode receipt form acceptance for `payment-port` (`IC-05`, `LC-05`, `LC-10`, `RO-02`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, LC-05, LC-10, RO-02, BS28, BRANCH-ACCEPT-COMPENSABLE-LOCK-ADMITTED, BRANCH-ACCEPT-TERMINAL-PRECEDES-REFUSAL
/// // Contract: admit_payment_composition admits a wired Compensable LockCreation stage returning LockedFunds with SignedIntent single-use custody, and refuses a Terminal ReleaseOnDelivery stage placed UpstreamOfRefusal.
/// // Arrange: a Native Eip155 member declaration, a CreateLock stage plan with ReleaseOnDelivery/RefundOnExpiry wiring, and a ReleaseOnDelivery plan placed UpstreamOfRefusal.
/// // Act: invoke admit_payment_composition on both compositions.
/// // Assert: CreateLock returns Ok with Compensable finality, LockedFunds, and SignedIntent, while ReleaseOnDelivery UpstreamOfRefusal returns Err(TerminalPrecedesRefusalCapableStage).
/// use std::collections::{BTreeMap, BTreeSet};
///
/// use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
/// use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
/// use payment_port::acceptance::{
///     DownstreamRefusalPosture, PaymentAcceptanceDeps, PaymentAcceptanceParams,
///     PaymentAcceptancePayload, PaymentCompositionRefusal, PaymentStageFinalityWiring,
///     admit_payment_composition,
/// };
/// use payment_port::declaration::{
///     CheckedPaymentAmount, CheckedPaymentAmountConstructorParams, PaymentCrashRepetitionPolicy,
///     PaymentFinalityMode, PaymentFundingMode, PaymentIdentifier, PaymentInputFormDescriptor,
///     PaymentMemberDeclaration, PaymentOperationKind, PaymentOutputFormDescriptor,
///     PaymentPlanParams,
/// };
/// use protocol_products::delivery_statements::{
///     DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetView, EntitlementIdFormDescriptor,
///     PaymentAssetId, PaymentAssetIdConstructorParams, PaymentAssetIdFormDescriptor,
///     PaymentAssetIdView, PaymentAssetKindIdentifier, PrincipalIdFormDescriptor,
///     SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
///     SignedIntentFormDescriptor,
/// };
///
/// // Arrange
/// let asset_key = [0x71_u8; BYTES64_IDENTIFIER_BYTES];
/// let payment_asset_id = PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
///     form_descriptor: PaymentAssetIdFormDescriptor::Caip19Native,
///     view: PaymentAssetIdView::Caip19Native(Caip19PaymentAssetView {
///         asset_kind: PaymentAssetKindIdentifier::Native,
///         asset_id: asset_key,
///         caip19_asset_type: "eip155:8453/slip44:60".to_owned(),
///     }),
/// })?;
/// let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::Eip155,
///     chain_id: 8453,
/// })?;
/// let lock_form = PaymentInputFormDescriptor::LockCreation {
///     payment_identifier: PaymentIdentifier::Native,
///     chain_namespace: Caip2ChainNamespace::Eip155,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
///     payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     minimum_settlement_tier: SettlementTierIdentifier::Soft,
/// };
/// let release_form = PaymentInputFormDescriptor::DeliveryRelease {
///     payment_identifier: PaymentIdentifier::Native,
///     chain_namespace: Caip2ChainNamespace::Eip155,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
///     payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     delivery_statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
///     delivery_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
///     minimum_settlement_tier: SettlementTierIdentifier::Soft,
/// };
/// let declaration = PaymentMemberDeclaration {
///     member_id: PaymentIdentifier::Native,
///     supported_chain_namespaces: BTreeSet::from([Caip2ChainNamespace::Eip155]),
///     accepted_input_forms: BTreeSet::from([lock_form, release_form]),
///     emitted_output_forms: BTreeSet::from([
///         lock_form.expected_output_form(SettlementOutcomeRecordVersion::V1),
///         release_form.expected_output_form(SettlementOutcomeRecordVersion::V1),
///     ]),
///     admitted_payment_assets: BTreeMap::from([(asset_key, payment_asset_id.clone())]),
///     finality_by_operation: BTreeMap::from([
///         (PaymentOperationKind::CreateLock, PaymentFinalityMode::Compensable),
///         (PaymentOperationKind::ReleaseOnDelivery, PaymentFinalityMode::Terminal),
///         (PaymentOperationKind::RefundOnExpiry, PaymentFinalityMode::Terminal),
///     ]),
///     crash_repetition_by_operation: BTreeMap::from([
///         (PaymentOperationKind::CreateLock, PaymentCrashRepetitionPolicy::ReconcileByKey),
///         (PaymentOperationKind::ReleaseOnDelivery, PaymentCrashRepetitionPolicy::ReconcileByKey),
///         (PaymentOperationKind::RefundOnExpiry, PaymentCrashRepetitionPolicy::ReconcileByKey),
///     ]),
///     performs_irreversible_effect: true,
///     can_raise_post_admission_refusal: true,
///     refusal_can_follow_own_effect: false,
///     supported_outcome_record_versions: BTreeSet::from([SettlementOutcomeRecordVersion::V1]),
///     max_lock_expiry_window_seconds: 3_600,
///     max_call_deadline_millis: 5_000,
/// };
/// let min_amount = CheckedPaymentAmount::try_new(CheckedPaymentAmountConstructorParams { minor_units: 1_000 })?;
/// let max_amount = CheckedPaymentAmount::try_new(CheckedPaymentAmountConstructorParams { minor_units: 10_000 })?;
/// let deps = PaymentAcceptanceDeps {};
/// let lock_params = PaymentAcceptanceParams {
///     declaration: declaration.clone(),
///     plan_params: PaymentPlanParams {
///         member_id: PaymentIdentifier::Native,
///         operation_kind: PaymentOperationKind::CreateLock,
///         funding_mode: PaymentFundingMode::BuyerSelfFunded,
///         chain_id: chain_id.clone(),
///         payment_asset_id: payment_asset_id.clone(),
///         minimum_settlement_tier: SettlementTierIdentifier::Soft,
///         max_lock_expiry_window_seconds: 3_600,
///         call_deadline_millis: 5_000,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     },
///     min_payment_amount: min_amount,
///     max_payment_amount: max_amount,
///     finality_wiring: PaymentStageFinalityWiring {
///         finalizer_operation: Some(PaymentOperationKind::ReleaseOnDelivery),
///         compensation_operation: Some(PaymentOperationKind::RefundOnExpiry),
///         downstream_refusal_posture: DownstreamRefusalPosture::UpstreamOfRefusal,
///     },
/// };
/// let terminal_upstream_params = PaymentAcceptanceParams {
///     declaration,
///     plan_params: PaymentPlanParams {
///         member_id: PaymentIdentifier::Native,
///         operation_kind: PaymentOperationKind::ReleaseOnDelivery,
///         funding_mode: PaymentFundingMode::BuyerSelfFunded,
///         chain_id,
///         payment_asset_id,
///         minimum_settlement_tier: SettlementTierIdentifier::Soft,
///         max_lock_expiry_window_seconds: 3_600,
///         call_deadline_millis: 5_000,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     },
///     min_payment_amount: min_amount,
///     max_payment_amount: max_amount,
///     finality_wiring: PaymentStageFinalityWiring {
///         finalizer_operation: None,
///         compensation_operation: None,
///         downstream_refusal_posture: DownstreamRefusalPosture::UpstreamOfRefusal,
///     },
/// };
///
/// // Act
/// let admitted = admit_payment_composition(
///     &deps,
///     lock_params,
///     PaymentAcceptancePayload {
///         input_form: lock_form,
///         declared_amount: Some(min_amount),
///     },
/// )?;
/// let refused = admit_payment_composition(
///     &deps,
///     terminal_upstream_params,
///     PaymentAcceptancePayload {
///         input_form: release_form,
///         declared_amount: None,
///     },
/// );
///
/// // Assert
/// assert_eq!(admitted.finality_mode, PaymentFinalityMode::Compensable);
/// assert!(matches!(admitted.output_form, PaymentOutputFormDescriptor::LockedFunds { .. }));
/// assert_eq!(admitted.single_use_material_kind, PublicSingleUseMaterialKind::SignedIntent);
/// assert_eq!(
///     refused,
///     Err(PaymentCompositionRefusal::TerminalPrecedesRefusalCapableStage {
///         operation_kind: PaymentOperationKind::ReleaseOnDelivery,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn admit_payment_composition(
    deps: &PaymentAcceptanceDeps,
    params: PaymentAcceptanceParams,
    payload: PaymentAcceptancePayload,
) -> PaymentAcceptanceReturn {
    let PaymentAcceptanceDeps {} = *deps;
    let plan_namespace = validate_declaration_and_plan(&params.declaration, &params.plan_params)?;
    validate_amount_bounds(
        params.min_payment_amount,
        params.max_payment_amount,
        payload.declared_amount,
    )?;
    validate_input_form_alignment(
        &params.declaration,
        &params.plan_params,
        plan_namespace,
        payload,
    )?;
    let operation_kind = params.plan_params.operation_kind;
    let finality_mode = *params
        .declaration
        .finality_by_operation
        .get(&operation_kind)
        .ok_or(PaymentCompositionRefusal::Declaration(
            PaymentDeclarationError::IncompleteFinalityDeclaration { operation_kind },
        ))?;
    let crash_repetition_policy = *params
        .declaration
        .crash_repetition_by_operation
        .get(&operation_kind)
        .ok_or(PaymentCompositionRefusal::Declaration(
            PaymentDeclarationError::IncompleteCrashRepetitionDeclaration { operation_kind },
        ))?;
    validate_finality_wiring(operation_kind, finality_mode, params.finality_wiring)?;
    let outcome_record_version = match params.plan_params.outcome_record_version {
        SettlementOutcomeRecordVersion::V1 => SettlementOutcomeRecordVersion::V1,
    };
    if !params
        .declaration
        .supported_outcome_record_versions
        .contains(&outcome_record_version)
    {
        return Err(PaymentCompositionRefusal::Declaration(
            PaymentDeclarationError::UnsupportedOutcomeRecordVersion {
                version: outcome_record_version,
            },
        ));
    }
    let output_form = payload
        .input_form
        .expected_output_form(outcome_record_version);
    Ok(PaymentAcceptedForms {
        member_id: params.declaration.member_id,
        operation_kind,
        finality_mode,
        crash_repetition_policy,
        chain_id: params.plan_params.chain_id,
        payment_asset_id: params.plan_params.payment_asset_id,
        min_payment_amount: params.min_payment_amount,
        max_payment_amount: params.max_payment_amount,
        input_form: payload.input_form,
        output_form,
        single_use_material_kind: payload.input_form.single_use_material_kind(),
        max_lock_expiry_window_seconds: params.plan_params.max_lock_expiry_window_seconds,
        call_deadline_millis: params.plan_params.call_deadline_millis,
    })
}
