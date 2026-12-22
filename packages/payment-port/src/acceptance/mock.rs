//! Reusable `test-support` `Overrides` structs, valid-default `build_*` builders, and standalone function mock for [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PaymentAssetId, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use crate::declaration::{
    CheckedPaymentAmount, CheckedPaymentAmountConstructorParamsOverrides,
    PaymentCrashRepetitionPolicy, PaymentFinalityMode, PaymentIdentifier,
    PaymentInputFormDescriptor, PaymentMemberDeclaration, PaymentMemberDeclarationOverrides,
    PaymentOperationKind, PaymentOutputFormDescriptor, PaymentPlanParams,
    PaymentPlanParamsOverrides, build_checked_payment_amount, build_payment_member_declaration,
    build_payment_plan_params,
};

use super::interface::{
    DownstreamRefusalPosture, PaymentAcceptanceDeps, PaymentAcceptanceParams,
    PaymentAcceptancePayload, PaymentAcceptanceReturn, PaymentAcceptedForms,
    PaymentStageFinalityWiring,
};

const DEFAULT_MIN_PAYMENT_AMOUNT_MINOR_UNITS: u128 = 1_000;
const DEFAULT_MAX_PAYMENT_AMOUNT_MINOR_UNITS: u128 = 10_000_000;

const fn default_lock_creation_input_form() -> PaymentInputFormDescriptor {
    PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    }
}

/// Fieldless overrides struct for [`build_payment_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PaymentAcceptanceDepsOverrides {}

/// Builds a valid [`PaymentAcceptanceDeps`].
#[must_use]
pub const fn build_payment_acceptance_deps(
    overrides: PaymentAcceptanceDepsOverrides,
) -> PaymentAcceptanceDeps {
    let PaymentAcceptanceDepsOverrides {} = overrides;
    PaymentAcceptanceDeps {}
}

/// Optional field overrides for [`build_payment_stage_finality_wiring`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PaymentStageFinalityWiringOverrides {
    /// Optional replacement finalizer operation (`Some(None)` clears the slot; `None` defaults to `Some(ReleaseOnDelivery)`).
    pub finalizer_operation: Option<Option<PaymentOperationKind>>,
    /// Optional replacement compensation operation (`Some(None)` clears the slot; `None` defaults to `Some(RefundOnExpiry)`).
    pub compensation_operation: Option<Option<PaymentOperationKind>>,
    /// Optional replacement downstream refusal ordering posture (`None` defaults to `Isolated`).
    pub downstream_refusal_posture: Option<DownstreamRefusalPosture>,
}

/// Builds a valid [`PaymentStageFinalityWiring`] defaulting to `Compensable` lock wiring under [`DownstreamRefusalPosture::Isolated`].
#[must_use]
pub const fn build_payment_stage_finality_wiring(
    overrides: PaymentStageFinalityWiringOverrides,
) -> PaymentStageFinalityWiring {
    PaymentStageFinalityWiring {
        finalizer_operation: match overrides.finalizer_operation {
            Some(explicit) => explicit,
            None => Some(PaymentOperationKind::ReleaseOnDelivery),
        },
        compensation_operation: match overrides.compensation_operation {
            Some(explicit) => explicit,
            None => Some(PaymentOperationKind::RefundOnExpiry),
        },
        downstream_refusal_posture: match overrides.downstream_refusal_posture {
            Some(explicit) => explicit,
            None => DownstreamRefusalPosture::Isolated,
        },
    }
}

/// Optional field overrides for [`build_payment_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentAcceptanceParamsOverrides {
    /// Optional replacement [`PaymentMemberDeclaration`].
    pub declaration: Option<PaymentMemberDeclaration>,
    /// Optional replacement [`PaymentPlanParams`].
    pub plan_params: Option<PaymentPlanParams>,
    /// Optional replacement inclusive minimum [`CheckedPaymentAmount`].
    pub min_payment_amount: Option<CheckedPaymentAmount>,
    /// Optional replacement inclusive maximum [`CheckedPaymentAmount`].
    pub max_payment_amount: Option<CheckedPaymentAmount>,
    /// Optional replacement [`PaymentStageFinalityWiring`] (`None` auto-aligns with `plan_params.operation_kind.finality_mode()`).
    pub finality_wiring: Option<PaymentStageFinalityWiring>,
}

/// Builds a valid [`PaymentAcceptanceParams`] composing [`build_payment_member_declaration`], [`build_payment_plan_params`], [`build_checked_payment_amount`], and [`build_payment_stage_finality_wiring`].
#[must_use]
pub fn build_payment_acceptance_params(
    overrides: PaymentAcceptanceParamsOverrides,
) -> PaymentAcceptanceParams {
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_payment_member_declaration(PaymentMemberDeclarationOverrides::default())
    });
    let plan_params = overrides
        .plan_params
        .unwrap_or_else(|| build_payment_plan_params(PaymentPlanParamsOverrides::default()));
    let min_payment_amount = overrides.min_payment_amount.unwrap_or_else(|| {
        build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
            minor_units: Some(DEFAULT_MIN_PAYMENT_AMOUNT_MINOR_UNITS),
        })
    });
    let max_payment_amount = overrides.max_payment_amount.unwrap_or_else(|| {
        build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
            minor_units: Some(DEFAULT_MAX_PAYMENT_AMOUNT_MINOR_UNITS),
        })
    });
    let finality_wiring = overrides.finality_wiring.unwrap_or_else(|| {
        match plan_params.operation_kind.finality_mode() {
            PaymentFinalityMode::Compensable => {
                build_payment_stage_finality_wiring(PaymentStageFinalityWiringOverrides::default())
            }
            PaymentFinalityMode::Terminal => {
                build_payment_stage_finality_wiring(PaymentStageFinalityWiringOverrides {
                    finalizer_operation: Some(None),
                    compensation_operation: Some(None),
                    downstream_refusal_posture: Some(DownstreamRefusalPosture::Isolated),
                })
            }
        }
    });
    PaymentAcceptanceParams {
        declaration,
        plan_params,
        min_payment_amount,
        max_payment_amount,
        finality_wiring,
    }
}

/// Optional field overrides for [`build_payment_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PaymentAcceptancePayloadOverrides {
    /// Optional replacement [`PaymentInputFormDescriptor`].
    pub input_form: Option<PaymentInputFormDescriptor>,
    /// Optional replacement fixed-price or receipt [`CheckedPaymentAmount`] (`None` and `Some(None)` both leave it unset; `Some(Some(amount))` sets it).
    pub declared_amount: Option<Option<CheckedPaymentAmount>>,
}

/// Builds a valid [`PaymentAcceptancePayload`] aligned by default with [`build_payment_acceptance_params`].
#[must_use]
pub const fn build_payment_acceptance_payload(
    overrides: PaymentAcceptancePayloadOverrides,
) -> PaymentAcceptancePayload {
    PaymentAcceptancePayload {
        input_form: match overrides.input_form {
            Some(explicit) => explicit,
            None => default_lock_creation_input_form(),
        },
        declared_amount: match overrides.declared_amount {
            Some(explicit) => explicit,
            None => None,
        },
    }
}

/// Optional field overrides for [`build_payment_accepted_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentAcceptedFormsOverrides {
    /// Optional replacement admitted member identifier.
    pub member_id: Option<PaymentIdentifier>,
    /// Optional replacement admitted operation kind.
    pub operation_kind: Option<PaymentOperationKind>,
    /// Optional replacement admitted finality mode.
    pub finality_mode: Option<PaymentFinalityMode>,
    /// Optional replacement declared crash-repetition policy.
    pub crash_repetition_policy: Option<PaymentCrashRepetitionPolicy>,
    /// Optional replacement admitted `CAIP-2` chain identifier.
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement admitted `CAIP-19` `bytes64` payment asset identifier.
    pub payment_asset_id: Option<PaymentAssetId>,
    /// Optional replacement admitted inclusive minimum payment amount.
    pub min_payment_amount: Option<CheckedPaymentAmount>,
    /// Optional replacement admitted inclusive maximum payment amount.
    pub max_payment_amount: Option<CheckedPaymentAmount>,
    /// Optional replacement admitted input form descriptor.
    pub input_form: Option<PaymentInputFormDescriptor>,
    /// Optional replacement computed output form descriptor.
    pub output_form: Option<PaymentOutputFormDescriptor>,
    /// Optional replacement single-use custody material kind.
    pub single_use_material_kind: Option<PublicSingleUseMaterialKind>,
    /// Optional replacement admitted lock expiry ceiling in seconds.
    pub max_lock_expiry_window_seconds: Option<u64>,
    /// Optional replacement admitted process-boundary call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
}

/// Builds a valid [`PaymentAcceptedForms`] matching the zero-override defaults of [`build_payment_acceptance_params`] and [`build_payment_acceptance_payload`].
#[must_use]
pub fn build_payment_accepted_forms(
    overrides: PaymentAcceptedFormsOverrides,
) -> PaymentAcceptedForms {
    let default_plan = build_payment_plan_params(PaymentPlanParamsOverrides::default());
    let input_form = overrides
        .input_form
        .unwrap_or_else(default_lock_creation_input_form);
    let output_form = overrides
        .output_form
        .unwrap_or_else(|| input_form.expected_output_form(SettlementOutcomeRecordVersion::V1));
    PaymentAcceptedForms {
        member_id: overrides.member_id.unwrap_or(default_plan.member_id),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(default_plan.operation_kind),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(PaymentFinalityMode::Compensable),
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or(PaymentCrashRepetitionPolicy::ReconcileByKey),
        chain_id: overrides.chain_id.unwrap_or(default_plan.chain_id),
        payment_asset_id: overrides
            .payment_asset_id
            .unwrap_or(default_plan.payment_asset_id),
        min_payment_amount: overrides.min_payment_amount.unwrap_or_else(|| {
            build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
                minor_units: Some(DEFAULT_MIN_PAYMENT_AMOUNT_MINOR_UNITS),
            })
        }),
        max_payment_amount: overrides.max_payment_amount.unwrap_or_else(|| {
            build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
                minor_units: Some(DEFAULT_MAX_PAYMENT_AMOUNT_MINOR_UNITS),
            })
        }),
        input_form,
        output_form,
        single_use_material_kind: overrides
            .single_use_material_kind
            .unwrap_or(PublicSingleUseMaterialKind::SignedIntent),
        max_lock_expiry_window_seconds: overrides
            .max_lock_expiry_window_seconds
            .unwrap_or(default_plan.max_lock_expiry_window_seconds),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(default_plan.call_deadline_millis),
    }
}

/// Standalone function mock implementing [`super::AdmitPaymentCompositionFn`] with zero extra parameters and returning built [`PaymentAcceptedForms`] defaults.
pub fn mock_admit_payment_composition(
    _deps: &PaymentAcceptanceDeps,
    _params: PaymentAcceptanceParams,
    _payload: PaymentAcceptancePayload,
) -> PaymentAcceptanceReturn {
    Ok(build_payment_accepted_forms(
        PaymentAcceptedFormsOverrides::default(),
    ))
}
