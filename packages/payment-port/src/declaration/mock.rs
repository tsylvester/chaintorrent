//! Reusable `test-support` `Overrides` and `build_*` builders for [`super`]'s bounded values, plan parameters, member declarations, and single-use recovery container.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides, EntitlementIdFormDescriptor,
    PaymentAssetId, PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor,
    PaymentAssetIdView, PaymentAssetKindIdentifier, PrincipalIdFormDescriptor,
    SettlementTierIdentifier, build_caip19_payment_asset_view, build_payment_asset_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, Eip155Caip2ChainIdConstructorParamsOverrides,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentProduct,
    build_eip155_caip2_chain_id, build_signed_intent_product,
};

use super::interface::{
    CheckedPaymentAmount, CheckedPaymentAmountConstructorParams, ExpiryRefundTrigger,
    PAYMENT_LOCK_ID_BYTES, PaymentCrashRepetitionPolicy, PaymentFinalityMode, PaymentFundingMode,
    PaymentIdentifier, PaymentInputFormDescriptor, PaymentLockId, PaymentLockIdConstructorParams,
    PaymentMemberDeclaration, PaymentOperationKind, PaymentOutputFormDescriptor, PaymentPlanParams,
    PublishedLockExpiryWindow, PublishedLockExpiryWindowConstructorParams, UnconsumedPaymentInputs,
    UnconsumedPaymentInputsConstructorParams,
};

pub(super) const DEFAULT_PAYMENT_AMOUNT_MINOR_UNITS: u128 = 1_000_000;
pub(super) const DEFAULT_LOCK_CREATED_AT_UNIX_SECONDS: u64 = 1_700_000_000;
pub(super) const DEFAULT_LOCK_EXPIRY_DURATION_SECONDS: u64 = 3_600;
pub(super) const DEFAULT_LOCK_EXPIRES_AT_UNIX_SECONDS: u64 =
    DEFAULT_LOCK_CREATED_AT_UNIX_SECONDS + DEFAULT_LOCK_EXPIRY_DURATION_SECONDS;
pub(super) const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 5_000;
pub(super) const DEFAULT_PAYMENT_LOCK_ID_BYTE: u8 = 0x41;
pub(super) const DEFAULT_NATIVE_ASSET_KEY_BYTE: u8 = 0x71;
pub(super) const DEFAULT_CONTRACT_ASSET_KEY_BYTE: u8 = 0x72;

pub(super) fn default_asset_key_for_member(
    member_id: PaymentIdentifier,
) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    match member_id {
        PaymentIdentifier::Native => [DEFAULT_NATIVE_ASSET_KEY_BYTE; BYTES64_IDENTIFIER_BYTES],
        PaymentIdentifier::ContractAsset => {
            [DEFAULT_CONTRACT_ASSET_KEY_BYTE; BYTES64_IDENTIFIER_BYTES]
        }
    }
}

pub(super) fn default_payment_asset_id_for_member(member_id: PaymentIdentifier) -> PaymentAssetId {
    let asset_id = default_asset_key_for_member(member_id);
    match member_id {
        PaymentIdentifier::Native => {
            build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
                form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
                view: Some(PaymentAssetIdView::Caip19Native(
                    build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                        asset_kind: Some(PaymentAssetKindIdentifier::Native),
                        asset_id: Some(asset_id),
                        caip19_asset_type: Some("eip155:8453/slip44:60".to_owned()),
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
                        asset_id: Some(asset_id),
                        caip19_asset_type: Some(
                            "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
                                .to_owned(),
                        ),
                    }),
                )),
            })
        }
    }
}

pub(super) fn default_eip155_input_forms(
    member_id: PaymentIdentifier,
) -> [PaymentInputFormDescriptor; 3] {
    let payment_asset_form = member_id.expected_payment_asset_form();
    [
        PaymentInputFormDescriptor::LockCreation {
            payment_identifier: member_id,
            chain_namespace: Caip2ChainNamespace::Eip155,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            payment_asset_form,
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
            minimum_settlement_tier: SettlementTierIdentifier::Soft,
        },
        PaymentInputFormDescriptor::DeliveryRelease {
            payment_identifier: member_id,
            chain_namespace: Caip2ChainNamespace::Eip155,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            payment_asset_form,
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
            delivery_statement_form:
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            delivery_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
            minimum_settlement_tier: SettlementTierIdentifier::Soft,
        },
        PaymentInputFormDescriptor::ExpiryRefund {
            payment_identifier: member_id,
            chain_namespace: Caip2ChainNamespace::Eip155,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            payment_asset_form,
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
            refund_trigger: ExpiryRefundTrigger::DeadlineLapsed,
            minimum_settlement_tier: SettlementTierIdentifier::Soft,
        },
    ]
}

/// Optional field overrides for [`build_checked_payment_amount_constructor_params`] and [`build_checked_payment_amount`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CheckedPaymentAmountConstructorParamsOverrides {
    pub minor_units: Option<u128>,
}

/// Builds valid [`CheckedPaymentAmountConstructorParams`].
pub fn build_checked_payment_amount_constructor_params(
    overrides: CheckedPaymentAmountConstructorParamsOverrides,
) -> CheckedPaymentAmountConstructorParams {
    CheckedPaymentAmountConstructorParams {
        minor_units: overrides
            .minor_units
            .unwrap_or(DEFAULT_PAYMENT_AMOUNT_MINOR_UNITS),
    }
}

/// Builds a validated [`CheckedPaymentAmount`] via [`CheckedPaymentAmount::try_new`].
pub fn build_checked_payment_amount(
    overrides: CheckedPaymentAmountConstructorParamsOverrides,
) -> CheckedPaymentAmount {
    CheckedPaymentAmount::try_new(build_checked_payment_amount_constructor_params(overrides))
        .expect("built CheckedPaymentAmountConstructorParams satisfy positive amount invariant")
}

/// Optional field overrides for [`build_published_lock_expiry_window_constructor_params`] and [`build_published_lock_expiry_window`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublishedLockExpiryWindowConstructorParamsOverrides {
    pub created_at_unix_seconds: Option<u64>,
    pub expires_at_unix_seconds: Option<u64>,
}

/// Builds valid [`PublishedLockExpiryWindowConstructorParams`].
pub fn build_published_lock_expiry_window_constructor_params(
    overrides: PublishedLockExpiryWindowConstructorParamsOverrides,
) -> PublishedLockExpiryWindowConstructorParams {
    let created_at_unix_seconds = overrides
        .created_at_unix_seconds
        .unwrap_or(DEFAULT_LOCK_CREATED_AT_UNIX_SECONDS);
    let expires_at_unix_seconds = overrides.expires_at_unix_seconds.unwrap_or_else(|| {
        created_at_unix_seconds
            .checked_add(DEFAULT_LOCK_EXPIRY_DURATION_SECONDS)
            .unwrap_or(DEFAULT_LOCK_EXPIRES_AT_UNIX_SECONDS)
    });
    PublishedLockExpiryWindowConstructorParams {
        created_at_unix_seconds,
        expires_at_unix_seconds,
    }
}

/// Builds a validated [`PublishedLockExpiryWindow`] via [`PublishedLockExpiryWindow::try_new`].
pub fn build_published_lock_expiry_window(
    overrides: PublishedLockExpiryWindowConstructorParamsOverrides,
) -> PublishedLockExpiryWindow {
    PublishedLockExpiryWindow::try_new(build_published_lock_expiry_window_constructor_params(
        overrides,
    ))
    .expect("built PublishedLockExpiryWindowConstructorParams satisfy lock expiry bounds")
}

/// Optional field overrides for [`build_payment_lock_id_constructor_params`] and [`build_payment_lock_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PaymentLockIdConstructorParamsOverrides {
    pub bytes: Option<[u8; PAYMENT_LOCK_ID_BYTES]>,
}

/// Builds valid [`PaymentLockIdConstructorParams`].
pub fn build_payment_lock_id_constructor_params(
    overrides: PaymentLockIdConstructorParamsOverrides,
) -> PaymentLockIdConstructorParams {
    PaymentLockIdConstructorParams {
        bytes: overrides
            .bytes
            .unwrap_or([DEFAULT_PAYMENT_LOCK_ID_BYTE; PAYMENT_LOCK_ID_BYTES]),
    }
}

/// Builds a validated [`PaymentLockId`] via [`PaymentLockId::try_new`].
pub fn build_payment_lock_id(overrides: PaymentLockIdConstructorParamsOverrides) -> PaymentLockId {
    PaymentLockId::try_new(build_payment_lock_id_constructor_params(overrides))
        .expect("built PaymentLockIdConstructorParams carry non-zero bytes64")
}

/// Optional field overrides for [`build_payment_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentPlanParamsOverrides {
    pub member_id: Option<PaymentIdentifier>,
    pub operation_kind: Option<PaymentOperationKind>,
    pub funding_mode: Option<PaymentFundingMode>,
    pub chain_id: Option<Caip2ChainId>,
    pub payment_asset_id: Option<PaymentAssetId>,
    pub minimum_settlement_tier: Option<SettlementTierIdentifier>,
    pub max_lock_expiry_window_seconds: Option<u64>,
    pub call_deadline_millis: Option<u64>,
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
}

/// Builds a valid [`PaymentPlanParams`] aligned to `member_id` (`Native` by default).
pub fn build_payment_plan_params(overrides: PaymentPlanParamsOverrides) -> PaymentPlanParams {
    let member_id = overrides.member_id.unwrap_or(PaymentIdentifier::Native);
    PaymentPlanParams {
        member_id,
        operation_kind: overrides
            .operation_kind
            .unwrap_or(PaymentOperationKind::CreateLock),
        funding_mode: overrides
            .funding_mode
            .unwrap_or(PaymentFundingMode::BuyerSelfFunded),
        chain_id: overrides.chain_id.unwrap_or_else(|| {
            build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides::default())
                .into_caip2_chain_id()
        }),
        payment_asset_id: overrides
            .payment_asset_id
            .unwrap_or_else(|| default_payment_asset_id_for_member(member_id)),
        minimum_settlement_tier: overrides
            .minimum_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        max_lock_expiry_window_seconds: overrides
            .max_lock_expiry_window_seconds
            .unwrap_or(DEFAULT_LOCK_EXPIRY_DURATION_SECONDS),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
    }
}

/// Optional field overrides for [`build_payment_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentMemberDeclarationOverrides {
    pub member_id: Option<PaymentIdentifier>,
    pub supported_chain_namespaces: Option<BTreeSet<Caip2ChainNamespace>>,
    pub accepted_input_forms: Option<BTreeSet<PaymentInputFormDescriptor>>,
    pub emitted_output_forms: Option<BTreeSet<PaymentOutputFormDescriptor>>,
    pub admitted_payment_assets: Option<BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], PaymentAssetId>>,
    pub finality_by_operation: Option<BTreeMap<PaymentOperationKind, PaymentFinalityMode>>,
    pub crash_repetition_by_operation:
        Option<BTreeMap<PaymentOperationKind, PaymentCrashRepetitionPolicy>>,
    pub performs_irreversible_effect: Option<bool>,
    pub can_raise_post_admission_refusal: Option<bool>,
    pub refusal_can_follow_own_effect: Option<bool>,
    pub supported_outcome_record_versions: Option<BTreeSet<SettlementOutcomeRecordVersion>>,
    pub max_lock_expiry_window_seconds: Option<u64>,
    pub max_call_deadline_millis: Option<u64>,
}

/// Builds a valid [`PaymentMemberDeclaration`] aligned to `member_id` (`Native` by default).
pub fn build_payment_member_declaration(
    overrides: PaymentMemberDeclarationOverrides,
) -> PaymentMemberDeclaration {
    let member_id = overrides.member_id.unwrap_or(PaymentIdentifier::Native);
    let supported_chain_namespaces = overrides.supported_chain_namespaces.unwrap_or_else(|| {
        BTreeSet::from([Caip2ChainNamespace::Eip155, Caip2ChainNamespace::ChainPq])
    });
    let supported_outcome_record_versions = overrides
        .supported_outcome_record_versions
        .unwrap_or_else(|| BTreeSet::from([SettlementOutcomeRecordVersion::V1]));
    let accepted_input_forms = overrides
        .accepted_input_forms
        .unwrap_or_else(|| BTreeSet::from(default_eip155_input_forms(member_id)));
    let emitted_output_forms = overrides.emitted_output_forms.unwrap_or_else(|| {
        let mut outputs = BTreeSet::new();
        for input_form in &accepted_input_forms {
            for version in &supported_outcome_record_versions {
                let _ = outputs.insert(input_form.expected_output_form(*version));
            }
        }
        outputs
    });
    let admitted_payment_assets = overrides.admitted_payment_assets.unwrap_or_else(|| {
        BTreeMap::from([(
            default_asset_key_for_member(member_id),
            default_payment_asset_id_for_member(member_id),
        )])
    });
    let finality_by_operation = overrides.finality_by_operation.unwrap_or_else(|| {
        BTreeMap::from([
            (
                PaymentOperationKind::CreateLock,
                PaymentFinalityMode::Compensable,
            ),
            (
                PaymentOperationKind::ReleaseOnDelivery,
                PaymentFinalityMode::Terminal,
            ),
            (
                PaymentOperationKind::RefundOnExpiry,
                PaymentFinalityMode::Terminal,
            ),
        ])
    });
    let crash_repetition_by_operation =
        overrides.crash_repetition_by_operation.unwrap_or_else(|| {
            BTreeMap::from([
                (
                    PaymentOperationKind::CreateLock,
                    PaymentCrashRepetitionPolicy::ReconcileByKey,
                ),
                (
                    PaymentOperationKind::ReleaseOnDelivery,
                    PaymentCrashRepetitionPolicy::ReconcileByKey,
                ),
                (
                    PaymentOperationKind::RefundOnExpiry,
                    PaymentCrashRepetitionPolicy::ReconcileByKey,
                ),
            ])
        });
    PaymentMemberDeclaration {
        member_id,
        supported_chain_namespaces,
        accepted_input_forms,
        emitted_output_forms,
        admitted_payment_assets,
        finality_by_operation,
        crash_repetition_by_operation,
        performs_irreversible_effect: overrides.performs_irreversible_effect.unwrap_or(true),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
        refusal_can_follow_own_effect: overrides.refusal_can_follow_own_effect.unwrap_or(false),
        supported_outcome_record_versions,
        max_lock_expiry_window_seconds: overrides
            .max_lock_expiry_window_seconds
            .unwrap_or(DEFAULT_LOCK_EXPIRY_DURATION_SECONDS),
        max_call_deadline_millis: overrides
            .max_call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
    }
}

/// Optional field overrides for [`build_unconsumed_payment_inputs_constructor_params`] and [`build_unconsumed_payment_inputs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UnconsumedPaymentInputsConstructorParamsOverrides {
    pub signed_intent: Option<SignedIntentProduct>,
}

/// Builds valid move-only [`UnconsumedPaymentInputsConstructorParams`].
pub fn build_unconsumed_payment_inputs_constructor_params(
    overrides: UnconsumedPaymentInputsConstructorParamsOverrides,
) -> UnconsumedPaymentInputsConstructorParams {
    UnconsumedPaymentInputsConstructorParams {
        signed_intent: overrides.signed_intent.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a move-only [`UnconsumedPaymentInputs`] via [`UnconsumedPaymentInputs::from_signed_intent`].
pub fn build_unconsumed_payment_inputs(
    overrides: UnconsumedPaymentInputsConstructorParamsOverrides,
) -> UnconsumedPaymentInputs {
    UnconsumedPaymentInputs::from_signed_intent(build_unconsumed_payment_inputs_constructor_params(
        overrides,
    ))
}
