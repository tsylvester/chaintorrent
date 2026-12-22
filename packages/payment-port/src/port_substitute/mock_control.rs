//! Reusable `test-support` `<Type>Overrides` structs and `build_*` builders for settlement-tier, resumable-seed, and snapshot inspection types in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    InputFingerprint, InputFingerprintConstructorParamsOverrides, ObservedSettlementOutcome,
    build_execution_stage_idempotency_key, build_input_fingerprint,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, EntitlementId,
    EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor, IntervalIndex,
    PaymentAssetId, PaymentAssetIdFormDescriptor, PrincipalId, PrincipalIdFormDescriptor,
    SettlementTierIdentifier, build_deployment_id, build_entitlement_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use crate::declaration::{
    CheckedPaymentAmount, CheckedPaymentAmountConstructorParamsOverrides, ExpiryRefundTrigger,
    PaymentIdentifier, PaymentInputFormDescriptor, PaymentLockId,
    PaymentLockIdConstructorParamsOverrides, PaymentLockStatusSnapshot, PaymentMemberDeclaration,
    PaymentOperationKind, PublishedLockExpiryWindow,
    PublishedLockExpiryWindowConstructorParamsOverrides, build_checked_payment_amount,
    build_payment_lock_id, build_published_lock_expiry_window,
};

use super::interface::{
    InspectPaymentSubstituteParams, InspectPaymentSubstitutePayload, PaymentAccountAssetKey,
    PaymentSettlementTierUpdated, PaymentSubstituteServiceState, PaymentSubstituteSnapshot,
    ResumablePaymentSeeded, SeedResumablePaymentParams, SeedResumablePaymentPayload,
    SetPaymentSettlementTierParams, SetPaymentSettlementTierPayload,
};
use super::mock::{
    DEFAULT_SUBSTITUTE_UNIX_SECONDS, DEFAULT_UNSEEDED_BUYER_BALANCE,
    build_default_substitute_declaration, default_buyer_principal, default_seller_principal,
};

fn default_native_lock_input_form() -> PaymentInputFormDescriptor {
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

/// Optional field overrides for [`build_set_payment_settlement_tier_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SetPaymentSettlementTierParamsOverrides {
    /// Optional replacement `settled_tier`.
    pub settled_tier: Option<SettlementTierIdentifier>,
    /// Optional explicit `Option<PaymentLockId>`.
    pub target_lock_id: Option<Option<PaymentLockId>>,
}

/// Builds valid [`SetPaymentSettlementTierParams`].
#[must_use]
pub const fn build_set_payment_settlement_tier_params(
    overrides: SetPaymentSettlementTierParamsOverrides,
) -> SetPaymentSettlementTierParams {
    SetPaymentSettlementTierParams {
        settled_tier: match overrides.settled_tier {
            Some(t) => t,
            None => SettlementTierIdentifier::Hard,
        },
        target_lock_id: match overrides.target_lock_id {
            Some(id) => id,
            None => None,
        },
    }
}

/// Empty overrides for [`build_set_payment_settlement_tier_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SetPaymentSettlementTierPayloadOverrides {}

/// Builds valid [`SetPaymentSettlementTierPayload`].
#[must_use]
pub const fn build_set_payment_settlement_tier_payload(
    _overrides: SetPaymentSettlementTierPayloadOverrides,
) -> SetPaymentSettlementTierPayload {
    SetPaymentSettlementTierPayload {}
}

/// Optional field overrides for [`build_payment_settlement_tier_updated`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymentSettlementTierUpdatedOverrides {
    /// Optional replacement `previous_tier`.
    pub previous_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement `active_tier`.
    pub active_tier: Option<SettlementTierIdentifier>,
}

/// Builds valid [`PaymentSettlementTierUpdated`].
#[must_use]
pub const fn build_payment_settlement_tier_updated(
    overrides: PaymentSettlementTierUpdatedOverrides,
) -> PaymentSettlementTierUpdated {
    PaymentSettlementTierUpdated {
        previous_tier: match overrides.previous_tier {
            Some(t) => t,
            None => SettlementTierIdentifier::Soft,
        },
        active_tier: match overrides.active_tier {
            Some(t) => t,
            None => SettlementTierIdentifier::Hard,
        },
    }
}

/// Optional field overrides for [`build_seed_resumable_payment_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedResumablePaymentParamsOverrides {
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    pub input_fingerprint: Option<InputFingerprint>,
    pub input_form: Option<PaymentInputFormDescriptor>,
    pub lock_id: Option<PaymentLockId>,
    pub payment_asset_id: Option<PaymentAssetId>,
    pub amount: Option<CheckedPaymentAmount>,
    pub buyer_principal: Option<PrincipalId>,
    pub seller_principal: Option<PrincipalId>,
    pub entitlement_id: Option<EntitlementId>,
    pub deployment_id: Option<DeploymentId>,
    pub expiry_window: Option<PublishedLockExpiryWindow>,
    pub old_interval: Option<Option<IntervalIndex>>,
    pub new_interval: Option<Option<IntervalIndex>>,
    pub refund_trigger: Option<Option<ExpiryRefundTrigger>>,
    pub pre_recorded_observed_failure: Option<Option<ObservedSettlementOutcome>>,
}

/// Builds valid [`SeedResumablePaymentParams`] (`CreateLock` by default).
#[must_use]
pub fn build_seed_resumable_payment_params(
    overrides: SeedResumablePaymentParamsOverrides,
) -> SeedResumablePaymentParams {
    let default_decl = build_default_substitute_declaration();
    let default_asset = default_decl
        .admitted_payment_assets
        .values()
        .next()
        .cloned()
        .unwrap_or_else(|| {
            protocol_products::deployment_identity::build_payment_asset_id(Default::default())
        });
    SeedResumablePaymentParams {
        execution_key: overrides.execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
        input_form: overrides
            .input_form
            .unwrap_or_else(default_native_lock_input_form),
        lock_id: overrides.lock_id.unwrap_or_else(|| {
            build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default())
        }),
        payment_asset_id: overrides.payment_asset_id.unwrap_or(default_asset),
        amount: overrides.amount.unwrap_or_else(|| {
            build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides::default())
        }),
        buyer_principal: overrides
            .buyer_principal
            .unwrap_or_else(default_buyer_principal),
        seller_principal: overrides
            .seller_principal
            .unwrap_or_else(default_seller_principal),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides::default())
        }),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        expiry_window: overrides.expiry_window.unwrap_or_else(|| {
            build_published_lock_expiry_window(
                PublishedLockExpiryWindowConstructorParamsOverrides::default(),
            )
        }),
        old_interval: overrides.old_interval.unwrap_or(None),
        new_interval: overrides.new_interval.unwrap_or(None),
        refund_trigger: overrides.refund_trigger.unwrap_or(None),
        pre_recorded_observed_failure: overrides.pre_recorded_observed_failure.unwrap_or(None),
    }
}

/// Empty overrides for [`build_seed_resumable_payment_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeedResumablePaymentPayloadOverrides {}

/// Builds valid [`SeedResumablePaymentPayload`].
#[must_use]
pub const fn build_seed_resumable_payment_payload(
    _overrides: SeedResumablePaymentPayloadOverrides,
) -> SeedResumablePaymentPayload {
    SeedResumablePaymentPayload {}
}

/// Optional field overrides for [`build_resumable_payment_seeded`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResumablePaymentSeededOverrides {
    pub lock_id: Option<PaymentLockId>,
    pub operation_kind: Option<PaymentOperationKind>,
}

/// Builds valid [`ResumablePaymentSeeded`].
#[must_use]
pub fn build_resumable_payment_seeded(
    overrides: ResumablePaymentSeededOverrides,
) -> ResumablePaymentSeeded {
    ResumablePaymentSeeded {
        lock_id: overrides.lock_id.unwrap_or_else(|| {
            build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default())
        }),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(PaymentOperationKind::CreateLock),
    }
}

/// Optional field overrides for [`build_inspect_payment_substitute_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectPaymentSubstituteParamsOverrides {
    pub account_filter: Option<Option<PaymentAccountAssetKey>>,
    pub lock_filter: Option<Option<PaymentLockId>>,
}

/// Builds valid [`InspectPaymentSubstituteParams`].
#[must_use]
pub fn build_inspect_payment_substitute_params(
    overrides: InspectPaymentSubstituteParamsOverrides,
) -> InspectPaymentSubstituteParams {
    InspectPaymentSubstituteParams {
        account_filter: overrides.account_filter.unwrap_or(None),
        lock_filter: overrides.lock_filter.unwrap_or(None),
    }
}

/// Empty overrides for [`build_inspect_payment_substitute_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectPaymentSubstitutePayloadOverrides {}

/// Builds valid [`InspectPaymentSubstitutePayload`].
#[must_use]
pub const fn build_inspect_payment_substitute_payload(
    _overrides: InspectPaymentSubstitutePayloadOverrides,
) -> InspectPaymentSubstitutePayload {
    InspectPaymentSubstitutePayload {}
}

/// Optional field overrides for [`build_payment_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentSubstituteSnapshotOverrides {
    pub declaration: Option<PaymentMemberDeclaration>,
    pub active_state: Option<PaymentSubstituteServiceState>,
    pub current_unix_seconds: Option<u64>,
    pub observed_settlement_tier: Option<SettlementTierIdentifier>,
    pub default_unseeded_buyer_balance: Option<u128>,
    pub tracked_account_count: Option<usize>,
    pub tracked_lock_count: Option<usize>,
    pub spent_intent_nonce_count: Option<usize>,
    pub spent_delivery_interval_count: Option<usize>,
    pub queried_account_balance: Option<Option<u128>>,
    pub queried_lock_snapshot: Option<Option<PaymentLockStatusSnapshot>>,
}

/// Builds valid [`PaymentSubstituteSnapshot`].
#[must_use]
pub fn build_payment_substitute_snapshot(
    overrides: PaymentSubstituteSnapshotOverrides,
) -> PaymentSubstituteSnapshot {
    PaymentSubstituteSnapshot {
        declaration: overrides
            .declaration
            .unwrap_or_else(build_default_substitute_declaration),
        active_state: overrides
            .active_state
            .unwrap_or(PaymentSubstituteServiceState::Healthy),
        current_unix_seconds: overrides
            .current_unix_seconds
            .unwrap_or(DEFAULT_SUBSTITUTE_UNIX_SECONDS),
        observed_settlement_tier: overrides
            .observed_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Settled),
        default_unseeded_buyer_balance: overrides
            .default_unseeded_buyer_balance
            .unwrap_or(DEFAULT_UNSEEDED_BUYER_BALANCE),
        tracked_account_count: overrides.tracked_account_count.unwrap_or(0),
        tracked_lock_count: overrides.tracked_lock_count.unwrap_or(0),
        spent_intent_nonce_count: overrides.spent_intent_nonce_count.unwrap_or(0),
        spent_delivery_interval_count: overrides.spent_delivery_interval_count.unwrap_or(0),
        queried_account_balance: overrides.queried_account_balance.unwrap_or(None),
        queried_lock_snapshot: overrides.queried_lock_snapshot.unwrap_or(None),
    }
}
