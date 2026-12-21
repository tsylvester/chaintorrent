//! Reusable `test-support` `Overrides` and `build_*` builders for [`super`]'s settlement receipts and lock-status reconciliation snapshots.

use boundary_wrappers::idempotency_primitives::{
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    SettlementOutcomeRecordVersion, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, KeyedDigestOverrides, build_keyed_digest};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseCommitReceiptOverrides, build_single_use_commit_receipt,
};
use protocol_products::deployment_identity::{
    EntitlementId, EntitlementIdConstructorParamsOverrides, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    IntervalIndexViewOverrides, PaymentAssetId, PrincipalId, SettlementTierIdentifier,
    build_entitlement_id, build_interval_index, build_interval_index_view,
};

use super::interface::{
    CheckedPaymentAmount, ExpiryRefundTrigger, PaymentIdentifier, PaymentLockId,
    PaymentLockLifecycleState, PaymentLockReceipt, PaymentLockStatusQuery,
    PaymentLockStatusSnapshot, PaymentOutputFormDescriptor, PaymentRefundReceipt,
    PaymentReleaseReceipt, PublishedLockExpiryWindow,
};
use super::mock::{
    CheckedPaymentAmountConstructorParamsOverrides, DEFAULT_LOCK_CREATED_AT_UNIX_SECONDS,
    DEFAULT_LOCK_EXPIRES_AT_UNIX_SECONDS, PaymentLockIdConstructorParamsOverrides,
    PublishedLockExpiryWindowConstructorParamsOverrides, build_checked_payment_amount,
    build_payment_lock_id, build_published_lock_expiry_window, default_eip155_input_forms,
    default_payment_asset_id_for_member,
};
use super::mock_calls::{default_buyer_principal, default_seller_principal};

/// Optional field overrides for [`build_payment_lock_receipt`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentLockReceiptOverrides {
    pub output_form: Option<PaymentOutputFormDescriptor>,
    pub lock_id: Option<PaymentLockId>,
    pub payment_asset_id: Option<PaymentAssetId>,
    pub amount: Option<CheckedPaymentAmount>,
    pub buyer_principal: Option<PrincipalId>,
    pub seller_principal: Option<PrincipalId>,
    pub entitlement_id: Option<EntitlementId>,
    pub expiry_window: Option<PublishedLockExpiryWindow>,
    pub settled_tier: Option<SettlementTierIdentifier>,
    pub single_use_commit_receipt: Option<SingleUseCommitReceipt>,
    pub settlement_digest: Option<KeyedDigest>,
    pub outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Builds a valid [`PaymentLockReceipt`].
pub fn build_payment_lock_receipt(overrides: PaymentLockReceiptOverrides) -> PaymentLockReceipt {
    let [lock_form, _, _] = default_eip155_input_forms(PaymentIdentifier::Native);
    PaymentLockReceipt {
        output_form: overrides
            .output_form
            .unwrap_or_else(|| lock_form.expected_output_form(SettlementOutcomeRecordVersion::V1)),
        lock_id: overrides.lock_id.unwrap_or_else(|| {
            build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default())
        }),
        payment_asset_id: overrides
            .payment_asset_id
            .unwrap_or_else(|| default_payment_asset_id_for_member(PaymentIdentifier::Native)),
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
        expiry_window: overrides.expiry_window.unwrap_or_else(|| {
            build_published_lock_expiry_window(
                PublishedLockExpiryWindowConstructorParamsOverrides::default(),
            )
        }),
        settled_tier: overrides
            .settled_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        single_use_commit_receipt: overrides.single_use_commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides::default())
        }),
        settlement_digest: overrides
            .settlement_digest
            .unwrap_or_else(|| build_keyed_digest(KeyedDigestOverrides::default())),
        outcome_envelope: overrides.outcome_envelope.unwrap_or_else(|| {
            build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_payment_release_receipt`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentReleaseReceiptOverrides {
    pub output_form: Option<PaymentOutputFormDescriptor>,
    pub lock_id: Option<PaymentLockId>,
    pub payment_asset_id: Option<PaymentAssetId>,
    pub amount: Option<CheckedPaymentAmount>,
    pub buyer_principal: Option<PrincipalId>,
    pub seller_principal: Option<PrincipalId>,
    pub entitlement_id: Option<EntitlementId>,
    pub old_interval: Option<IntervalIndex>,
    pub new_interval: Option<IntervalIndex>,
    pub settled_tier: Option<SettlementTierIdentifier>,
    pub single_use_commit_receipt: Option<SingleUseCommitReceipt>,
    pub settlement_digest: Option<KeyedDigest>,
    pub outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Builds a valid [`PaymentReleaseReceipt`].
pub fn build_payment_release_receipt(
    overrides: PaymentReleaseReceiptOverrides,
) -> PaymentReleaseReceipt {
    let [_, release_form, _] = default_eip155_input_forms(PaymentIdentifier::Native);
    PaymentReleaseReceipt {
        output_form: overrides.output_form.unwrap_or_else(|| {
            release_form.expected_output_form(SettlementOutcomeRecordVersion::V1)
        }),
        lock_id: overrides.lock_id.unwrap_or_else(|| {
            build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default())
        }),
        payment_asset_id: overrides
            .payment_asset_id
            .unwrap_or_else(|| default_payment_asset_id_for_member(PaymentIdentifier::Native)),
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
        old_interval: overrides.old_interval.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                    interval: Some(0),
                })),
            })
        }),
        new_interval: overrides.new_interval.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                    interval: Some(1),
                })),
            })
        }),
        settled_tier: overrides
            .settled_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        single_use_commit_receipt: overrides.single_use_commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides::default())
        }),
        settlement_digest: overrides
            .settlement_digest
            .unwrap_or_else(|| build_keyed_digest(KeyedDigestOverrides::default())),
        outcome_envelope: overrides.outcome_envelope.unwrap_or_else(|| {
            build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_payment_refund_receipt`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentRefundReceiptOverrides {
    pub output_form: Option<PaymentOutputFormDescriptor>,
    pub lock_id: Option<PaymentLockId>,
    pub payment_asset_id: Option<PaymentAssetId>,
    pub amount: Option<CheckedPaymentAmount>,
    pub buyer_principal: Option<PrincipalId>,
    pub seller_principal: Option<PrincipalId>,
    pub entitlement_id: Option<EntitlementId>,
    pub refund_trigger: Option<ExpiryRefundTrigger>,
    pub refunded_at_unix_seconds: Option<u64>,
    pub settled_tier: Option<SettlementTierIdentifier>,
    pub single_use_commit_receipt: Option<SingleUseCommitReceipt>,
    pub settlement_digest: Option<KeyedDigest>,
    pub outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Builds a valid [`PaymentRefundReceipt`].
pub fn build_payment_refund_receipt(
    overrides: PaymentRefundReceiptOverrides,
) -> PaymentRefundReceipt {
    let [_, _, refund_form] = default_eip155_input_forms(PaymentIdentifier::Native);
    PaymentRefundReceipt {
        output_form: overrides.output_form.unwrap_or_else(|| {
            refund_form.expected_output_form(SettlementOutcomeRecordVersion::V1)
        }),
        lock_id: overrides.lock_id.unwrap_or_else(|| {
            build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default())
        }),
        payment_asset_id: overrides
            .payment_asset_id
            .unwrap_or_else(|| default_payment_asset_id_for_member(PaymentIdentifier::Native)),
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
        refund_trigger: overrides
            .refund_trigger
            .unwrap_or(ExpiryRefundTrigger::DeadlineLapsed),
        refunded_at_unix_seconds: overrides
            .refunded_at_unix_seconds
            .unwrap_or(DEFAULT_LOCK_EXPIRES_AT_UNIX_SECONDS),
        settled_tier: overrides
            .settled_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        single_use_commit_receipt: overrides.single_use_commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides::default())
        }),
        settlement_digest: overrides
            .settlement_digest
            .unwrap_or_else(|| build_keyed_digest(KeyedDigestOverrides::default())),
        outcome_envelope: overrides.outcome_envelope.unwrap_or_else(|| {
            build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_payment_lock_status_query`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymentLockStatusQueryOverrides {
    pub lock_id: Option<PaymentLockId>,
    pub observed_at_unix_seconds: Option<u64>,
}

/// Builds a valid [`PaymentLockStatusQuery`].
pub fn build_payment_lock_status_query(
    overrides: PaymentLockStatusQueryOverrides,
) -> PaymentLockStatusQuery {
    PaymentLockStatusQuery {
        lock_id: overrides.lock_id.unwrap_or_else(|| {
            build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default())
        }),
        observed_at_unix_seconds: overrides
            .observed_at_unix_seconds
            .unwrap_or(DEFAULT_LOCK_CREATED_AT_UNIX_SECONDS),
    }
}

/// Optional field overrides for [`build_payment_lock_status_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentLockStatusSnapshotOverrides {
    pub lock_id: Option<PaymentLockId>,
    pub lifecycle_state: Option<PaymentLockLifecycleState>,
    pub payment_asset_id: Option<Option<PaymentAssetId>>,
    pub amount: Option<Option<CheckedPaymentAmount>>,
    pub expiry_window: Option<Option<PublishedLockExpiryWindow>>,
    pub settled_tier: Option<Option<SettlementTierIdentifier>>,
    pub observed_at_unix_seconds: Option<u64>,
}

/// Builds a valid [`PaymentLockStatusSnapshot`] (`ProvisionalLocked` with populated fields by default; `Absent` leaves optional fields `None` unless overridden).
pub fn build_payment_lock_status_snapshot(
    overrides: PaymentLockStatusSnapshotOverrides,
) -> PaymentLockStatusSnapshot {
    let lifecycle_state = overrides
        .lifecycle_state
        .unwrap_or(PaymentLockLifecycleState::ProvisionalLocked);
    let is_absent = lifecycle_state == PaymentLockLifecycleState::Absent;
    PaymentLockStatusSnapshot {
        lock_id: overrides.lock_id.unwrap_or_else(|| {
            build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default())
        }),
        lifecycle_state,
        payment_asset_id: overrides.payment_asset_id.unwrap_or_else(|| {
            if is_absent {
                None
            } else {
                Some(default_payment_asset_id_for_member(
                    PaymentIdentifier::Native,
                ))
            }
        }),
        amount: overrides.amount.unwrap_or_else(|| {
            if is_absent {
                None
            } else {
                Some(build_checked_payment_amount(
                    CheckedPaymentAmountConstructorParamsOverrides::default(),
                ))
            }
        }),
        expiry_window: overrides.expiry_window.unwrap_or_else(|| {
            if is_absent {
                None
            } else {
                Some(build_published_lock_expiry_window(
                    PublishedLockExpiryWindowConstructorParamsOverrides::default(),
                ))
            }
        }),
        settled_tier: overrides.settled_tier.unwrap_or(if is_absent {
            None
        } else {
            Some(SettlementTierIdentifier::Soft)
        }),
        observed_at_unix_seconds: overrides
            .observed_at_unix_seconds
            .unwrap_or(DEFAULT_LOCK_CREATED_AT_UNIX_SECONDS),
    }
}
