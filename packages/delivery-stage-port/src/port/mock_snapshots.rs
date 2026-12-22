//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for saga hook receipts and read-only settlement observation snapshot structs in [`super`].

#![allow(clippy::expect_used)]

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParamsOverrides,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    build_observed_service_settlement, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, KeyedDigestOverrides, build_keyed_digest};
use protocol_products::deployment_identity::{
    IntervalIndex, IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    SettlementTierIdentifier, build_interval_index,
};

use crate::declaration::DeliveryStageOperationKind;

use super::interface_outputs::{
    DeliveryStageAbsentStatus, DeliveryStageObservedRefusal, DeliveryStagePendingStatus,
    DeliveryStageSagaHookReceipt, DeliveryStageSettledSnapshot,
};

const DEFAULT_OBSERVED_AT_UNIX_MILLIS: u64 = 1_700_000_002_000;

fn default_nonzero_timestamp() -> NonZeroU64 {
    NonZeroU64::new(DEFAULT_OBSERVED_AT_UNIX_MILLIS)
        .expect("DEFAULT_OBSERVED_AT_UNIX_MILLIS is strictly positive")
}

fn default_genesis_interval() -> IntervalIndex {
    build_interval_index(IntervalIndexConstructorParamsOverrides {
        form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
        view: None,
    })
}

fn default_outcome_envelope() -> SettlementOutcomeEnvelope {
    build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    )
}

/// Optional field overrides for [`build_delivery_stage_saga_hook_receipt`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStageSagaHookReceiptOverrides {
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement observed settlement tier (`Some(None)` clears default).
    pub observed_tier: Option<Option<SettlementTierIdentifier>>,
    /// Optional replacement nonzero Unix settlement timestamp in milliseconds.
    pub settled_at_unix_millis: Option<NonZeroU64>,
    /// Optional replacement data-only settlement outcome envelope.
    pub outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Builds a valid [`DeliveryStageSagaHookReceipt`].
#[must_use]
pub fn build_delivery_stage_saga_hook_receipt(
    overrides: DeliveryStageSagaHookReceiptOverrides,
) -> DeliveryStageSagaHookReceipt {
    DeliveryStageSagaHookReceipt {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::ResaleTransfer),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(Some(SettlementTierIdentifier::Hard)),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or_else(default_nonzero_timestamp),
        outcome_envelope: overrides
            .outcome_envelope
            .unwrap_or_else(default_outcome_envelope),
    }
}

/// Optional field overrides for [`build_delivery_stage_settled_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStageSettledSnapshotOverrides {
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement observed settlement tier.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement nonzero Unix observation timestamp in milliseconds.
    pub observed_at_unix_millis: Option<NonZeroU64>,
    /// Optional replacement settled interval (`Some(None)` clears default).
    pub settled_interval: Option<Option<IntervalIndex>>,
    /// Optional replacement secret-safe `64`-byte keyed outcome digest.
    pub outcome_digest: Option<KeyedDigest>,
    /// Optional replacement data-only settlement outcome envelope.
    pub outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Builds a valid [`DeliveryStageSettledSnapshot`].
#[must_use]
pub fn build_delivery_stage_settled_snapshot(
    overrides: DeliveryStageSettledSnapshotOverrides,
) -> DeliveryStageSettledSnapshot {
    DeliveryStageSettledSnapshot {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or_else(default_nonzero_timestamp),
        settled_interval: overrides
            .settled_interval
            .unwrap_or_else(|| Some(default_genesis_interval())),
        outcome_digest: overrides
            .outcome_digest
            .unwrap_or_else(|| build_keyed_digest(KeyedDigestOverrides::default())),
        outcome_envelope: overrides
            .outcome_envelope
            .unwrap_or_else(default_outcome_envelope),
    }
}

/// Optional field overrides for [`build_delivery_stage_pending_status`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryStagePendingStatusOverrides {
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement tentative settlement tier (`Some(None)` clears default).
    pub observed_tier: Option<Option<SettlementTierIdentifier>>,
    /// Optional replacement nonzero Unix observation timestamp in milliseconds.
    pub observed_at_unix_millis: Option<NonZeroU64>,
}

/// Builds a valid [`DeliveryStagePendingStatus`].
#[must_use]
pub fn build_delivery_stage_pending_status(
    overrides: DeliveryStagePendingStatusOverrides,
) -> DeliveryStagePendingStatus {
    DeliveryStagePendingStatus {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(Some(SettlementTierIdentifier::Soft)),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or_else(default_nonzero_timestamp),
    }
}

/// Optional field overrides for [`build_delivery_stage_absent_status`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryStageAbsentStatusOverrides {
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement nonzero Unix observation timestamp in milliseconds.
    pub observed_at_unix_millis: Option<NonZeroU64>,
}

/// Builds a valid [`DeliveryStageAbsentStatus`].
#[must_use]
pub fn build_delivery_stage_absent_status(
    overrides: DeliveryStageAbsentStatusOverrides,
) -> DeliveryStageAbsentStatus {
    DeliveryStageAbsentStatus {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or_else(default_nonzero_timestamp),
    }
}

/// Optional field overrides for [`build_delivery_stage_observed_refusal`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStageObservedRefusalOverrides {
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement data-only outside-service settlement observation.
    pub observation: Option<ObservedServiceSettlement>,
}

/// Builds a valid [`DeliveryStageObservedRefusal`].
#[must_use]
pub fn build_delivery_stage_observed_refusal(
    overrides: DeliveryStageObservedRefusalOverrides,
) -> DeliveryStageObservedRefusal {
    DeliveryStageObservedRefusal {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::ResaleTransfer),
        observation: overrides.observation.unwrap_or_else(|| {
            build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides::default(),
            )
        }),
    }
}
