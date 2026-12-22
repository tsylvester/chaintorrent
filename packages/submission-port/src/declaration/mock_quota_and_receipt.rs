//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] quota allowances, submission receipts, and settlement outcome records.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    OutputSlotCustodyMode, SettledOutputSlotConstructorParamsOverrides, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, build_settled_output_slot, build_settlement_outcome_envelope,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    build_caip2_chain_id,
};

use super::interface::{
    AllowedActionsQuotaView, PeriodicAllowedActionsQuotaView, PeriodicWindowQuotaView,
    QuotaActionCheckParams, QuotaAllowance, QuotaAllowanceConstructorParams,
    QuotaAllowanceFormDescriptor, QuotaAllowanceReceiptParams, QuotaAllowanceView,
    QuotaDebitParams, QuotaPeriodicWindow, ReceiptOutputSlotParams, SubmissionDeduplicationKey,
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionOutcomeFromEnvelopeParams, SubmissionOutcomePayload, SubmissionOutcomeRecord,
    SubmissionOutcomeRecordConstructorParams, SubmissionReceipt,
    SubmissionReceiptConstructorParams, SubmissionReceiptFormDescriptor,
    SubmissionReceiptReceiptParams, SubmissionReceiptView, SubmissionSettlementStatus,
};
use super::mock::{
    DEFAULT_EXPIRES_AT_UNIX_SECONDS, DEFAULT_PQ_CHAIN_ID, DEFAULT_SETTLED_AT_UNIX_MILLIS,
    SubmissionDeduplicationKeyConstructorParamsOverrides, build_submission_deduplication_key,
    default_evm_principal, default_pq_principal,
};

/// Optional field overrides for [`build_quota_periodic_window`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct QuotaPeriodicWindowOverrides {
    /// Optional replacement period duration in seconds.
    pub period_duration_seconds: Option<u64>,
    /// Optional replacement periodic spend limit.
    pub period_spend_limit_units: Option<u64>,
    /// Optional replacement periodic remaining units.
    pub period_remaining_units: Option<u64>,
    /// Optional replacement reset timestamp in Unix seconds.
    pub period_reset_at_unix_seconds: Option<u64>,
}

/// Builds a valid [`QuotaPeriodicWindow`].
#[must_use]
pub fn build_quota_periodic_window(overrides: QuotaPeriodicWindowOverrides) -> QuotaPeriodicWindow {
    QuotaPeriodicWindow {
        period_duration_seconds: overrides.period_duration_seconds.unwrap_or(3_600),
        period_spend_limit_units: overrides.period_spend_limit_units.unwrap_or(10_000),
        period_remaining_units: overrides.period_remaining_units.unwrap_or(10_000),
        period_reset_at_unix_seconds: overrides
            .period_reset_at_unix_seconds
            .unwrap_or(DEFAULT_EXPIRES_AT_UNIX_SECONDS),
    }
}

/// Optional field overrides for [`build_periodic_window_quota_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PeriodicWindowQuotaViewOverrides {
    /// Optional replacement `CAIP-2` chain identifier.
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement granter principal.
    pub granter_principal: Option<PrincipalId>,
    /// Optional replacement grantee principal.
    pub grantee_principal: Option<PrincipalId>,
    /// Optional replacement total spend limit.
    pub total_spend_limit_units: Option<u64>,
    /// Optional replacement remaining total spend units.
    pub remaining_units: Option<u64>,
    /// Optional replacement expiration timestamp in Unix seconds.
    pub expires_at_unix_seconds: Option<u64>,
    /// Optional replacement [`QuotaPeriodicWindow`].
    pub periodic_window: Option<QuotaPeriodicWindow>,
}

/// Builds a valid [`PeriodicWindowQuotaView`].
#[must_use]
pub fn build_periodic_window_quota_view(
    overrides: PeriodicWindowQuotaViewOverrides,
) -> PeriodicWindowQuotaView {
    let chain_id = overrides.chain_id.unwrap_or_else(|| {
        build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::ChainPq),
            chain_id: Some(DEFAULT_PQ_CHAIN_ID),
        })
    });
    let (def_granter, def_grantee) = match chain_id.namespace() {
        Caip2ChainNamespace::Eip155 => (default_evm_principal(0xC1), default_evm_principal(0xD2)),
        Caip2ChainNamespace::ChainPq => (default_pq_principal(0xC1), default_pq_principal(0xD2)),
    };
    PeriodicWindowQuotaView {
        chain_id,
        granter_principal: overrides.granter_principal.unwrap_or(def_granter),
        grantee_principal: overrides.grantee_principal.unwrap_or(def_grantee),
        total_spend_limit_units: overrides.total_spend_limit_units.unwrap_or(100_000),
        remaining_units: overrides.remaining_units.unwrap_or(100_000),
        expires_at_unix_seconds: overrides
            .expires_at_unix_seconds
            .unwrap_or(DEFAULT_EXPIRES_AT_UNIX_SECONDS),
        periodic_window: overrides.periodic_window.unwrap_or_else(|| {
            build_quota_periodic_window(QuotaPeriodicWindowOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_allowed_actions_quota_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AllowedActionsQuotaViewOverrides {
    /// Optional replacement `CAIP-2` chain identifier.
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement granter principal.
    pub granter_principal: Option<PrincipalId>,
    /// Optional replacement grantee principal.
    pub grantee_principal: Option<PrincipalId>,
    /// Optional replacement total spend limit.
    pub total_spend_limit_units: Option<u64>,
    /// Optional replacement remaining total spend units.
    pub remaining_units: Option<u64>,
    /// Optional replacement expiration timestamp in Unix seconds.
    pub expires_at_unix_seconds: Option<u64>,
    /// Optional replacement sponsorable allowed actions set.
    pub allowed_actions: Option<BTreeSet<IntentActionKind>>,
}

/// Builds a valid [`AllowedActionsQuotaView`].
#[must_use]
pub fn build_allowed_actions_quota_view(
    overrides: AllowedActionsQuotaViewOverrides,
) -> AllowedActionsQuotaView {
    let chain_id = overrides.chain_id.unwrap_or_else(|| {
        build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::ChainPq),
            chain_id: Some(DEFAULT_PQ_CHAIN_ID),
        })
    });
    let (def_granter, def_grantee) = match chain_id.namespace() {
        Caip2ChainNamespace::Eip155 => (default_evm_principal(0xC1), default_evm_principal(0xD2)),
        Caip2ChainNamespace::ChainPq => (default_pq_principal(0xC1), default_pq_principal(0xD2)),
    };
    AllowedActionsQuotaView {
        chain_id,
        granter_principal: overrides.granter_principal.unwrap_or(def_granter),
        grantee_principal: overrides.grantee_principal.unwrap_or(def_grantee),
        total_spend_limit_units: overrides.total_spend_limit_units.unwrap_or(100_000),
        remaining_units: overrides.remaining_units.unwrap_or(100_000),
        expires_at_unix_seconds: overrides
            .expires_at_unix_seconds
            .unwrap_or(DEFAULT_EXPIRES_AT_UNIX_SECONDS),
        allowed_actions: overrides.allowed_actions.unwrap_or_else(|| {
            BTreeSet::from([IntentActionKind::Grant, IntentActionKind::RequestGrants])
        }),
    }
}

/// Optional field overrides for [`build_periodic_allowed_actions_quota_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PeriodicAllowedActionsQuotaViewOverrides {
    /// Optional replacement `CAIP-2` chain identifier.
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement granter principal.
    pub granter_principal: Option<PrincipalId>,
    /// Optional replacement grantee principal.
    pub grantee_principal: Option<PrincipalId>,
    /// Optional replacement total spend limit.
    pub total_spend_limit_units: Option<u64>,
    /// Optional replacement remaining total spend units.
    pub remaining_units: Option<u64>,
    /// Optional replacement expiration timestamp in Unix seconds.
    pub expires_at_unix_seconds: Option<u64>,
    /// Optional replacement [`QuotaPeriodicWindow`].
    pub periodic_window: Option<QuotaPeriodicWindow>,
    /// Optional replacement sponsorable allowed actions set.
    pub allowed_actions: Option<BTreeSet<IntentActionKind>>,
}

/// Builds a valid [`PeriodicAllowedActionsQuotaView`].
#[must_use]
pub fn build_periodic_allowed_actions_quota_view(
    overrides: PeriodicAllowedActionsQuotaViewOverrides,
) -> PeriodicAllowedActionsQuotaView {
    let chain_id = overrides.chain_id.unwrap_or_else(|| {
        build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::ChainPq),
            chain_id: Some(DEFAULT_PQ_CHAIN_ID),
        })
    });
    let (def_granter, def_grantee) = match chain_id.namespace() {
        Caip2ChainNamespace::Eip155 => (default_evm_principal(0xC1), default_evm_principal(0xD2)),
        Caip2ChainNamespace::ChainPq => (default_pq_principal(0xC1), default_pq_principal(0xD2)),
    };
    PeriodicAllowedActionsQuotaView {
        chain_id,
        granter_principal: overrides.granter_principal.unwrap_or(def_granter),
        grantee_principal: overrides.grantee_principal.unwrap_or(def_grantee),
        total_spend_limit_units: overrides.total_spend_limit_units.unwrap_or(100_000),
        remaining_units: overrides.remaining_units.unwrap_or(100_000),
        expires_at_unix_seconds: overrides
            .expires_at_unix_seconds
            .unwrap_or(DEFAULT_EXPIRES_AT_UNIX_SECONDS),
        periodic_window: overrides.periodic_window.unwrap_or_else(|| {
            build_quota_periodic_window(QuotaPeriodicWindowOverrides::default())
        }),
        allowed_actions: overrides.allowed_actions.unwrap_or_else(|| {
            BTreeSet::from([IntentActionKind::Grant, IntentActionKind::RequestGrants])
        }),
    }
}

/// Optional field overrides for [`build_quota_allowance_constructor_params`] and [`build_quota_allowance`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct QuotaAllowanceConstructorParamsOverrides {
    /// Optional replacement [`QuotaAllowanceFormDescriptor`].
    pub form_descriptor: Option<QuotaAllowanceFormDescriptor>,
    /// Optional replacement [`QuotaAllowanceView`].
    pub view: Option<QuotaAllowanceView>,
}

/// Builds valid [`QuotaAllowanceConstructorParams`].
#[must_use]
pub fn build_quota_allowance_constructor_params(
    overrides: QuotaAllowanceConstructorParamsOverrides,
) -> QuotaAllowanceConstructorParams {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or(QuotaAllowanceFormDescriptor::PeriodicAllowedActions);
    let view = overrides.view.unwrap_or_else(|| match form_descriptor {
        QuotaAllowanceFormDescriptor::PeriodicWindow => QuotaAllowanceView::PeriodicWindow(
            build_periodic_window_quota_view(PeriodicWindowQuotaViewOverrides::default()),
        ),
        QuotaAllowanceFormDescriptor::AllowedActions => QuotaAllowanceView::AllowedActions(
            build_allowed_actions_quota_view(AllowedActionsQuotaViewOverrides::default()),
        ),
        QuotaAllowanceFormDescriptor::PeriodicAllowedActions => {
            QuotaAllowanceView::PeriodicAllowedActions(build_periodic_allowed_actions_quota_view(
                PeriodicAllowedActionsQuotaViewOverrides::default(),
            ))
        }
    });
    QuotaAllowanceConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a valid real [`QuotaAllowance`] via [`QuotaAllowance::try_new`].
#[must_use]
pub fn build_quota_allowance(
    overrides: QuotaAllowanceConstructorParamsOverrides,
) -> QuotaAllowance {
    QuotaAllowance::try_new(build_quota_allowance_constructor_params(overrides))
        .expect("built QuotaAllowanceConstructorParams satisfy all invariants")
}

/// Optional field overrides for [`build_quota_allowance_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct QuotaAllowanceReceiptParamsOverrides {
    /// Optional replacement accepted [`QuotaAllowanceFormDescriptor`].
    pub accepted_form: Option<QuotaAllowanceFormDescriptor>,
}

/// Builds valid [`QuotaAllowanceReceiptParams`].
#[must_use]
pub fn build_quota_allowance_receipt_params(
    overrides: QuotaAllowanceReceiptParamsOverrides,
) -> QuotaAllowanceReceiptParams {
    QuotaAllowanceReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(QuotaAllowanceFormDescriptor::PeriodicAllowedActions),
    }
}

/// Optional field overrides for [`build_quota_action_check_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct QuotaActionCheckParamsOverrides {
    /// Optional replacement action kind.
    pub action_kind: Option<IntentActionKind>,
}

/// Builds valid [`QuotaActionCheckParams`].
#[must_use]
pub fn build_quota_action_check_params(
    overrides: QuotaActionCheckParamsOverrides,
) -> QuotaActionCheckParams {
    QuotaActionCheckParams {
        action_kind: overrides.action_kind.unwrap_or(IntentActionKind::Grant),
    }
}

/// Optional field overrides for [`build_quota_debit_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct QuotaDebitParamsOverrides {
    /// Optional replacement action kind.
    pub action_kind: Option<IntentActionKind>,
    /// Optional replacement positive debit units.
    pub units: Option<u64>,
    /// Optional replacement current Unix timestamp in seconds.
    pub now_unix_seconds: Option<u64>,
}

/// Builds valid [`QuotaDebitParams`].
#[must_use]
pub fn build_quota_debit_params(overrides: QuotaDebitParamsOverrides) -> QuotaDebitParams {
    QuotaDebitParams {
        action_kind: overrides.action_kind.unwrap_or(IntentActionKind::Grant),
        units: overrides.units.unwrap_or(250),
        now_unix_seconds: overrides
            .now_unix_seconds
            .unwrap_or(DEFAULT_EXPIRES_AT_UNIX_SECONDS.saturating_sub(60)),
    }
}

/// Optional field overrides for [`build_submission_receipt_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionReceiptViewOverrides {
    /// Optional replacement route identifier.
    pub identifier: Option<SubmissionIdentifier>,
    /// Optional replacement funding mode.
    pub funding_mode: Option<SubmissionFundingMode>,
    /// Optional replacement finality mode.
    pub finality_mode: Option<SubmissionFinalityMode>,
    /// Optional replacement settlement status.
    pub settlement_status: Option<SubmissionSettlementStatus>,
    /// Optional replacement settlement tier.
    pub settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement deduplication key.
    pub deduplication_key: Option<SubmissionDeduplicationKey>,
    /// Optional replacement `64`-byte transaction or operation ID.
    pub tx_or_operation_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement settlement timestamp in Unix milliseconds.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement consumed sponsorship units.
    pub sponsorship_units_consumed: Option<u64>,
}

/// Builds a valid [`SubmissionReceiptView`].
#[must_use]
pub fn build_submission_receipt_view(
    overrides: SubmissionReceiptViewOverrides,
) -> SubmissionReceiptView {
    let funding_mode = overrides
        .funding_mode
        .unwrap_or(SubmissionFundingMode::SelfFunded);
    SubmissionReceiptView {
        identifier: overrides
            .identifier
            .unwrap_or(SubmissionIdentifier::SelfFunded),
        funding_mode,
        finality_mode: overrides
            .finality_mode
            .unwrap_or(SubmissionFinalityMode::Terminal),
        settlement_status: overrides
            .settlement_status
            .unwrap_or(SubmissionSettlementStatus::BroadcastCommitted),
        settlement_tier: overrides
            .settlement_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        deduplication_key: overrides.deduplication_key.unwrap_or_else(|| {
            build_submission_deduplication_key(
                SubmissionDeduplicationKeyConstructorParamsOverrides::default(),
            )
        }),
        tx_or_operation_id: overrides
            .tx_or_operation_id
            .unwrap_or([0x9A_u8; BYTES64_IDENTIFIER_BYTES]),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        sponsorship_units_consumed: overrides.sponsorship_units_consumed.unwrap_or(
            match funding_mode {
                SubmissionFundingMode::SelfFunded => 0,
                SubmissionFundingMode::Sponsored => 1_000,
            },
        ),
    }
}

/// Optional field overrides for [`build_submission_receipt_constructor_params`] and [`build_submission_receipt`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionReceiptConstructorParamsOverrides {
    /// Optional replacement [`SubmissionReceiptFormDescriptor`].
    pub form_descriptor: Option<SubmissionReceiptFormDescriptor>,
    /// Optional replacement [`SubmissionReceiptView`].
    pub view: Option<SubmissionReceiptView>,
}

fn receipt_defaults_for_form(
    form_descriptor: SubmissionReceiptFormDescriptor,
) -> (SubmissionFinalityMode, SubmissionSettlementStatus) {
    match form_descriptor {
        SubmissionReceiptFormDescriptor::ProvisionalReservation => (
            SubmissionFinalityMode::Compensable,
            SubmissionSettlementStatus::ProvisionalReserved,
        ),
        SubmissionReceiptFormDescriptor::OnChainCommit => (
            SubmissionFinalityMode::Terminal,
            SubmissionSettlementStatus::BroadcastCommitted,
        ),
        SubmissionReceiptFormDescriptor::ConfirmedSettlement => (
            SubmissionFinalityMode::Resumable,
            SubmissionSettlementStatus::ConfirmedAtTier,
        ),
    }
}

/// Builds valid [`SubmissionReceiptConstructorParams`], aligning unspecified `view` to `form_descriptor`.
#[must_use]
pub fn build_submission_receipt_constructor_params(
    overrides: SubmissionReceiptConstructorParamsOverrides,
) -> SubmissionReceiptConstructorParams {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or(SubmissionReceiptFormDescriptor::OnChainCommit);
    let view = overrides.view.unwrap_or_else(|| {
        let (finality_mode, settlement_status) = receipt_defaults_for_form(form_descriptor);
        build_submission_receipt_view(SubmissionReceiptViewOverrides {
            finality_mode: Some(finality_mode),
            settlement_status: Some(settlement_status),
            ..Default::default()
        })
    });
    SubmissionReceiptConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a valid real [`SubmissionReceipt`] via [`SubmissionReceipt::try_new`].
#[must_use]
pub fn build_submission_receipt(
    overrides: SubmissionReceiptConstructorParamsOverrides,
) -> SubmissionReceipt {
    SubmissionReceipt::try_new(build_submission_receipt_constructor_params(overrides))
        .expect("built SubmissionReceiptConstructorParams satisfy all invariants")
}

/// Optional field overrides for [`build_submission_receipt_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionReceiptReceiptParamsOverrides {
    /// Optional replacement accepted [`SubmissionReceiptFormDescriptor`].
    pub accepted_form: Option<SubmissionReceiptFormDescriptor>,
}

/// Builds valid [`SubmissionReceiptReceiptParams`].
#[must_use]
pub fn build_submission_receipt_receipt_params(
    overrides: SubmissionReceiptReceiptParamsOverrides,
) -> SubmissionReceiptReceiptParams {
    SubmissionReceiptReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(SubmissionReceiptFormDescriptor::OnChainCommit),
    }
}

/// Optional field overrides for [`build_receipt_output_slot_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReceiptOutputSlotParamsOverrides {
    /// Optional replacement slot index (`0` by default).
    pub slot_index: Option<u16>,
}

/// Builds valid [`ReceiptOutputSlotParams`].
#[must_use]
pub fn build_receipt_output_slot_params(
    overrides: ReceiptOutputSlotParamsOverrides,
) -> ReceiptOutputSlotParams {
    ReceiptOutputSlotParams {
        slot_index: overrides.slot_index.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_submission_outcome_record_constructor_params`] and [`build_submission_outcome_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionOutcomeRecordConstructorParamsOverrides {
    /// Optional replacement additive record version.
    pub record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement route identifier.
    pub identifier: Option<SubmissionIdentifier>,
    /// Optional replacement deduplication key.
    pub deduplication_key: Option<SubmissionDeduplicationKey>,
    /// Optional replacement outcome payload.
    pub payload: Option<SubmissionOutcomePayload>,
}

/// Builds valid [`SubmissionOutcomeRecordConstructorParams`].
#[must_use]
pub fn build_submission_outcome_record_constructor_params(
    overrides: SubmissionOutcomeRecordConstructorParamsOverrides,
) -> SubmissionOutcomeRecordConstructorParams {
    let identifier = overrides
        .identifier
        .unwrap_or(SubmissionIdentifier::SelfFunded);
    let deduplication_key = overrides.deduplication_key.unwrap_or_else(|| {
        build_submission_deduplication_key(
            SubmissionDeduplicationKeyConstructorParamsOverrides::default(),
        )
    });
    let payload = overrides.payload.unwrap_or_else(|| {
        let receipt = build_submission_receipt(SubmissionReceiptConstructorParamsOverrides {
            view: Some(build_submission_receipt_view(
                SubmissionReceiptViewOverrides {
                    identifier: Some(identifier),
                    deduplication_key: Some(deduplication_key.clone()),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        SubmissionOutcomePayload::SettledReceipt(receipt)
    });
    SubmissionOutcomeRecordConstructorParams {
        record_version: overrides
            .record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        identifier,
        deduplication_key,
        payload,
    }
}

/// Builds a valid real [`SubmissionOutcomeRecord`] via [`SubmissionOutcomeRecord::try_new`].
#[must_use]
pub fn build_submission_outcome_record(
    overrides: SubmissionOutcomeRecordConstructorParamsOverrides,
) -> SubmissionOutcomeRecord {
    SubmissionOutcomeRecord::try_new(build_submission_outcome_record_constructor_params(
        overrides,
    ))
    .expect("built SubmissionOutcomeRecordConstructorParams satisfy all invariants")
}

/// Optional field overrides for [`build_submission_outcome_from_envelope_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionOutcomeFromEnvelopeParamsOverrides {
    /// Optional replacement route identifier.
    pub identifier: Option<SubmissionIdentifier>,
    /// Optional replacement deduplication key.
    pub deduplication_key: Option<SubmissionDeduplicationKey>,
    /// Optional replacement receipt form descriptor.
    pub receipt_form: Option<SubmissionReceiptFormDescriptor>,
    /// Optional replacement durable settlement outcome envelope.
    pub envelope: Option<SettlementOutcomeEnvelope>,
}

/// Builds valid [`SubmissionOutcomeFromEnvelopeParams`] carrying a single `PublicMultiUse` receipt slot by default.
#[must_use]
pub fn build_submission_outcome_from_envelope_params(
    overrides: SubmissionOutcomeFromEnvelopeParamsOverrides,
) -> SubmissionOutcomeFromEnvelopeParams {
    let identifier = overrides
        .identifier
        .unwrap_or(SubmissionIdentifier::SelfFunded);
    let deduplication_key = overrides.deduplication_key.unwrap_or_else(|| {
        build_submission_deduplication_key(
            SubmissionDeduplicationKeyConstructorParamsOverrides::default(),
        )
    });
    let receipt_form = overrides
        .receipt_form
        .unwrap_or(SubmissionReceiptFormDescriptor::OnChainCommit);
    let envelope = overrides.envelope.unwrap_or_else(|| {
        let (finality_mode, settlement_status) = receipt_defaults_for_form(receipt_form);
        let receipt = build_submission_receipt(SubmissionReceiptConstructorParamsOverrides {
            form_descriptor: Some(receipt_form),
            view: Some(build_submission_receipt_view(
                SubmissionReceiptViewOverrides {
                    identifier: Some(identifier),
                    finality_mode: Some(finality_mode),
                    settlement_status: Some(settlement_status),
                    deduplication_key: Some(deduplication_key.clone()),
                    ..Default::default()
                },
            )),
        });
        let slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
            slot_index: Some(0),
            custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
            encoded_bytes: Some(receipt.encoding),
        });
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            payload: Some(SettlementOutcomePayload::OutputProducts { slots: vec![slot] }),
            ..Default::default()
        })
    });
    SubmissionOutcomeFromEnvelopeParams {
        identifier,
        deduplication_key,
        receipt_form,
        envelope,
    }
}
