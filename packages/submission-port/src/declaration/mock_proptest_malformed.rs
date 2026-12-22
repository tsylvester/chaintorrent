//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use protocol_products::intent_and_voucher_forms::IntentActionKind;

use super::interface::{
    MalformedSubmissionBytesStrategy, QuotaAllowance, QuotaAllowanceFormDescriptor,
    QuotaAllowanceStrategy, SponsorshipEnvelope, SponsorshipEnvelopeFormDescriptor,
    SponsorshipEnvelopeStrategy, SubmissionReceipt, SubmissionReceiptFormDescriptor,
    SubmissionReceiptStrategy, SubmissionSettlementStatus,
};
use super::mock::{
    QuotaAllowanceConstructorParamsOverrides, SponsorshipEnvelopeConstructorParamsOverrides,
    SubmissionOutcomeRecordConstructorParamsOverrides, SubmissionReceiptConstructorParamsOverrides,
    build_quota_allowance, build_sponsorship_envelope, build_submission_outcome_record,
    build_submission_receipt,
};

fn wire_corruption_strategy(seed_bytes: Vec<u8>) -> BoxedStrategy<Vec<u8>> {
    let for_bad_ver = seed_bytes.clone();
    let for_trunc = seed_bytes.clone();
    let for_trail = seed_bytes.clone();
    let bad_version = prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map(move |bad_ver| {
        let mut out = for_bad_ver.clone();
        if let Some(first) = out.first_mut() {
            *first = bad_ver;
        }
        out
    });
    let max_trunc = for_trunc.len().saturating_sub(1);
    let truncated = (0_usize..=max_trunc).prop_map(move |cut| for_trunc[..cut].to_vec());
    let trailing = proptest::collection::vec(any::<u8>(), 1..=8).prop_map(move |extra| {
        let mut out = for_trail.clone();
        out.extend_from_slice(&extra);
        out
    });
    prop_oneof![Just(Vec::new()), bad_version, truncated, trailing].boxed()
}

/// Shrinking malformed-encoding `proptest` generator producing invalid [`SponsorshipEnvelope`] instances.
pub fn arb_malformed_sponsorship_envelope() -> SponsorshipEnvelopeStrategy {
    let base_valid = build_sponsorship_envelope(SponsorshipEnvelopeConstructorParamsOverrides {
        form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
        view: None,
    });
    let pq_valid = build_sponsorship_envelope(SponsorshipEnvelopeConstructorParamsOverrides {
        form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87),
        view: None,
    });

    let mut mismatched_ns_base = base_valid.encoding.clone();
    // Byte 2 is chain_id.namespace().wire_code(): flip 1 (Eip155) -> 2 (ChainPq)
    if let Some(ns_byte) = mismatched_ns_base.get_mut(2) {
        *ns_byte = 2_u8;
    }

    let mut wrong_form_in_pq = pq_valid.encoding.clone();
    // Byte 1 is form_descriptor wire code: flip 2 -> 1
    if let Some(form_byte) = wrong_form_in_pq.get_mut(1) {
        *form_byte = 1_u8;
    }

    let mut zero_digest_base = base_valid.encoding.clone();
    // Base unsigned_intent_digest occupies bytes 61..125 (1+1+1+8+21+21+8 = 61)
    if let Some(slice) = zero_digest_base.get_mut(61..125) {
        slice.fill(0_u8);
    }

    let base_wire =
        wire_corruption_strategy(base_valid.encoding).prop_map(|encoding| SponsorshipEnvelope {
            form_descriptor: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            encoding,
        });
    let pq_wire =
        wire_corruption_strategy(pq_valid.encoding).prop_map(|encoding| SponsorshipEnvelope {
            form_descriptor: SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
            encoding,
        });

    prop_oneof![
        base_wire,
        pq_wire,
        Just(SponsorshipEnvelope {
            form_descriptor: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            encoding: mismatched_ns_base,
        }),
        Just(SponsorshipEnvelope {
            form_descriptor: SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
            encoding: wrong_form_in_pq,
        }),
        Just(SponsorshipEnvelope {
            form_descriptor: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            encoding: zero_digest_base,
        }),
    ]
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator producing invalid [`QuotaAllowance`] instances.
pub fn arb_malformed_quota_allowance() -> QuotaAllowanceStrategy {
    let periodic_only = build_quota_allowance(QuotaAllowanceConstructorParamsOverrides {
        form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
        view: None,
    });
    let allowed_only = build_quota_allowance(QuotaAllowanceConstructorParamsOverrides {
        form_descriptor: Some(QuotaAllowanceFormDescriptor::AllowedActions),
        view: None,
    });
    let periodic_actions = build_quota_allowance(QuotaAllowanceConstructorParamsOverrides {
        form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicAllowedActions),
        view: None,
    });

    // Corrupt PeriodicWindow flag byte (index 165 on PQ) to 0_u8 so required window is missing
    let mut missing_periodic_window = periodic_only.encoding.clone();
    if let Some(flag) = missing_periodic_window.get_mut(165) {
        *flag = 0_u8;
    }

    // Zero out period_duration_seconds (bytes 166..174 on PQ) so periodic-window bounds fail
    let mut zero_period_duration = periodic_only.encoding.clone();
    if let Some(duration) = zero_period_duration.get_mut(166..174) {
        duration.fill(0_u8);
    }

    // Corrupt PeriodicWindow trailing action count (0_u8 -> 1_u8) with an unexpected action byte
    let mut unexpected_actions_on_periodic = periodic_only.encoding.clone();
    if let Some(count_byte) = unexpected_actions_on_periodic.last_mut() {
        *count_byte = 1_u8;
    }
    unexpected_actions_on_periodic.push(IntentActionKind::Grant.wire_code());

    // Corrupt boolean window flag byte (index 165 on PQ) to invalid byte 2_u8
    let mut bad_bool_flag = periodic_actions.encoding.clone();
    if let Some(flag) = bad_bool_flag.get_mut(165) {
        *flag = 2_u8;
    }

    // Corrupt allowed actions to carry IntentActionKind::Lock (wire code 11_u8)
    let mut lock_action = allowed_only.encoding.clone();
    let lock_len = lock_action.len();
    if lock_len >= 2 {
        lock_action[lock_len - 1] = IntentActionKind::Lock.wire_code();
    }

    // Corrupt allowed actions to non-ascending order [9, 7]
    let mut unsorted_actions = allowed_only.encoding.clone();
    let unsorted_len = unsorted_actions.len();
    if unsorted_len >= 2 {
        unsorted_actions[unsorted_len - 2] = IntentActionKind::Grant.wire_code();
        unsorted_actions[unsorted_len - 1] = IntentActionKind::RequestGrants.wire_code();
    }

    let periodic_wire =
        wire_corruption_strategy(periodic_only.encoding).prop_map(|encoding| QuotaAllowance {
            form_descriptor: QuotaAllowanceFormDescriptor::PeriodicWindow,
            encoding,
        });
    let allowed_wire =
        wire_corruption_strategy(allowed_only.encoding).prop_map(|encoding| QuotaAllowance {
            form_descriptor: QuotaAllowanceFormDescriptor::AllowedActions,
            encoding,
        });
    let periodic_actions_wire =
        wire_corruption_strategy(periodic_actions.encoding).prop_map(|encoding| QuotaAllowance {
            form_descriptor: QuotaAllowanceFormDescriptor::PeriodicAllowedActions,
            encoding,
        });

    let periodic_window_malformed = prop_oneof![
        periodic_wire,
        Just(QuotaAllowance {
            form_descriptor: QuotaAllowanceFormDescriptor::PeriodicWindow,
            encoding: missing_periodic_window,
        }),
        Just(QuotaAllowance {
            form_descriptor: QuotaAllowanceFormDescriptor::PeriodicWindow,
            encoding: zero_period_duration,
        }),
        Just(QuotaAllowance {
            form_descriptor: QuotaAllowanceFormDescriptor::PeriodicWindow,
            encoding: unexpected_actions_on_periodic,
        }),
    ];
    let allowed_actions_malformed = prop_oneof![
        allowed_wire,
        Just(QuotaAllowance {
            form_descriptor: QuotaAllowanceFormDescriptor::AllowedActions,
            encoding: lock_action,
        }),
        Just(QuotaAllowance {
            form_descriptor: QuotaAllowanceFormDescriptor::AllowedActions,
            encoding: unsorted_actions,
        }),
    ];
    let periodic_allowed_malformed = prop_oneof![
        periodic_actions_wire,
        Just(QuotaAllowance {
            form_descriptor: QuotaAllowanceFormDescriptor::PeriodicAllowedActions,
            encoding: bad_bool_flag,
        }),
    ];

    prop_oneof![
        periodic_window_malformed,
        allowed_actions_malformed,
        periodic_allowed_malformed,
    ]
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator producing invalid [`SubmissionReceipt`] instances.
pub fn arb_malformed_submission_receipt() -> SubmissionReceiptStrategy {
    let provisional = build_submission_receipt(SubmissionReceiptConstructorParamsOverrides {
        form_descriptor: Some(SubmissionReceiptFormDescriptor::ProvisionalReservation),
        view: None,
    });
    let on_chain = build_submission_receipt(SubmissionReceiptConstructorParamsOverrides {
        form_descriptor: Some(SubmissionReceiptFormDescriptor::OnChainCommit),
        view: None,
    });
    let confirmed = build_submission_receipt(SubmissionReceiptConstructorParamsOverrides {
        form_descriptor: Some(SubmissionReceiptFormDescriptor::ConfirmedSettlement),
        view: None,
    });

    // Zero out tx_or_operation_id (bytes 139..203 on Base receipt: 7 header + 132 dedup = 139)
    let mut provisional_zero_tx_id = provisional.encoding.clone();
    if let Some(slice) = provisional_zero_tx_id.get_mut(139..203) {
        slice.fill(0_u8);
    }

    // Set settlement_status (byte 5) to BroadcastCommitted, disallowed for ProvisionalReservation
    let mut provisional_bad_status = provisional.encoding.clone();
    if let Some(status_byte) = provisional_bad_status.get_mut(5) {
        *status_byte = SubmissionSettlementStatus::BroadcastCommitted.wire_code();
    }

    let mut zero_tx_id = on_chain.encoding.clone();
    if let Some(slice) = zero_tx_id.get_mut(139..203) {
        slice.fill(0_u8);
    }

    // Set settlement_status (byte 5) to ObservedRefusal (6_u8)
    let mut observed_refusal_status = on_chain.encoding.clone();
    if let Some(status_byte) = observed_refusal_status.get_mut(5) {
        *status_byte = SubmissionSettlementStatus::ObservedRefusal.wire_code();
    }

    let mut confirmed_zero_tx_id = confirmed.encoding.clone();
    if let Some(slice) = confirmed_zero_tx_id.get_mut(139..203) {
        slice.fill(0_u8);
    }

    // Set settlement_status (byte 5) to BroadcastCommitted, disallowed for ConfirmedSettlement
    let mut confirmed_bad_status = confirmed.encoding.clone();
    if let Some(status_byte) = confirmed_bad_status.get_mut(5) {
        *status_byte = SubmissionSettlementStatus::BroadcastCommitted.wire_code();
    }

    let provisional_wire =
        wire_corruption_strategy(provisional.encoding).prop_map(|encoding| SubmissionReceipt {
            form_descriptor: SubmissionReceiptFormDescriptor::ProvisionalReservation,
            encoding,
        });
    let on_chain_wire =
        wire_corruption_strategy(on_chain.encoding).prop_map(|encoding| SubmissionReceipt {
            form_descriptor: SubmissionReceiptFormDescriptor::OnChainCommit,
            encoding,
        });
    let confirmed_wire =
        wire_corruption_strategy(confirmed.encoding).prop_map(|encoding| SubmissionReceipt {
            form_descriptor: SubmissionReceiptFormDescriptor::ConfirmedSettlement,
            encoding,
        });

    let provisional_malformed = prop_oneof![
        provisional_wire,
        Just(SubmissionReceipt {
            form_descriptor: SubmissionReceiptFormDescriptor::ProvisionalReservation,
            encoding: provisional_zero_tx_id,
        }),
        Just(SubmissionReceipt {
            form_descriptor: SubmissionReceiptFormDescriptor::ProvisionalReservation,
            encoding: provisional_bad_status,
        }),
    ];
    let on_chain_malformed = prop_oneof![
        on_chain_wire,
        Just(SubmissionReceipt {
            form_descriptor: SubmissionReceiptFormDescriptor::OnChainCommit,
            encoding: zero_tx_id,
        }),
        Just(SubmissionReceipt {
            form_descriptor: SubmissionReceiptFormDescriptor::OnChainCommit,
            encoding: observed_refusal_status,
        }),
    ];
    let confirmed_malformed = prop_oneof![
        confirmed_wire,
        Just(SubmissionReceipt {
            form_descriptor: SubmissionReceiptFormDescriptor::ConfirmedSettlement,
            encoding: confirmed_zero_tx_id,
        }),
        Just(SubmissionReceipt {
            form_descriptor: SubmissionReceiptFormDescriptor::ConfirmedSettlement,
            encoding: confirmed_bad_status,
        }),
    ];

    prop_oneof![
        provisional_malformed,
        on_chain_malformed,
        confirmed_malformed,
    ]
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator producing invalid [`super::SubmissionOutcomeRecord`] canonical byte frames.
pub fn arb_malformed_submission_outcome_record() -> MalformedSubmissionBytesStrategy {
    let valid_record = build_submission_outcome_record(
        SubmissionOutcomeRecordConstructorParamsOverrides::default(),
    );
    let seed_bytes = valid_record
        .encode_canonical()
        .expect("default SubmissionOutcomeRecord encodes canonically");

    let mut bad_arm = seed_bytes.clone();
    if let Some(arm_byte) = bad_arm.get_mut(1) {
        *arm_byte = 9_u8;
    }

    let mut bad_identifier = seed_bytes.clone();
    if let Some(id_byte) = bad_identifier.get_mut(2) {
        *id_byte = 0_u8;
    }

    prop_oneof![
        wire_corruption_strategy(seed_bytes),
        Just(bad_arm),
        Just(bad_identifier),
    ]
    .boxed()
}
