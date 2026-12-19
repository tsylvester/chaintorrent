//! Deterministic multi-sample `proptest` strategies for entitlement, payment-lock, transition, grant-request, account, `< 4 KiB` proof-packet, archive-envelope, and resource/observation views.

#![allow(clippy::expect_used)]

use proptest::prelude::{Just, Strategy, any};

use super::interface::{ChainIdentifier, MAX_ANCESTRY_MMR_PEAK_BYTES, MAX_CT_PROOF_PACKET_BYTES};
use super::interface_error::{
    AccountDeviceSignerEntryStrategy, ArchiveEnvelopeLookupKeyStrategy, BaseFeeEstimateStrategy,
    ChainAccountStateViewStrategy, ChainPqVectorResourceEstimateStrategy,
    ChainReadObservationContextStrategy, ChainReceiptEventProofPacketStrategy,
    ChainResourceEstimateStrategy, CtJmtStateProofPacketStrategy,
    EntitlementIntervalStateViewStrategy, EntitlementTransitionRecordViewStrategy,
    GrantRequestBatchPageViewStrategy, GrantRequestRecordViewStrategy,
    PaymentLockStateViewStrategy, RecoveredArchiveEnvelopeStrategy,
    RegisteredEnvelopeKeyRecordViewStrategy, SponsorshipAllowanceEvaluationStrategy,
    VerifiedChainProofBundleStrategy,
};
use super::mock::build_principal_for_chain;
use super::mock_accounts::{
    AccountDeviceSignerEntryOverrides, ChainAccountStateViewOverrides,
    RegisteredEnvelopeKeyRecordViewOverrides, build_account_device_signer_entry,
    build_chain_account_state_view, build_registered_envelope_key_record_view,
};
use super::mock_entitlements_and_grants::{
    EntitlementIntervalStateViewOverrides, EntitlementTransitionRecordViewOverrides,
    GrantRequestBatchPageViewOverrides, GrantRequestRecordViewOverrides,
    PaymentLockStateViewOverrides, build_entitlement_interval_state_view,
    build_entitlement_transition_record_view, build_grant_request_batch_page_view,
    build_grant_request_record_view, build_payment_lock_state_view,
};
use super::mock_proofs_and_archive::{
    ArchiveEnvelopeLookupKeyOverrides, ChainReceiptEventProofPacketOverrides,
    CtJmtStateProofPacketOverrides, RecoveredArchiveEnvelopeOverrides,
    VerifiedChainProofBundleOverrides, build_archive_envelope_lookup_key,
    build_chain_receipt_event_proof_packet, build_ct_jmt_state_proof_packet,
    build_recovered_archive_envelope, build_verified_chain_proof_bundle,
};
use super::mock_proptest::{
    arb_chain_identifier, arb_entitlement_transition_kind, arb_grant_request_status,
    arb_payment_lock_status, arb_settlement_reference, arb_settlement_reference_for_chain,
};
use super::mock_resources_and_observation::{
    BaseFeeEstimateOverrides, ChainPqVectorResourceEstimateOverrides,
    ChainReadObservationContextOverrides, ChainResourceEstimateOverrides,
    SponsorshipAllowanceEvaluationOverrides, build_base_fee_estimate,
    build_chain_pq_vector_resource_estimate, build_chain_read_observation_context,
    build_chain_resource_estimate, build_sponsorship_allowance_evaluation,
};

/// Emits validated [`super::EntitlementIntervalStateView`] instances across all four transition kinds and both chains.
pub fn arb_entitlement_interval_state_view() -> EntitlementIntervalStateViewStrategy {
    (
        arb_settlement_reference(),
        arb_entitlement_transition_kind(),
    )
        .prop_map(|(reference, kind)| {
            build_entitlement_interval_state_view(EntitlementIntervalStateViewOverrides {
                settlement_reference: Some(reference),
                last_transition_kind: Some(kind),
                ..EntitlementIntervalStateViewOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::PaymentLockStateView`] instances across all four `PaymentLockStatus` variants.
pub fn arb_payment_lock_state_view() -> PaymentLockStateViewStrategy {
    (arb_settlement_reference(), arb_payment_lock_status())
        .prop_map(|(reference, status)| {
            build_payment_lock_state_view(PaymentLockStateViewOverrides {
                settlement_reference: Some(reference),
                lock_status: Some(status),
                ..PaymentLockStateViewOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::EntitlementTransitionRecordView`] instances across all four transition kinds and both chains.
pub fn arb_entitlement_transition_record_view() -> EntitlementTransitionRecordViewStrategy {
    (
        arb_settlement_reference(),
        arb_entitlement_transition_kind(),
    )
        .prop_map(|(reference, kind)| {
            build_entitlement_transition_record_view(EntitlementTransitionRecordViewOverrides {
                settlement_reference: Some(reference),
                transition_kind: Some(kind),
                ..EntitlementTransitionRecordViewOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated zero-authority [`super::GrantRequestRecordView`] instances across all statuses and both chains.
pub fn arb_grant_request_record_view() -> GrantRequestRecordViewStrategy {
    (arb_chain_identifier(), arb_grant_request_status())
        .prop_map(|(chain, status)| {
            build_grant_request_record_view(GrantRequestRecordViewOverrides {
                requester_principal: Some(build_principal_for_chain(chain, 0x57)),
                status: Some(status),
                ..GrantRequestRecordViewOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::GrantRequestBatchPageView`] instances across `0..=2` page items and both chains.
pub fn arb_grant_request_batch_page_view() -> GrantRequestBatchPageViewStrategy {
    (arb_settlement_reference(), any::<bool>())
        .prop_map(|(reference, empty_page)| {
            if empty_page {
                build_grant_request_batch_page_view(GrantRequestBatchPageViewOverrides {
                    settlement_reference: Some(reference),
                    page_offset: Some(0),
                    total_matching_requests: Some(0),
                    next_page_offset: Some(None),
                    requests: Some(Vec::new()),
                    ..GrantRequestBatchPageViewOverrides::default()
                })
            } else {
                build_grant_request_batch_page_view(GrantRequestBatchPageViewOverrides {
                    settlement_reference: Some(reference),
                    ..GrantRequestBatchPageViewOverrides::default()
                })
            }
        })
        .boxed()
}

/// Emits validated [`super::AccountDeviceSignerEntry`] instances across `Base` and `ChainPq`.
pub fn arb_account_device_signer_entry() -> AccountDeviceSignerEntryStrategy {
    (arb_chain_identifier(), any::<bool>())
        .prop_map(|(chain, control)| {
            build_account_device_signer_entry(AccountDeviceSignerEntryOverrides {
                chain_identifier: Some(chain),
                has_control_branch_permission: Some(control),
                ..AccountDeviceSignerEntryOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::RegisteredEnvelopeKeyRecordView`] instances across `Base` and `ChainPq`.
pub fn arb_registered_envelope_key_record_view() -> RegisteredEnvelopeKeyRecordViewStrategy {
    arb_chain_identifier()
        .prop_map(|chain| {
            build_registered_envelope_key_record_view(RegisteredEnvelopeKeyRecordViewOverrides {
                account_principal: Some(build_principal_for_chain(chain, 0x6A)),
                ..RegisteredEnvelopeKeyRecordViewOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::ChainAccountStateView`] instances across `Base` and `ChainPq`.
pub fn arb_chain_account_state_view() -> ChainAccountStateViewStrategy {
    arb_settlement_reference()
        .prop_map(|reference| {
            build_chain_account_state_view(ChainAccountStateViewOverrides {
                settlement_reference: Some(reference),
                ..ChainAccountStateViewOverrides::default()
            })
        })
        .boxed()
}

/// Emits `< 4 KiB` (`1..=4_095` B combined) [`super::CtJmtStateProofPacket`] instances across boundary extremes and interior sizes.
pub fn arb_ct_jmt_state_proof_packet() -> CtJmtStateProofPacketStrategy {
    let mmr_lens = proptest::prop_oneof![
        Just(0_usize),
        Just(MAX_ANCESTRY_MMR_PEAK_BYTES),
        1_usize..512_usize
    ];
    let total_lens = proptest::prop_oneof![
        Just(1_usize),
        Just(MAX_CT_PROOF_PACKET_BYTES),
        2_usize..MAX_CT_PROOF_PACKET_BYTES
    ];
    (
        arb_settlement_reference_for_chain(ChainIdentifier::ChainPq),
        any::<bool>(),
        mmr_lens,
        total_lens,
    )
        .prop_map(|(reference, is_inclusion, raw_mmr, total)| {
            let max_mmr = total.saturating_sub(1).min(MAX_ANCESTRY_MMR_PEAK_BYTES);
            let mmr_len = raw_mmr.min(max_mmr);
            let jmt_len = total.saturating_sub(mmr_len).max(1);
            build_ct_jmt_state_proof_packet(CtJmtStateProofPacketOverrides {
                settlement_reference: Some(reference),
                is_inclusion: Some(is_inclusion),
                ancestry_mmr_peak_bytes: Some(vec![0xA5_u8; mmr_len]),
                jmt_proof_bytes: Some(vec![0x5A_u8; jmt_len]),
                ..CtJmtStateProofPacketOverrides::default()
            })
        })
        .boxed()
}

/// Emits `< 4 KiB` (`1..=4_095` B) [`super::ChainReceiptEventProofPacket`] instances across boundary extremes and interior sizes.
pub fn arb_chain_receipt_event_proof_packet() -> ChainReceiptEventProofPacketStrategy {
    let proof_lens = proptest::prop_oneof![
        Just(1_usize),
        Just(MAX_CT_PROOF_PACKET_BYTES),
        2_usize..MAX_CT_PROOF_PACKET_BYTES
    ];
    (
        arb_settlement_reference_for_chain(ChainIdentifier::ChainPq),
        proof_lens,
        1_usize..=4_usize,
    )
        .prop_map(|(reference, proof_len, topic_count)| {
            build_chain_receipt_event_proof_packet(ChainReceiptEventProofPacketOverrides {
                settlement_reference: Some(reference),
                topics_64b: Some(vec![[0x7B_u8; 64]; topic_count]),
                receipt_merkle_proof_bytes: Some(vec![0xC4_u8; proof_len]),
                ..ChainReceiptEventProofPacketOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::VerifiedChainProofBundle`] instances on `Chain_PQ`.
pub fn arb_verified_chain_proof_bundle() -> VerifiedChainProofBundleStrategy {
    arb_settlement_reference_for_chain(ChainIdentifier::ChainPq)
        .prop_map(|reference| {
            build_verified_chain_proof_bundle(VerifiedChainProofBundleOverrides {
                settlement_reference: Some(reference),
                ..VerifiedChainProofBundleOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::ArchiveEnvelopeLookupKey`] instances across `Base` and `ChainPq`.
pub fn arb_archive_envelope_lookup_key() -> ArchiveEnvelopeLookupKeyStrategy {
    arb_chain_identifier()
        .prop_map(|chain| {
            build_archive_envelope_lookup_key(ArchiveEnvelopeLookupKeyOverrides {
                chain_identifier: Some(chain),
                ..ArchiveEnvelopeLookupKeyOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::RecoveredArchiveEnvelope`] instances across `Base` and `ChainPq`.
pub fn arb_recovered_archive_envelope() -> RecoveredArchiveEnvelopeStrategy {
    arb_settlement_reference()
        .prop_map(|reference| {
            build_recovered_archive_envelope(RecoveredArchiveEnvelopeOverrides {
                settlement_reference: Some(reference),
                ..RecoveredArchiveEnvelopeOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::BaseFeeEstimate`] instances across boundary extremes (`1` gas) and interior values.
pub fn arb_base_fee_estimate() -> BaseFeeEstimateStrategy {
    let gas = proptest::prop_oneof![Just(1_u64), Just(30_000_000_u64), 21_000_u64..1_000_000_u64];
    (
        gas,
        1_u128..100_000_000_000_u128,
        0_u128..1_000_000_000_u128,
    )
        .prop_map(|(exec_gas_limit, max_fee, l1_fee)| {
            build_base_fee_estimate(BaseFeeEstimateOverrides {
                exec_gas_limit: Some(exec_gas_limit),
                max_fee_per_gas_wei: Some(max_fee),
                max_priority_fee_per_gas_wei: Some(max_fee.checked_div(2).unwrap_or(0)),
                l1_data_fee_ceiling_wei: Some(l1_fee),
                total_fee_ceiling_wei: None,
            })
        })
        .boxed()
}

/// Emits validated [`super::ChainPqVectorResourceEstimate`] instances across zero/nonzero witness, archive, and state-slot vectors.
pub fn arb_chain_pq_vector_resource_estimate() -> ChainPqVectorResourceEstimateStrategy {
    (
        1_u64..2_000_000_u64,
        0_u64..131_072_u64,
        0_u64..262_144_u64,
        0_u32..16_u32,
    )
        .prop_map(|(exec_gas, witness, archive, slots)| {
            build_chain_pq_vector_resource_estimate(ChainPqVectorResourceEstimateOverrides {
                exec_gas: Some(exec_gas),
                transient_witness_bytes: Some(witness),
                archive_bytes: Some(archive),
                state_slot_count: Some(slots),
                ..ChainPqVectorResourceEstimateOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::SponsorshipAllowanceEvaluation`] instances across admitted and exhausted quota states.
pub fn arb_sponsorship_allowance_evaluation() -> SponsorshipAllowanceEvaluationStrategy {
    (arb_chain_identifier(), 1_u128..20_000_u128)
        .prop_map(|(chain, req_cost)| {
            build_sponsorship_allowance_evaluation(SponsorshipAllowanceEvaluationOverrides {
                acting_principal: Some(build_principal_for_chain(chain, 0x97)),
                requested_cost_units: Some(req_cost),
                window_global_spent_before: Some(95_000),
                window_global_budget_limit: Some(100_000),
                ..SponsorshipAllowanceEvaluationOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::ChainResourceEstimate`] instances across `Base` and `ChainPq`.
pub fn arb_chain_resource_estimate() -> ChainResourceEstimateStrategy {
    arb_settlement_reference()
        .prop_map(|reference| {
            build_chain_resource_estimate(ChainResourceEstimateOverrides {
                settlement_reference: Some(reference),
                ..ChainResourceEstimateOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::ChainReadObservationContext`] instances across monotonic millisecond timestamps.
pub fn arb_chain_read_observation_context() -> ChainReadObservationContextStrategy {
    (arb_settlement_reference(), 0_u64..60_000_u64)
        .prop_map(|(reference, delta_ms)| {
            let obs_ms = reference
                .block_timestamp_unix_seconds()
                .saturating_mul(1_000)
                .saturating_add(delta_ms);
            build_chain_read_observation_context(ChainReadObservationContextOverrides {
                settlement_reference: Some(reference),
                observed_at_unix_millis: Some(obs_ms),
                ..ChainReadObservationContextOverrides::default()
            })
        })
        .boxed()
}
