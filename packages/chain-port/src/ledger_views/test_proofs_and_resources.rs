//! Unit tests for `< 4 KiB` `Chain_PQ` state/event proof packets, proof bundles, and archive `E_n` lookup keys and recovered envelopes (`LC-05`, `LC-06`, `LC-11`, `BS29`).

use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeIdentifier};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};

use super::mock::build_principal_for_chain;
use super::{
    ArchiveEnvelopeLookupKey, ArchiveEnvelopeLookupKeyConstructorParamsOverrides,
    ArchiveEnvelopeLookupKeyOverrides, ArchiveEnvelopeSourceKind, AttemptContextOverrides,
    CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES, ChainIdentifier, ChainLedgerViewError,
    ChainReceiptEventProofPacket, ChainReceiptEventProofPacketConstructorParamsOverrides,
    CtJmtStateProofPacket, CtJmtStateProofPacketConstructorParamsOverrides,
    CtJmtStateProofPacketOverrides, EntitlementIntervalStateViewOverrides,
    EntitlementTransitionRecordViewOverrides, MAX_AUTHORIZATION_BATCH_PAGE_ITEMS,
    PaymentLockStateViewOverrides, RecoveredArchiveEnvelope,
    RecoveredArchiveEnvelopeConstructorParamsOverrides, SettlementReferenceOverrides,
    ValidatedArchiveEntitlementTarget, ValidatedArchiveEnvelopeLookupKeyParamsOverrides,
    VerifiedChainProofBundle, VerifiedChainProofBundleConstructorParamsOverrides,
    build_archive_envelope_lookup_key, build_archive_envelope_lookup_key_constructor_params,
    build_attempt_context, build_chain_receipt_event_proof_packet_constructor_params,
    build_ct_jmt_state_proof_packet, build_ct_jmt_state_proof_packet_constructor_params,
    build_entitlement_interval_state_view, build_entitlement_transition_record_view,
    build_payment_lock_state_view, build_recovered_archive_envelope_constructor_params,
    build_settlement_reference, build_validated_archive_envelope_lookup_key_params,
    build_verified_chain_proof_bundle_constructor_params,
};

/// Covers: LC-06, BRANCH-PROOF-PACKET-REFUSE-NON-PQ-EMPTY-OR-FOUR-KIB-OVERFLOW, BRANCH-PROOF-PACKET-AND-BUNDLE-VALID
/// Contract: CtJmtStateProofPacket::try_new, ChainReceiptEventProofPacket::try_new, and VerifiedChainProofBundle::try_new restrict proofs to Chain_PQ 64-byte targets, enforce strict < 4,096 B (< 4 KiB) checked proof byte bounds, verify inclusion leaf and primary topic invariants, and enforce single-reference bundle coherence.
/// Arrange: valid 4,095-byte Chain_PQ state and event proof packets and bundle alongside Base reference, 4,096-byte combined MMR+JMT packet, inclusion packet with None leaf, zero primary event topic, empty bundle, and mismatched bundle reference.
/// Act: invoke try_new across CtJmtStateProofPacket, ChainReceiptEventProofPacket, and VerifiedChainProofBundle.
/// Assert: 4,095-byte packets and aligned bundle succeed while Base, >= 4,096 B, inclusion-mismatch, zero-topic, empty, and mixed-reference cases fail with exact ChainLedgerViewError variants.
#[test]
fn proof_packets_and_bundle_enforce_chain_pq_and_strict_four_kib_ceiling() {
    // Arrange
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..SettlementReferenceOverrides::default()
    });
    let other_pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        block_height: Some(8_888),
        ..SettlementReferenceOverrides::default()
    });
    let base_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..SettlementReferenceOverrides::default()
    });
    let valid_state_4095 = build_ct_jmt_state_proof_packet_constructor_params(
        CtJmtStateProofPacketConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            ancestry_mmr_peak_bytes: Some(vec![0xA1_u8; 2_048]),
            jmt_proof_bytes: Some(vec![0xB2_u8; 2_047]),
            ..CtJmtStateProofPacketConstructorParamsOverrides::default()
        },
    );
    let base_state = build_ct_jmt_state_proof_packet_constructor_params(
        CtJmtStateProofPacketConstructorParamsOverrides {
            settlement_reference: Some(base_ref),
            ..CtJmtStateProofPacketConstructorParamsOverrides::default()
        },
    );
    let state_4096 = build_ct_jmt_state_proof_packet_constructor_params(
        CtJmtStateProofPacketConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            ancestry_mmr_peak_bytes: Some(vec![0xA1_u8; 2_048]),
            jmt_proof_bytes: Some(vec![0xB2_u8; 2_048]),
            ..CtJmtStateProofPacketConstructorParamsOverrides::default()
        },
    );
    let inclusion_missing_leaf = build_ct_jmt_state_proof_packet_constructor_params(
        CtJmtStateProofPacketConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            is_inclusion: Some(true),
            proved_leaf_value_64b: Some(None),
            ..CtJmtStateProofPacketConstructorParamsOverrides::default()
        },
    );
    let valid_event_4095 = build_chain_receipt_event_proof_packet_constructor_params(
        ChainReceiptEventProofPacketConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            receipt_merkle_proof_bytes: Some(vec![0xC3_u8; 4_095]),
            ..ChainReceiptEventProofPacketConstructorParamsOverrides::default()
        },
    );
    let zero_topic_event = build_chain_receipt_event_proof_packet_constructor_params(
        ChainReceiptEventProofPacketConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            topics_64b: Some(vec![[0_u8; BYTES64_IDENTIFIER_BYTES]]),
            ..ChainReceiptEventProofPacketConstructorParamsOverrides::default()
        },
    );
    let valid_bundle = build_verified_chain_proof_bundle_constructor_params(
        VerifiedChainProofBundleConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            ..VerifiedChainProofBundleConstructorParamsOverrides::default()
        },
    );
    let empty_bundle = build_verified_chain_proof_bundle_constructor_params(
        VerifiedChainProofBundleConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            state_proofs: Some(Vec::new()),
            event_proofs: Some(Vec::new()),
        },
    );
    let mismatched_bundle = build_verified_chain_proof_bundle_constructor_params(
        VerifiedChainProofBundleConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            state_proofs: Some(vec![build_ct_jmt_state_proof_packet(
                CtJmtStateProofPacketOverrides {
                    settlement_reference: Some(other_pq_ref),
                    ..CtJmtStateProofPacketOverrides::default()
                },
            )]),
            event_proofs: Some(Vec::new()),
        },
    );

    // Act
    let state_ok = CtJmtStateProofPacket::try_new(valid_state_4095);
    let event_ok = ChainReceiptEventProofPacket::try_new(valid_event_4095);
    let bundle_ok = VerifiedChainProofBundle::try_new(valid_bundle);

    // Assert
    assert_eq!(
        state_ok.as_ref().map(|p| p.jmt_proof_bytes().len()),
        Ok(2_047)
    );
    assert_eq!(
        event_ok
            .as_ref()
            .map(|p| p.receipt_merkle_proof_bytes().len()),
        Ok(4_095)
    );
    assert_eq!(
        bundle_ok
            .as_ref()
            .map(VerifiedChainProofBundle::settlement_reference),
        Ok(&pq_ref)
    );
    assert_eq!(
        CtJmtStateProofPacket::try_new(base_state),
        Err(ChainLedgerViewError::ProofPacketRequiresChainPq {
            actual_chain: ChainIdentifier::Base,
        })
    );
    assert_eq!(
        CtJmtStateProofPacket::try_new(state_4096),
        Err(ChainLedgerViewError::ProofPacketExceedsFourKibCeiling {
            actual_bytes: 4_096,
            exclusive_ceiling_bytes: CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES,
        })
    );
    assert_eq!(
        CtJmtStateProofPacket::try_new(inclusion_missing_leaf),
        Err(ChainLedgerViewError::InvalidProofInclusionPayload)
    );
    assert_eq!(
        ChainReceiptEventProofPacket::try_new(zero_topic_event),
        Err(ChainLedgerViewError::InvalidProofInclusionPayload)
    );
    assert_eq!(
        VerifiedChainProofBundle::try_new(empty_bundle),
        Err(ChainLedgerViewError::CollectionCountOutOfBounds {
            min_items: 1,
            max_items: MAX_AUTHORIZATION_BATCH_PAGE_ITEMS,
            actual_items: 0,
        })
    );
    assert_eq!(
        VerifiedChainProofBundle::try_new(mismatched_bundle),
        Err(ChainLedgerViewError::SettlementReferenceMismatch)
    );
} // proof_packets_and_bundle_enforce_chain_pq_and_strict_four_kib_ceiling

/// Covers: LC-05, LC-06, LC-11, BS29, BRANCH-ARCHIVE-ENVELOPE-REFUSE-WIDTH-PAIRWISE-OR-SOURCE-MISMATCH, BRANCH-ARCHIVE-ENVELOPE-VALID-AND-INFALLIBLE-KEY
/// Contract: ArchiveEnvelopeLookupKey::try_new and from_validated construct chain-aligned lookup keys across all four ValidatedArchiveEntitlementTarget arms, and RecoveredArchiveEnvelope::try_new enforces source_kind/reference chain alignment, recipient-only EnvelopeIdentifier, non-classical algebra on Chain_PQ, non-zero digest, and < 4 KiB Chain_PQ-only tx_envelope_inclusion_proof_bytes.
/// Arrange: validated AttemptContext, EntitlementIntervalStateView, PaymentLockStateView, and EntitlementTransitionRecordView targets plus Chain_PQ RecoveredArchiveEnvelope and invalid source-mismatch, pairwise, Base-proof, and 4,096-byte PQ-proof variants.
/// Act: invoke ArchiveEnvelopeLookupKey::{try_new, from_validated} and RecoveredArchiveEnvelope::try_new across valid and invalid inputs.
/// Assert: all four from_validated arms and valid Chain_PQ archive recovery succeed while source, channel, and proof-bound violations fail with exact ChainLedgerViewError variants.
#[test]
fn archive_envelope_lookup_and_recovery_enforce_recipient_channel_and_chain_alignment() {
    // Arrange
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..SettlementReferenceOverrides::default()
    });
    let targets = [
        ValidatedArchiveEntitlementTarget::AttemptContext(build_attempt_context(
            AttemptContextOverrides {
                settlement_reference: Some(pq_ref),
                ..AttemptContextOverrides::default()
            },
        )),
        ValidatedArchiveEntitlementTarget::EntitlementInterval(
            build_entitlement_interval_state_view(EntitlementIntervalStateViewOverrides {
                settlement_reference: Some(pq_ref),
                ..EntitlementIntervalStateViewOverrides::default()
            }),
        ),
        ValidatedArchiveEntitlementTarget::PaymentLock(build_payment_lock_state_view(
            PaymentLockStateViewOverrides {
                settlement_reference: Some(pq_ref),
                ..PaymentLockStateViewOverrides::default()
            },
        )),
        ValidatedArchiveEntitlementTarget::TransitionTarget(
            build_entitlement_transition_record_view(EntitlementTransitionRecordViewOverrides {
                settlement_reference: Some(pq_ref),
                ..EntitlementTransitionRecordViewOverrides::default()
            }),
        ),
    ];
    let bad_width_key = build_archive_envelope_lookup_key_constructor_params(
        ArchiveEnvelopeLookupKeyConstructorParamsOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            entitlement_contract: Some(build_principal_for_chain(ChainIdentifier::Base, 0x41)),
            ..ArchiveEnvelopeLookupKeyConstructorParamsOverrides::default()
        },
    );
    let pq_key = build_archive_envelope_lookup_key(ArchiveEnvelopeLookupKeyOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..ArchiveEnvelopeLookupKeyOverrides::default()
    });
    let valid_pq_archive = build_recovered_archive_envelope_constructor_params(
        RecoveredArchiveEnvelopeConstructorParamsOverrides {
            lookup_key: Some(pq_key.clone()),
            settlement_reference: Some(pq_ref),
            tx_envelope_inclusion_proof_bytes: Some(Some(vec![0xD4_u8; 4_095])),
            ..RecoveredArchiveEnvelopeConstructorParamsOverrides::default()
        },
    );
    let source_mismatch = build_recovered_archive_envelope_constructor_params(
        RecoveredArchiveEnvelopeConstructorParamsOverrides {
            lookup_key: Some(pq_key.clone()),
            settlement_reference: Some(pq_ref),
            source_kind: Some(ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog),
            ..RecoveredArchiveEnvelopeConstructorParamsOverrides::default()
        },
    );
    let pairwise_archive = build_recovered_archive_envelope_constructor_params(
        RecoveredArchiveEnvelopeConstructorParamsOverrides {
            envelope_member: Some(EnvelopeIdentifier::MlKem1024P384),
            ..RecoveredArchiveEnvelopeConstructorParamsOverrides::default()
        },
    );
    let base_with_proof_archive = build_recovered_archive_envelope_constructor_params(
        RecoveredArchiveEnvelopeConstructorParamsOverrides {
            tx_envelope_inclusion_proof_bytes: Some(Some(vec![0xD4_u8; 64])),
            ..RecoveredArchiveEnvelopeConstructorParamsOverrides::default()
        },
    );
    let oversized_archive_proof = build_recovered_archive_envelope_constructor_params(
        RecoveredArchiveEnvelopeConstructorParamsOverrides {
            lookup_key: Some(pq_key),
            settlement_reference: Some(pq_ref),
            tx_envelope_inclusion_proof_bytes: Some(Some(vec![0xD4_u8; 4_096])),
            ..RecoveredArchiveEnvelopeConstructorParamsOverrides::default()
        },
    );

    // Act
    let keyed_from_validated: Vec<_> = targets
        .into_iter()
        .map(|target| {
            ArchiveEnvelopeLookupKey::from_validated(
                build_validated_archive_envelope_lookup_key_params(
                    ValidatedArchiveEnvelopeLookupKeyParamsOverrides {
                        target: Some(target),
                        interval_index: None,
                    },
                ),
            )
        })
        .collect();
    let archive_ok = RecoveredArchiveEnvelope::try_new(valid_pq_archive);

    // Assert
    for key in &keyed_from_validated {
        assert_eq!(key.chain_identifier(), ChainIdentifier::ChainPq);
    }
    assert_eq!(
        ArchiveEnvelopeLookupKey::try_new(bad_width_key),
        Err(ChainLedgerViewError::PrincipalFormMismatch {
            chain: ChainIdentifier::ChainPq,
            actual_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        archive_ok
            .as_ref()
            .map(|v| { v.tx_envelope_inclusion_proof_bytes().map(<[u8]>::len) }),
        Ok(Some(4_095))
    );
    assert_eq!(
        RecoveredArchiveEnvelope::try_new(source_mismatch),
        Err(ChainLedgerViewError::ArchiveSourceChainMismatch {
            chain: ChainIdentifier::ChainPq,
            source_kind: ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog,
        })
    );
    assert_eq!(
        RecoveredArchiveEnvelope::try_new(pairwise_archive),
        Err(ChainLedgerViewError::NonRecipientEnvelopeChannel {
            channel_role: EnvelopeChannelRole::PairwiseDevicePairing,
        })
    );
    assert_eq!(
        RecoveredArchiveEnvelope::try_new(base_with_proof_archive),
        Err(ChainLedgerViewError::ProofPacketRequiresChainPq {
            actual_chain: ChainIdentifier::Base,
        })
    );
    assert_eq!(
        RecoveredArchiveEnvelope::try_new(oversized_archive_proof),
        Err(ChainLedgerViewError::ProofPacketExceedsFourKibCeiling {
            actual_bytes: 4_096,
            exclusive_ceiling_bytes: CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES,
        })
    );
} // archive_envelope_lookup_and_recovery_enforce_recipient_channel_and_chain_alignment
