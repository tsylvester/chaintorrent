//! Unit tests for `StorageRefusalDetail`, `StorageRecoverableRefusalDetail`, and `StorageZeroRecoveryRefusalDetail`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, OutputSlotCustodyMode, SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, build_fencing_token, build_observed_service_settlement,
    build_settled_output_slot, build_settlement_outcome_envelope,
};

use crate::declaration::{StorageIdentifier, StorageInputSlot};

use super::interface::{
    StorageClassifiedRefusalDetail, StorageRecoverableRefusalDetail, StorageRefusalDetail,
    StorageRefusalKind, StorageZeroRecoveryRefusalDetail,
};

/// Covers: XA-03, BRANCH-REFUSAL-DETAIL-KIND-AND-SECRET-FREE-DISPLAY
/// Contract: every closed StorageRefusalDetail variant projects onto its matching StorageRefusalKind and formats canonical identifier spellings without leaking raw outcome payload bytes.
/// Arrange: all six closed StorageRefusalDetail variants, including ReplayedFailure over both OutputProducts and ObservedSettlement payloads containing ASCII sentinel bytes.
/// Act: evaluate kind() and Display::to_string() across every refusal detail instance.
/// Assert: each variant maps to its exact StorageRefusalKind, Display output includes canonical spellings and FencingToken formatting, and raw sentinel payload bytes are absent.
#[test]
fn storage_refusal_detail_projects_kind_and_renders_secret_free_canonical_display() {
    // Arrange
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(7) });
    let output_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(token),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                        encoded_bytes: Some(b"SECRET_CIPHERTEXT_SLOT_SENTINEL".to_vec()),
                        ..SettledOutputSlotConstructorParamsOverrides::default()
                    },
                )],
            }),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });
    let observed_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(token),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides {
                        fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
                        observed_fact_bytes: Some(b"RAW_SERVICE_FACT_SENTINEL".to_vec()),
                        ..ObservedServiceSettlementConstructorParamsOverrides::default()
                    },
                ),
            )),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });

    let cases = [
        (
            StorageRefusalDetail::ReceiptFormRefusal {
                expected_slot: StorageInputSlot::MigrationTicketSlot,
            },
            StorageRefusalKind::ReceiptFormRefusal,
            vec!["receipt_form_refusal", "migration_ticket_slot"],
        ),
        (
            StorageRefusalDetail::UnselectedIdentifier {
                identifier: StorageIdentifier::Redb,
            },
            StorageRefusalKind::UnselectedIdentifier,
            vec!["unselected_identifier", "redb"],
        ),
        (
            StorageRefusalDetail::ReplayedFailure {
                outcome: output_envelope,
            },
            StorageRefusalKind::ReplayedFailure,
            vec![
                "replayed_failure",
                "v1",
                "output_products",
                "FencingToken(7)",
            ],
        ),
        (
            StorageRefusalDetail::ReplayedFailure {
                outcome: observed_envelope,
            },
            StorageRefusalKind::ReplayedFailure,
            vec![
                "replayed_failure",
                "v1",
                "observed_service_settlement",
                "FencingToken(7)",
            ],
        ),
        (
            StorageRefusalDetail::LiveLeaseConflict,
            StorageRefusalKind::LiveLeaseConflict,
            vec!["live_lease_conflict"],
        ),
        (
            StorageRefusalDetail::KeyPayloadMismatch,
            StorageRefusalKind::KeyPayloadMismatch,
            vec!["key_payload_mismatch"],
        ),
        (
            StorageRefusalDetail::AlreadyClaimedSingleUseOutput,
            StorageRefusalKind::AlreadyClaimedSingleUseOutput,
            vec!["already_claimed_single_use_output"],
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(detail, expected_kind, expected_tokens)| {
            (
                detail.kind(),
                detail.to_string(),
                expected_kind,
                expected_tokens,
            )
        })
        .collect();

    // Assert
    for (actual_kind, rendered, expected_kind, expected_tokens) in results {
        assert_eq!(actual_kind, expected_kind);
        for token_str in expected_tokens {
            assert!(
                rendered.contains(token_str),
                "expected '{rendered}' to contain '{token_str}'"
            );
        }
        assert!(!rendered.contains("SECRET_CIPHERTEXT_SLOT_SENTINEL"));
        assert!(!rendered.contains("RAW_SERVICE_FACT_SENTINEL"));
    }
} // storage_refusal_detail_projects_kind_and_renders_secret_free_canonical_display

/// Covers: XA-03, BRANCH-REFUSAL-DETAIL-KIND-AND-SECRET-FREE-DISPLAY, BRANCH-REFUSAL-DETAIL-CLASSIFY-AND-WIDEN-RECOVERY
/// Contract: StorageRefusalDetail::classify_recovery partitions all six variants into StorageRecoverableRefusalDetail and StorageZeroRecoveryRefusalDetail, and each narrowed detail projects kind(), formats secret-free canonical Display text matching StorageRefusalDetail, and widens back via into_refusal_detail.
/// Arrange: all four recovery-permitting variants and both zero-recovery variants (including ReplayedFailure carrying sentinel payload bytes).
/// Act: classify each StorageRefusalDetail via classify_recovery, evaluate kind() and Display::to_string() on each narrowed detail, and widen each narrowed detail back via into_refusal_detail.
/// Assert: four variants narrow to RecoveryPermitted with matching kind, Display, and round-trip StorageRefusalDetail; two variants narrow to ZeroRecovery with matching kind, secret-free Display, and round-trip StorageRefusalDetail.
#[test]
fn storage_refusal_detail_classifies_and_widens_recovery_partition() {
    // Arrange
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        encoded_bytes: Some(b"NARROWED_REPLAY_SENTINEL_BYTES".to_vec()),
                        ..SettledOutputSlotConstructorParamsOverrides::default()
                    },
                )],
            }),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });
    let recoverable_cases = [
        (
            StorageRefusalDetail::ReceiptFormRefusal {
                expected_slot: StorageInputSlot::CheckpointRequestSlot,
            },
            StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: StorageInputSlot::CheckpointRequestSlot,
            },
            StorageRefusalKind::ReceiptFormRefusal,
        ),
        (
            StorageRefusalDetail::UnselectedIdentifier {
                identifier: StorageIdentifier::Redb,
            },
            StorageRecoverableRefusalDetail::UnselectedIdentifier {
                identifier: StorageIdentifier::Redb,
            },
            StorageRefusalKind::UnselectedIdentifier,
        ),
        (
            StorageRefusalDetail::LiveLeaseConflict,
            StorageRecoverableRefusalDetail::LiveLeaseConflict,
            StorageRefusalKind::LiveLeaseConflict,
        ),
        (
            StorageRefusalDetail::KeyPayloadMismatch,
            StorageRecoverableRefusalDetail::KeyPayloadMismatch,
            StorageRefusalKind::KeyPayloadMismatch,
        ),
    ];
    let zero_recovery_cases = [
        (
            StorageRefusalDetail::ReplayedFailure {
                outcome: envelope.clone(),
            },
            StorageZeroRecoveryRefusalDetail::ReplayedFailure { outcome: envelope },
            StorageRefusalKind::ReplayedFailure,
        ),
        (
            StorageRefusalDetail::AlreadyClaimedSingleUseOutput,
            StorageZeroRecoveryRefusalDetail::AlreadyClaimedSingleUseOutput,
            StorageRefusalKind::AlreadyClaimedSingleUseOutput,
        ),
    ];

    // Act
    let recoverable_results: Vec<_> = recoverable_cases
        .into_iter()
        .map(|(wide, expected_narrow, expected_kind)| {
            let wide_display = wide.to_string();
            let classified = wide.clone().classify_recovery();
            let narrow_kind = expected_narrow.kind();
            let narrow_display = expected_narrow.to_string();
            let widened = expected_narrow.into_refusal_detail();
            (
                wide,
                wide_display,
                classified,
                expected_narrow,
                narrow_kind,
                expected_kind,
                narrow_display,
                widened,
            )
        })
        .collect();
    let zero_results: Vec<_> = zero_recovery_cases
        .into_iter()
        .map(|(wide, expected_narrow, expected_kind)| {
            let wide_display = wide.to_string();
            let classified = wide.clone().classify_recovery();
            let narrow_kind = expected_narrow.kind();
            let narrow_display = expected_narrow.to_string();
            let expected_classified =
                StorageClassifiedRefusalDetail::ZeroRecovery(expected_narrow.clone());
            let widened = expected_narrow.into_refusal_detail();
            (
                wide,
                wide_display,
                classified,
                expected_classified,
                narrow_kind,
                expected_kind,
                narrow_display,
                widened,
            )
        })
        .collect();

    // Assert
    for (
        wide,
        wide_display,
        classified,
        expected_narrow,
        narrow_kind,
        expected_kind,
        narrow_display,
        widened,
    ) in recoverable_results
    {
        assert_eq!(
            classified,
            StorageClassifiedRefusalDetail::RecoveryPermitted(expected_narrow)
        );
        assert_eq!(narrow_kind, expected_kind);
        assert_eq!(narrow_display, wide_display);
        assert_eq!(widened, wide);
    }

    for (
        wide,
        wide_display,
        classified,
        expected_classified,
        narrow_kind,
        expected_kind,
        narrow_display,
        widened,
    ) in zero_results
    {
        assert_eq!(classified, expected_classified);
        assert_eq!(narrow_kind, expected_kind);
        assert_eq!(narrow_display, wide_display);
        assert!(!narrow_display.contains("NARROWED_REPLAY_SENTINEL_BYTES"));
        assert_eq!(widened, wide);
    }
} // storage_refusal_detail_classifies_and_widens_recovery_partition
