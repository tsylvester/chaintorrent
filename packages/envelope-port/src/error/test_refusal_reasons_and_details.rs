//! Unit tests for [`EnvelopeReceiptRefusalReason`] and [`EnvelopeRefusalDetail`] projections and secret-free `Display` formatting.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    SettlementOutcomeRecordVersion, build_fencing_token, build_observed_service_settlement,
    build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::EnvelopePublicKeyFormDescriptor;
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;

use crate::declaration::{
    EnvelopeChannelRole, EnvelopeCrossSlotRelation, EnvelopeIdentifier, EnvelopeInputSlot,
    EnvelopeOperation, PairwiseHpkeKemId,
};

use super::{
    EnvelopeReceiptRefusalReason, EnvelopeRefusalDetail, EnvelopeRefusalKind,
    EnvelopeSlotFormDescriptor, EnvelopeSlotFormMismatch,
};

/// Covers: CR-04@v3, IW-05@v2, BRANCH-RECEIPT-REASON-SLOT-MISMATCH@v2
/// Contract: EnvelopeReceiptRefusalReason::SlotFormMismatch projects Some(mismatch.expected_slot()), Some(mismatch.received_form()), and violated_relation, and formats Display via slot, descriptor, and optional relation canonical names.
/// Arrange: two SlotFormMismatch instances carrying EnvelopeSlotFormMismatch::RecipientPublicKey(ElGamalBn254Recipient) (one with Some(PublicKeyMatchesMemberAlgebra) and one with None).
/// Act: evaluate expected_slot(), received_form(), violated_relation(), and to_string() on both instances.
/// Assert: projections match Some(RecipientPublicKey), Some(received_form), and the arranged Option<EnvelopeCrossSlotRelation>, and Display renders canonical spellings with and without the relation clause.
#[test]
fn receipt_refusal_reason_slot_mismatch_projects_slot_fields_and_formats_identifiers() {
    // Arrange
    let mismatch = EnvelopeSlotFormMismatch::RecipientPublicKey(
        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
    );
    let expected_received_form = EnvelopeSlotFormDescriptor::EnvelopePublicKey(
        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
    );
    let with_relation = EnvelopeReceiptRefusalReason::SlotFormMismatch {
        mismatch,
        violated_relation: Some(EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra),
    };
    let without_relation = EnvelopeReceiptRefusalReason::SlotFormMismatch {
        mismatch,
        violated_relation: None,
    };

    // Act
    let with_relation_text = with_relation.to_string();
    let without_relation_text = without_relation.to_string();

    // Assert
    assert_eq!(
        with_relation.expected_slot(),
        Some(EnvelopeInputSlot::RecipientPublicKey)
    );
    assert_eq!(with_relation.received_form(), Some(expected_received_form));
    assert_eq!(
        with_relation.violated_relation(),
        Some(EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra)
    );
    assert_eq!(
        with_relation_text,
        "slot `recipient_public_key` rejected received form `envelope_public_key=envelope_public_key_elgamal_bn254_recipient` (violated relation `public_key_matches_member_algebra`)"
    );
    assert_eq!(
        without_relation.expected_slot(),
        Some(EnvelopeInputSlot::RecipientPublicKey)
    );
    assert_eq!(
        without_relation.received_form(),
        Some(expected_received_form)
    );
    assert_eq!(without_relation.violated_relation(), None);
    assert_eq!(
        without_relation_text,
        "slot `recipient_public_key` rejected received form `envelope_public_key=envelope_public_key_elgamal_bn254_recipient`"
    );
} // receipt_refusal_reason_slot_mismatch_projects_slot_fields_and_formats_identifiers

/// Covers: CR-04@v3, IW-05@v2, BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION@v2
/// Contract: non-slot EnvelopeReceiptRefusalReason variants project None for expected_slot, received_form, and violated_relation, and format Display exclusively through closed identifier spellings.
/// Arrange: table of all eight plan/channel EnvelopeReceiptRefusalReason variants paired with their expected canonical Display strings.
/// Act: evaluate expected_slot(), received_form(), violated_relation(), and to_string() on each variant.
/// Assert: all three slot projections return None on every row and to_string() matches the expected canonical identifier summary.
#[test]
fn receipt_refusal_reason_plan_and_channel_violations_project_none_and_format_identifiers() {
    // Arrange
    let cases = [
        (
            "BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION@v2:ChannelRoleMismatch",
            EnvelopeReceiptRefusalReason::ChannelRoleMismatch {
                member: EnvelopeIdentifier::MlKem1024,
                expected_role: EnvelopeChannelRole::PairwiseDevicePairing,
                received_role: EnvelopeChannelRole::RecipientDelivery,
            },
            "envelope member `ml_kem_1024` expects channel role `pairwise_device_pairing`, received `recipient_delivery`",
        ),
        (
            "BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION@v2:OperationMismatch",
            EnvelopeReceiptRefusalReason::OperationMismatch {
                expected_operation: EnvelopeOperation::Wrap,
                received_operation: EnvelopeOperation::Unwrap,
            },
            "expected envelope operation `wrap`, received `unwrap`",
        ),
        (
            "BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION@v2:DisallowedCredentialForm",
            EnvelopeReceiptRefusalReason::DisallowedCredentialForm {
                member: EnvelopeIdentifier::MlweCat5,
                credential_form: CredentialForm::C12MpCat3Asset,
            },
            "envelope member `mlwe_cat5` refuses credential form `c12_mp_cat3_asset`",
        ),
        (
            "BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION@v2:DisallowedPairwiseKemId",
            EnvelopeReceiptRefusalReason::DisallowedPairwiseKemId {
                member: EnvelopeIdentifier::MlKem1024,
                hpke_kem_id: PairwiseHpkeKemId::HybridMlKem1024P384,
            },
            "envelope member `ml_kem_1024` refuses pairwise HPKE KEM `ml_kem_1024_p384`",
        ),
        (
            "BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION@v2:DisallowedWrapCommitMode",
            EnvelopeReceiptRefusalReason::DisallowedWrapCommitMode {
                member: EnvelopeIdentifier::DualMlweElgamalBls12_381,
                commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
                wrap_coins_scope: SingleUseScope::EntitlementScope,
            },
            "envelope member `dual_mlwe_elgamal_bls12_381` refuses wrap commit mode `holder_assisted_grant_emission` for scope `entitlement_scope`",
        ),
        (
            "BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION@v2:DisallowedChainForms",
            EnvelopeReceiptRefusalReason::DisallowedChainForms {
                member: EnvelopeIdentifier::ElgamalBn254Arkworks,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            },
            "envelope member `elgamal_bn254_arkworks` refuses chain-forms profile `pq`",
        ),
        (
            "BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION@v2:ClassicalSignerCommitmentOnPostQuantumChain",
            EnvelopeReceiptRefusalReason::ClassicalSignerCommitmentOnPostQuantumChain {
                member: EnvelopeIdentifier::MlweCat5,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
            "envelope member `mlwe_cat5` refuses signer commitment form `handshake_key_commitment_launch_stage` on chain-forms profile `pq`",
        ),
        (
            "BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION@v2:UnsupportedKeyOnlyResume",
            EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                operation: EnvelopeOperation::Wrap,
            },
            "stateless envelope operation `wrap` refuses key-only idempotency resume",
        ),
    ];

    // Act
    // Assert
    for (case_name, reason, expected_display) in cases {
        assert_eq!(reason.expected_slot(), None, "{case_name}: expected_slot");
        assert_eq!(reason.received_form(), None, "{case_name}: received_form");
        assert_eq!(
            reason.violated_relation(),
            None,
            "{case_name}: violated_relation"
        );
        assert_eq!(reason.to_string(), expected_display, "{case_name}: Display");
    }
} // receipt_refusal_reason_plan_and_channel_violations_project_none_and_format_identifiers

/// Covers: CR-04@v3, IW-05@v2, BRANCH-REFUSAL-DETAIL-KIND-AND-DISPLAY@v2
/// Contract: every closed EnvelopeRefusalDetail variant maps to its matching EnvelopeRefusalKind and formats Display using closed identifiers and ObservedSettlementOutcome metadata without emitting raw payload bytes.
/// Arrange: all six EnvelopeRefusalDetail variants, including a ReplayedFailure ObservedSettlementOutcome carrying ASCII marker "RAW_OBSERVED_SERVICE_FACT_PAYLOAD".
/// Act: evaluate kind() and to_string() across all six refusal-detail variants.
/// Assert: every variant projects its exact EnvelopeRefusalKind, matches its expected Display summary, and omits the raw observed-fact payload marker.
#[test]
fn refusal_details_project_refusal_kinds_and_format_metadata_only_summaries() {
    // Arrange
    let observed_settlement =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            observed_at_unix_millis: Some(1_700_000_008_000),
            observed_fact_bytes: Some(b"RAW_OBSERVED_SERVICE_FACT_PAYLOAD".to_vec()),
        });
    let outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides { sequence: Some(7) },
            )),
            settled_at_unix_millis: Some(1_700_000_009_000),
            observation: Some(observed_settlement),
        });
    let cases = [
        (
            EnvelopeRefusalDetail::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::Wrap,
                },
            },
            EnvelopeRefusalKind::ReceiptFormRefusal,
            "receipt_form_refusal: stateless envelope operation `wrap` refuses key-only idempotency resume",
        ),
        (
            EnvelopeRefusalDetail::UnselectedIdentifier {
                identifier: EnvelopeIdentifier::MlKem1024P384,
            },
            EnvelopeRefusalKind::UnselectedIdentifier,
            "unselected_identifier: `ml_kem_1024_p384`",
        ),
        (
            EnvelopeRefusalDetail::ReplayedFailure { outcome },
            EnvelopeRefusalKind::ReplayedFailure,
            "replayed_failure: version=v1 kind=observed_service_settlement fencing_sequence=7 settled_at_unix_millis=1700000009000",
        ),
        (
            EnvelopeRefusalDetail::LiveLeaseConflict,
            EnvelopeRefusalKind::LiveLeaseConflict,
            "live_lease_conflict",
        ),
        (
            EnvelopeRefusalDetail::KeyPayloadMismatch,
            EnvelopeRefusalKind::KeyPayloadMismatch,
            "key_payload_mismatch",
        ),
        (
            EnvelopeRefusalDetail::AlreadyClaimedSingleUseOutput,
            EnvelopeRefusalKind::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
        ),
    ];

    // Act
    // Assert
    for (detail, expected_kind, expected_display) in cases {
        let rendered = detail.to_string();
        assert_eq!(detail.kind(), expected_kind);
        assert_eq!(rendered, expected_display);
        assert!(!rendered.contains("RAW_OBSERVED_SERVICE_FACT_PAYLOAD"));
    }
} // refusal_details_project_refusal_kinds_and_format_metadata_only_summaries
