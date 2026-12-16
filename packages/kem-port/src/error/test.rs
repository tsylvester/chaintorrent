//! Unit tests covering closed failure-classification identifiers (`KemDisposition`, `KemRefusalKind`, `KemErrorCauseKind`, `KemSingleUseProductKind`), `KemRefusalDetail`, and `BRANCH-CLOSED-SET-ORDER`.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt::Display;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_fencing_token, build_settled_output_slot, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};

use crate::declaration::{KemIdentifier, KemInputSlot, KemOperation};

use super::interface::{
    KemDisposition, KemErrorCauseKind, KemRefusalDetail, KemRefusalKind, KemSingleUseProductKind,
};

fn assert_closed_set_order_and_spellings<T>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    expected_names: &[&str],
) where
    T: Copy + std::fmt::Debug + Display + Eq + Ord,
{
    assert_eq!(all.len(), expected_names.len());
    let mut seen_names = BTreeSet::new();
    for (idx, &variant) in all.iter().enumerate() {
        let spelling = name_of(variant);
        assert_eq!(spelling, expected_names[idx]);
        assert_eq!(variant.to_string(), expected_names[idx]);
        assert!(seen_names.insert(spelling));
    }
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert_eq!(pair[0].partial_cmp(&pair[1]), Some(Ordering::Less));
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
    }
    let ordered_from_reverse: Vec<T> = all
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered_from_reverse.as_slice(), all);
}

/// Covers: CR-08, BRANCH-CLASSIFICATION-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed classification identifier enum in error exposes distinct canonical snake-case spellings via name() and Display and orders ALL strictly ascending under Ord and BTreeSet.
/// Arrange: ALL slices and independent canonical spelling tables for KemDisposition, KemRefusalKind, KemErrorCauseKind, and KemSingleUseProductKind.
/// Act: evaluate name(), Display formatting, pairwise Ord comparisons, and reversed BTreeSet collection across all four closed-set identifier enums.
/// Assert: every variant matches its canonical spelling and Display output, spellings are pairwise distinct, every ALL slice is strictly ascending, and BTreeSet reproduces ALL.
#[test]
fn closed_classification_identifiers_preserve_canonical_order_spellings_and_display() {
    // Arrange
    let expected_dispositions = [
        "value_refusal",
        "pre_effect_failure",
        "settled_post_effect_failure",
        "ambiguous_in_flight_failure",
    ];
    let expected_refusal_kinds = [
        "receipt_form_refusal",
        "unselected_identifier",
        "replayed_failure",
        "live_lease_conflict",
        "key_payload_mismatch",
        "already_claimed_single_use_output",
    ];
    let expected_cause_kinds = ["member_source", "refusal_detail"];
    let expected_product_kinds = [
        "issuance_secret",
        "single_use_credential",
        "reissue_witness",
        "single_use_encapsulated_key",
    ];

    // Act
    let disposition_len = KemDisposition::ALL.len();
    let refusal_kind_len = KemRefusalKind::ALL.len();
    let cause_kind_len = KemErrorCauseKind::ALL.len();
    let product_kind_len = KemSingleUseProductKind::ALL.len();

    // Assert
    assert_eq!(disposition_len, 4);
    assert_eq!(refusal_kind_len, 6);
    assert_eq!(cause_kind_len, 2);
    assert_eq!(product_kind_len, 4);
    assert_closed_set_order_and_spellings(
        &KemDisposition::ALL,
        KemDisposition::name,
        &expected_dispositions,
    );
    assert_closed_set_order_and_spellings(
        &KemRefusalKind::ALL,
        KemRefusalKind::name,
        &expected_refusal_kinds,
    );
    assert_closed_set_order_and_spellings(
        &KemErrorCauseKind::ALL,
        KemErrorCauseKind::name,
        &expected_cause_kinds,
    );
    assert_closed_set_order_and_spellings(
        &KemSingleUseProductKind::ALL,
        KemSingleUseProductKind::name,
        &expected_product_kinds,
    );
} // closed_classification_identifiers_preserve_canonical_order_spellings_and_display

/// Covers: CR-08, BRANCH-DISPOSITION-PRE-EFFECT-ADMITS-RECOVERY, BRANCH-DISPOSITION-POST-OR-IN-FLIGHT-NO-RECOVERY
/// Contract: KemDisposition::is_pre_effect and admits_single_use_recovery return true on ValueRefusal and PreEffectFailure and false on SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Arrange: table of all four KemDisposition variants paired with expected boolean outcomes.
/// Act: evaluate is_pre_effect and admits_single_use_recovery on each variant.
/// Assert: ValueRefusal and PreEffectFailure return (true, true) while SettledPostEffectFailure and AmbiguousInFlightFailure return (false, false).
#[test]
fn kem_disposition_classifies_pre_effect_recovery_vs_post_or_in_flight_failures() {
    // Arrange
    let cases = [
        ("value_refusal", KemDisposition::ValueRefusal, true, true),
        (
            "pre_effect_failure",
            KemDisposition::PreEffectFailure,
            true,
            true,
        ),
        (
            "settled_post_effect_failure",
            KemDisposition::SettledPostEffectFailure,
            false,
            false,
        ),
        (
            "ambiguous_in_flight_failure",
            KemDisposition::AmbiguousInFlightFailure,
            false,
            false,
        ),
    ];

    // Act & Assert
    for (case_name, disposition, expected_pre_effect, expected_recovery) in cases {
        // Act
        let actual_pre_effect = disposition.is_pre_effect();
        let actual_recovery = disposition.admits_single_use_recovery();

        // Assert
        assert_eq!(actual_pre_effect, expected_pre_effect, "case: {case_name}");
        assert_eq!(actual_recovery, expected_recovery, "case: {case_name}");
    }
} // kem_disposition_classifies_pre_effect_recovery_vs_post_or_in_flight_failures

/// Covers: CR-08, BRANCH-REFUSAL-KIND-PRE-CUSTODY-ADMITS-RECOVERY, BRANCH-REFUSAL-KIND-REPLAY-OR-CLAIMED-NO-RECOVERY
/// Contract: KemRefusalKind::admits_single_use_recovery returns true on ReceiptFormRefusal, UnselectedIdentifier, LiveLeaseConflict, and KeyPayloadMismatch, and false on ReplayedFailure and AlreadyClaimedSingleUseOutput.
/// Arrange: table of all six KemRefusalKind variants paired with expected single-use recovery admission flags.
/// Act: evaluate admits_single_use_recovery across every KemRefusalKind row.
/// Assert: pre-custody refusal kinds return true and replay or already-claimed refusal kinds return false.
#[test]
fn kem_refusal_kind_admits_recovery_only_on_pre_custody_refusals() {
    // Arrange
    let cases = [
        (
            "receipt_form_refusal",
            KemRefusalKind::ReceiptFormRefusal,
            true,
        ),
        (
            "unselected_identifier",
            KemRefusalKind::UnselectedIdentifier,
            true,
        ),
        ("replayed_failure", KemRefusalKind::ReplayedFailure, false),
        (
            "live_lease_conflict",
            KemRefusalKind::LiveLeaseConflict,
            true,
        ),
        (
            "key_payload_mismatch",
            KemRefusalKind::KeyPayloadMismatch,
            true,
        ),
        (
            "already_claimed_single_use_output",
            KemRefusalKind::AlreadyClaimedSingleUseOutput,
            false,
        ),
    ];

    // Act & Assert
    for (case_name, kind, expected) in cases {
        // Act
        let actual = kind.admits_single_use_recovery();

        // Assert
        assert_eq!(actual, expected, "case: {case_name}");
    }
} // kem_refusal_kind_admits_recovery_only_on_pre_custody_refusals

/// Covers: CR-08, BRANCH-SINGLE-USE-PRODUCT-KIND-CUSTODY-PROTECTED, BRANCH-SINGLE-USE-PRODUCT-KIND-MEMORY-ONLY
/// Contract: KemSingleUseProductKind::secret_material_kind and secret_custody_class classify IssuanceSecret as CustodyProtected and Credential, ReissueWitness, and EncapsulatedKey as MemoryOnly.
/// Arrange: table of all four KemSingleUseProductKind variants paired with expected SecretMaterialKind and SecretCustodyClass outcomes.
/// Act: evaluate secret_material_kind and secret_custody_class on each variant.
/// Assert: IssuanceSecret returns (IssuanceSecret, CustodyProtected) and the three memory-only variants return their matching SecretMaterialKind with MemoryOnly.
#[test]
fn kem_single_use_product_kind_projects_secret_material_and_custody_class() {
    // Arrange
    let cases = [
        (
            "issuance_secret",
            KemSingleUseProductKind::IssuanceSecret,
            SecretMaterialKind::IssuanceSecret,
            SecretCustodyClass::CustodyProtected,
        ),
        (
            "single_use_credential",
            KemSingleUseProductKind::Credential,
            SecretMaterialKind::DecryptedCredential,
            SecretCustodyClass::MemoryOnly,
        ),
        (
            "reissue_witness",
            KemSingleUseProductKind::ReissueWitness,
            SecretMaterialKind::ProtocolWitness,
            SecretCustodyClass::MemoryOnly,
        ),
        (
            "single_use_encapsulated_key",
            KemSingleUseProductKind::EncapsulatedKey,
            SecretMaterialKind::DerivedKeyMaterial,
            SecretCustodyClass::MemoryOnly,
        ),
    ];

    // Act & Assert
    for (case_name, kind, expected_material, expected_custody) in cases {
        // Act
        let actual_material = kind.secret_material_kind();
        let actual_custody = kind.secret_custody_class();

        // Assert
        assert_eq!(actual_material, expected_material, "case: {case_name}");
        assert_eq!(actual_custody, expected_custody, "case: {case_name}");
    }
} // kem_single_use_product_kind_projects_secret_material_and_custody_class

/// Covers: CD-08, CR-08, BRANCH-REFUSAL-DETAIL-KIND-AND-RECOVERY, BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE
/// Contract: KemRefusalDetail maps every variant to its KemRefusalKind and single-use recovery flag and formats secret-free Display text from canonical identifier spellings and envelope metadata without dumping payload bytes.
/// Arrange: slot-level and stage-level ReceiptFormRefusal, UnselectedIdentifier, ReplayedFailure carrying a canary slot byte slice, LiveLeaseConflict, KeyPayloadMismatch, and AlreadyClaimedSingleUseOutput.
/// Act: evaluate kind(), admits_single_use_recovery(), and Display formatting across every KemRefusalDetail variant.
/// Assert: kind() and admits_single_use_recovery() match each variant's refusal kind, Display text includes canonical spellings and envelope metadata, and canary slot bytes never appear in Display output.
#[test]
fn kem_refusal_detail_projects_kind_recovery_and_secret_free_display() {
    // Arrange
    let slot_canary = b"SETTLEMENT_SLOT_PAYLOAD_CANARY_DO_NOT_LEAK";
    let replayed_outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides {
                    sequence: Some(9_u64),
                },
            )),
            settled_at_unix_millis: Some(1_700_000_777_000_u64),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        encoded_bytes: Some(slot_canary.to_vec()),
                        ..Default::default()
                    },
                )],
            }),
            ..Default::default()
        });
    let cases = [
        (
            "receipt_form_slot",
            KemRefusalDetail::ReceiptFormRefusal {
                operation: KemOperation::Reissue,
                expected_slot: Some(KemInputSlot::SourceCredential),
            },
            KemRefusalKind::ReceiptFormRefusal,
            true,
            &["receipt_form_refusal", "reissue", "source_credential"][..],
        ),
        (
            "receipt_form_stage_scope_cd08",
            KemRefusalDetail::ReceiptFormRefusal {
                operation: KemOperation::Reissue,
                expected_slot: None,
            },
            KemRefusalKind::ReceiptFormRefusal,
            true,
            &["receipt_form_refusal", "reissue"][..],
        ),
        (
            "unselected_identifier",
            KemRefusalDetail::UnselectedIdentifier {
                identifier: KemIdentifier::DualC12Bls12_381,
            },
            KemRefusalKind::UnselectedIdentifier,
            true,
            &["unselected_identifier", "dual_c12_bls12_381"][..],
        ),
        (
            "replayed_failure",
            KemRefusalDetail::ReplayedFailure {
                outcome: replayed_outcome,
            },
            KemRefusalKind::ReplayedFailure,
            false,
            &[
                "replayed_failure",
                "v1",
                "output_products",
                "FencingToken(9)",
                "1700000777000",
            ][..],
        ),
        (
            "live_lease_conflict",
            KemRefusalDetail::LiveLeaseConflict,
            KemRefusalKind::LiveLeaseConflict,
            true,
            &["live_lease_conflict"][..],
        ),
        (
            "key_payload_mismatch",
            KemRefusalDetail::KeyPayloadMismatch,
            KemRefusalKind::KeyPayloadMismatch,
            true,
            &["key_payload_mismatch"][..],
        ),
        (
            "already_claimed_single_use_output",
            KemRefusalDetail::AlreadyClaimedSingleUseOutput,
            KemRefusalKind::AlreadyClaimedSingleUseOutput,
            false,
            &["already_claimed_single_use_output"][..],
        ),
    ];

    // Act & Assert
    for (case_name, detail, expected_kind, expected_recovery, expected_tokens) in cases {
        // Act
        let actual_kind = detail.kind();
        let actual_recovery = detail.admits_single_use_recovery();
        let rendered = detail.to_string();

        // Assert
        assert_eq!(actual_kind, expected_kind, "case: {case_name}");
        assert_eq!(actual_recovery, expected_recovery, "case: {case_name}");
        for token in expected_tokens {
            assert!(
                rendered.contains(token),
                "case {case_name} rendered '{rendered}' missing '{token}'"
            );
        }
        assert!(
            !rendered.contains("SETTLEMENT_SLOT_PAYLOAD_CANARY_DO_NOT_LEAK"),
            "case {case_name} leaked raw slot payload bytes in '{rendered}'"
        );
    }
} // kem_refusal_detail_projects_kind_recovery_and_secret_free_display
