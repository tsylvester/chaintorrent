//! Unit tests for [`IdentityRefusalDetail`] narrowing, [`IdentityRecoverableRefusalDetail`] widening, and secret-free `Display` formatting across all variants.

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};

use crate::declaration::{
    IdentityDeclarationError, IdentityIdentifier, IdentitySlotIdentifier, IdentitySlotRelation,
};

use super::interface::{
    IdentityRecoverableRefusalDetail, IdentityRefusalDetail, IdentityRefusalDetailNarrowing,
};

fn all_recoverable_refusal_pairs() -> Vec<(IdentityRefusalDetail, IdentityRecoverableRefusalDetail)>
{
    vec![
        (
            IdentityRefusalDetail::ReceiptFormRefusal {
                expected_slot: IdentitySlotIdentifier::DidDocument,
            },
            IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: IdentitySlotIdentifier::DidDocument,
            },
        ),
        (
            IdentityRefusalDetail::UnselectedIdentifier {
                identifier: IdentityIdentifier::Escrow,
            },
            IdentityRecoverableRefusalDetail::UnselectedIdentifier {
                identifier: IdentityIdentifier::Escrow,
            },
        ),
        (
            IdentityRefusalDetail::LiveLeaseConflict,
            IdentityRecoverableRefusalDetail::LiveLeaseConflict,
        ),
        (
            IdentityRefusalDetail::KeyPayloadMismatch,
            IdentityRecoverableRefusalDetail::KeyPayloadMismatch,
        ),
        (
            IdentityRefusalDetail::AlreadyClaimedSingleUseOutput,
            IdentityRecoverableRefusalDetail::AlreadyClaimedSingleUseOutput,
        ),
        (
            IdentityRefusalDetail::SlotRelationRefusal {
                violated_relation: IdentitySlotRelation::DidProfileForbidsPrivateKeyAndMixedMethods,
            },
            IdentityRecoverableRefusalDetail::SlotRelationRefusal {
                violated_relation: IdentitySlotRelation::DidProfileForbidsPrivateKeyAndMixedMethods,
            },
        ),
        (
            IdentityRefusalDetail::Declaration(IdentityDeclarationError::ZeroAssetRoot),
            IdentityRecoverableRefusalDetail::Declaration(IdentityDeclarationError::ZeroAssetRoot),
        ),
    ]
}

/// Covers: IW-01, IW-03, PC-01, PC-02, XA-04, S42, BRANCH-REFUSAL-DETAIL-NARROW-RECOVERABLE
/// Contract: IdentityRefusalDetail::into_narrowing maps all seven non-replayed variants onto IdentityRefusalDetailNarrowing::Recoverable preserving every carried field intact.
/// Arrange: all seven non-replayed IdentityRefusalDetail variants alongside their expected IdentityRecoverableRefusalDetail counterparts.
/// Act: invoke into_narrowing() on each variant.
/// Assert: every variant narrows to IdentityRefusalDetailNarrowing::Recoverable(expected_recoverable).
#[test]
fn refusal_detail_narrows_all_non_replayed_variants_to_recoverable() {
    // Arrange
    let pairs = all_recoverable_refusal_pairs();

    // Act
    let narrowed: Vec<IdentityRefusalDetailNarrowing> = pairs
        .iter()
        .map(|(detail, _)| detail.clone().into_narrowing())
        .collect();

    // Assert
    assert_eq!(pairs.len(), 7);
    for (actual, (_, expected_recoverable)) in narrowed.into_iter().zip(pairs) {
        assert_eq!(
            actual,
            IdentityRefusalDetailNarrowing::Recoverable(expected_recoverable)
        );
    }
} // refusal_detail_narrows_all_non_replayed_variants_to_recoverable

/// Covers: XA-04, BRANCH-REFUSAL-DETAIL-NARROW-REPLAYED-FAILURE
/// Contract: IdentityRefusalDetail::into_narrowing isolates ReplayedFailure into IdentityRefusalDetailNarrowing::ReplayedFailure carrying the exact ObservedSettlementOutcome.
/// Arrange: a built ObservedSettlementOutcome wrapped in IdentityRefusalDetail::ReplayedFailure.
/// Act: invoke into_narrowing().
/// Assert: returns IdentityRefusalDetailNarrowing::ReplayedFailure(outcome) matching the input outcome verbatim.
#[test]
fn refusal_detail_narrows_replayed_failure_to_observed_settlement_outcome() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let detail = IdentityRefusalDetail::ReplayedFailure {
        outcome: outcome.clone(),
    };

    // Act
    let narrowed = detail.into_narrowing();

    // Assert
    assert_eq!(
        narrowed,
        IdentityRefusalDetailNarrowing::ReplayedFailure(outcome)
    );
} // refusal_detail_narrows_replayed_failure_to_observed_settlement_outcome

/// Covers: IW-01, IW-03, PC-01, PC-02, XA-04, S42, BRANCH-RECOVERABLE-REFUSAL-WIDEN
/// Contract: IdentityRecoverableRefusalDetail::into_refusal_detail widens every recoverable variant totally onto its exact IdentityRefusalDetail counterpart.
/// Arrange: all seven IdentityRecoverableRefusalDetail variants alongside their expected IdentityRefusalDetail values.
/// Act: invoke into_refusal_detail() on each variant.
/// Assert: every widened value equals its expected IdentityRefusalDetail verbatim.
#[test]
fn recoverable_refusal_detail_widens_all_variants_intact() {
    // Arrange
    let pairs = all_recoverable_refusal_pairs();

    // Act
    let widened: Vec<IdentityRefusalDetail> = pairs
        .iter()
        .map(|(_, recoverable)| recoverable.clone().into_refusal_detail())
        .collect();

    // Assert
    assert_eq!(pairs.len(), 7);
    for (actual, (expected_detail, _)) in widened.into_iter().zip(pairs) {
        assert_eq!(actual, expected_detail);
    }
} // recoverable_refusal_detail_widens_all_variants_intact

/// Covers: IW-01, IW-03, PC-01, PC-02, XA-04, S42, BRANCH-REFUSAL-DETAIL-DISPLAY
/// Contract: Display on IdentityRefusalDetail and IdentityRecoverableRefusalDetail formats canonical identifier spellings, ObservedSettlementOutcome metadata, or delegated IdentityDeclarationError diagnostics without emitting raw secrets.
/// Arrange: all seven recoverable/full refusal detail pairs plus one ReplayedFailure detail.
/// Act: format every variant of both enums via to_string().
/// Assert: recoverable and full variants format identically with canonical identifier spellings, Declaration delegates to IdentityDeclarationError::fmt, and ReplayedFailure renders record_version, fencing_token, and fact_kind names.
#[test]
fn refusal_detail_display_formats_canonical_spellings_and_replayed_metadata() {
    // Arrange
    let pairs = all_recoverable_refusal_pairs();
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let replayed = IdentityRefusalDetail::ReplayedFailure {
        outcome: outcome.clone(),
    };
    let declaration_msg = IdentityDeclarationError::ZeroAssetRoot.to_string();

    // Act
    let formatted_pairs: Vec<(String, String)> = pairs
        .iter()
        .map(|(detail, recoverable)| (detail.to_string(), recoverable.to_string()))
        .collect();
    let replayed_text = replayed.to_string();

    // Assert
    for (full_text, recoverable_text) in &formatted_pairs {
        assert!(!full_text.is_empty());
        assert_eq!(full_text, recoverable_text);
    }
    assert!(formatted_pairs[0].0.contains("did_document"));
    assert!(formatted_pairs[1].0.contains("escrow"));
    assert!(formatted_pairs[2].0.contains("live_lease_conflict"));
    assert!(formatted_pairs[3].0.contains("key_payload_mismatch"));
    assert!(
        formatted_pairs[4]
            .0
            .contains("already_claimed_single_use_output")
    );
    assert!(
        formatted_pairs[5]
            .0
            .contains("did_profile_forbids_private_key_and_mixed_methods")
    );
    assert!(formatted_pairs[6].0.contains(&declaration_msg));
    assert!(replayed_text.contains(outcome.record_version().name()));
    assert!(replayed_text.contains(&outcome.fencing_token().to_string()));
    assert!(replayed_text.contains(outcome.observation().fact_kind().name()));
} // refusal_detail_display_formats_canonical_spellings_and_replayed_metadata
