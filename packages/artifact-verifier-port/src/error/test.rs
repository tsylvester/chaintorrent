//! Unit tests for closed-set ordering, identifier spellings and wire codes, boundary admissions, and parameterized closed-sum ordering in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::CompatibilitySuiteIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactVerifierIdentifier,
    SignedArtifactBundleFormDescriptor,
};

use super::interface::{
    ArtifactVerifierDisposition, ArtifactVerifierDispositionNarrowing,
    ArtifactVerifierErrorAdmissionError, ArtifactVerifierErrorDomain,
    ArtifactVerifierRecoveryAction, ArtifactVerifierRefusalDetailKind,
    ArtifactVerifierSingleUseGuardReason, ArtifactVerifierSlotForm,
    PostOrInFlightArtifactVerifierDisposition, PreEffectArtifactVerifierDisposition,
    RecoverableArtifactVerifierRefusalDetail,
};

fn assert_closed_set_order_and_wire_codes<T>(
    all: &[T],
    wire_code_of: fn(T) -> u8,
    name_of: fn(T) -> &'static str,
    domain: ArtifactVerifierErrorDomain,
    try_from_name: fn(&str) -> Result<T, ArtifactVerifierErrorAdmissionError>,
    try_from_wire_code: fn(u8) -> Result<T, ArtifactVerifierErrorAdmissionError>,
) where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = ArtifactVerifierErrorAdmissionError>
        + TryFrom<u8, Error = ArtifactVerifierErrorAdmissionError>,
{
    let ordered: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);

    let mut seen_names = BTreeSet::new();
    for (idx, variant) in all.iter().copied().enumerate() {
        let code = wire_code_of(variant);
        assert!(code >= 1_u8);
        if let Some(prev) = idx.checked_sub(1).and_then(|p| all.get(p).copied()) {
            assert!(prev < variant);
            assert!(wire_code_of(prev) < code);
        }
        let spelling = name_of(variant);
        assert!(seen_names.insert(spelling));
        assert_eq!(try_from_name(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!(try_from_wire_code(code), Ok(variant));
        assert_eq!(T::try_from(code), Ok(variant));
    }

    assert_eq!(
        try_from_name("unrecognized_spelling"),
        Err(
            ArtifactVerifierErrorAdmissionError::UnrecognizedIdentifierName {
                domain,
                unrecognized_name: "unrecognized_spelling".to_owned(),
            }
        )
    );
    assert_eq!(
        T::try_from("unrecognized_spelling"),
        Err(
            ArtifactVerifierErrorAdmissionError::UnrecognizedIdentifierName {
                domain,
                unrecognized_name: "unrecognized_spelling".to_owned(),
            }
        )
    );
    assert_eq!(
        try_from_wire_code(0_u8),
        Err(ArtifactVerifierErrorAdmissionError::InvalidWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        T::try_from(0_u8),
        Err(ArtifactVerifierErrorAdmissionError::InvalidWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        try_from_wire_code(u8::MAX),
        Err(ArtifactVerifierErrorAdmissionError::InvalidWireCode {
            domain,
            wire_code: u8::MAX,
        })
    );
    assert_eq!(
        T::try_from(u8::MAX),
        Err(ArtifactVerifierErrorAdmissionError::InvalidWireCode {
            domain,
            wire_code: u8::MAX,
        })
    );
}

/// Covers: SI-04, IC-02, XA-04, XA-08, S30, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-WIRE-CODE-ADMIT-KNOWN, BRANCH-WIRE-CODE-REFUSE-UNKNOWN
/// Contract: every parameterless closed identifier maintains strictly ascending ALL, Ord, and nonzero wire_code order, distinct snake-case spellings, round-tripping try_from_name / try_from_wire_code / TryFrom, and fail-closed refusals on unknown names and 0_u8 / out-of-range wire codes.
/// Arrange: all six parameterless closed identifier ALL arrays and their canonical spelling/wire-code tables.
/// Act: verify ALL/BTreeSet order, spellings, wire codes, admissions, and boundary refusals across all six closed sets.
/// Assert: every closed set matches its declared spellings and wire codes 1..=N and refuses unknown names, 0_u8, and 255_u8 with exact domain-tagged ArtifactVerifierErrorAdmissionError values.
#[test]
fn closed_identifiers_enforce_ascending_order_spellings_wire_codes_and_fail_closed_admissions() {
    // Arrange
    let expected_domains = [
        ("domain", 1_u8),
        ("disposition", 2_u8),
        ("pre_effect_disposition", 3_u8),
        ("post_or_in_flight_disposition", 4_u8),
        ("recovery_action", 5_u8),
        ("refusal_detail_kind", 6_u8),
    ];
    let expected_dispositions = [
        ("value_refusal", 1_u8),
        ("pre_effect_failure", 2_u8),
        ("settled_post_effect_failure", 3_u8),
        ("ambiguous_in_flight_failure", 4_u8),
    ];
    let expected_pre_effect = [("value_refusal", 1_u8), ("pre_effect_failure", 2_u8)];
    let expected_post_or_in_flight = [("settled_post_effect", 1_u8), ("ambiguous_in_flight", 2_u8)];
    let expected_recovery_actions = [
        ("fetch_authentic_compatible_artifact", 1_u8),
        ("verify_configuration_and_retry", 2_u8),
        ("await_active_lease", 3_u8),
        ("issue_fresh_execution_key", 4_u8),
        ("inspect_recorded_settlement", 5_u8),
    ];
    let expected_refusal_kinds = [
        ("receipt_form", 1_u8),
        ("unselected_identifier", 2_u8),
        ("replayed_failure", 3_u8),
        ("live_lease_conflict", 4_u8),
        ("key_payload_mismatch", 5_u8),
        ("already_claimed_output", 6_u8),
    ];

    // Act
    assert_closed_set_order_and_wire_codes(
        &ArtifactVerifierErrorDomain::ALL,
        ArtifactVerifierErrorDomain::wire_code,
        ArtifactVerifierErrorDomain::name,
        ArtifactVerifierErrorDomain::Domain,
        ArtifactVerifierErrorDomain::try_from_name,
        ArtifactVerifierErrorDomain::try_from_wire_code,
    );
    assert_closed_set_order_and_wire_codes(
        &ArtifactVerifierDisposition::ALL,
        ArtifactVerifierDisposition::wire_code,
        ArtifactVerifierDisposition::name,
        ArtifactVerifierErrorDomain::Disposition,
        ArtifactVerifierDisposition::try_from_name,
        ArtifactVerifierDisposition::try_from_wire_code,
    );
    assert_closed_set_order_and_wire_codes(
        &PreEffectArtifactVerifierDisposition::ALL,
        PreEffectArtifactVerifierDisposition::wire_code,
        PreEffectArtifactVerifierDisposition::name,
        ArtifactVerifierErrorDomain::PreEffectDisposition,
        PreEffectArtifactVerifierDisposition::try_from_name,
        PreEffectArtifactVerifierDisposition::try_from_wire_code,
    );
    assert_closed_set_order_and_wire_codes(
        &PostOrInFlightArtifactVerifierDisposition::ALL,
        PostOrInFlightArtifactVerifierDisposition::wire_code,
        PostOrInFlightArtifactVerifierDisposition::name,
        ArtifactVerifierErrorDomain::PostOrInFlightDisposition,
        PostOrInFlightArtifactVerifierDisposition::try_from_name,
        PostOrInFlightArtifactVerifierDisposition::try_from_wire_code,
    );
    assert_closed_set_order_and_wire_codes(
        &ArtifactVerifierRecoveryAction::ALL,
        ArtifactVerifierRecoveryAction::wire_code,
        ArtifactVerifierRecoveryAction::name,
        ArtifactVerifierErrorDomain::RecoveryAction,
        ArtifactVerifierRecoveryAction::try_from_name,
        ArtifactVerifierRecoveryAction::try_from_wire_code,
    );
    assert_closed_set_order_and_wire_codes(
        &ArtifactVerifierRefusalDetailKind::ALL,
        ArtifactVerifierRefusalDetailKind::wire_code,
        ArtifactVerifierRefusalDetailKind::name,
        ArtifactVerifierErrorDomain::RefusalDetailKind,
        ArtifactVerifierRefusalDetailKind::try_from_name,
        ArtifactVerifierRefusalDetailKind::try_from_wire_code,
    );

    // Assert
    assert_eq!(
        ArtifactVerifierErrorDomain::ALL.map(|v| (v.name(), v.wire_code())),
        expected_domains
    );
    assert_eq!(
        ArtifactVerifierDisposition::ALL.map(|v| (v.name(), v.wire_code())),
        expected_dispositions
    );
    assert_eq!(
        PreEffectArtifactVerifierDisposition::ALL.map(|v| (v.name(), v.wire_code())),
        expected_pre_effect
    );
    assert_eq!(
        PostOrInFlightArtifactVerifierDisposition::ALL.map(|v| (v.name(), v.wire_code())),
        expected_post_or_in_flight
    );
    assert_eq!(
        ArtifactVerifierRecoveryAction::ALL.map(|v| (v.name(), v.wire_code())),
        expected_recovery_actions
    );
    assert_eq!(
        ArtifactVerifierRefusalDetailKind::ALL.map(|v| (v.name(), v.wire_code())),
        expected_refusal_kinds
    );
} // closed_identifiers_enforce_ascending_order_spellings_wire_codes_and_fail_closed_admissions

/// Covers: SI-04, IC-02, XA-04, XA-08, S30, BRANCH-CLOSED-SET-ORDER
/// Contract: parameterized closed sums order deterministically by declaration order then carried fields in BTreeSet iteration.
/// Arrange: distinct variants of ArtifactVerifierDispositionNarrowing, ArtifactVerifierSlotForm, RecoverableArtifactVerifierRefusalDetail, and ArtifactVerifierSingleUseGuardReason.
/// Act: insert each group in reverse order into a BTreeSet and collect into vectors.
/// Assert: BTreeSet iteration matches canonical declaration and field order strictly across all four parameterized closed sums.
#[test]
fn parameterized_closed_sums_order_deterministically_by_variant_and_fields() {
    // Arrange
    let narrowings = [
        ArtifactVerifierDispositionNarrowing::PreEffect(
            PreEffectArtifactVerifierDisposition::ValueRefusal,
        ),
        ArtifactVerifierDispositionNarrowing::PreEffect(
            PreEffectArtifactVerifierDisposition::PreEffectFailure,
        ),
        ArtifactVerifierDispositionNarrowing::PostOrInFlight(
            PostOrInFlightArtifactVerifierDisposition::SettledPostEffect,
        ),
        ArtifactVerifierDispositionNarrowing::PostOrInFlight(
            PostOrInFlightArtifactVerifierDisposition::AmbiguousInFlight,
        ),
    ];
    let slot_forms = [
        ArtifactVerifierSlotForm::SignedBundle {
            received_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
        },
        ArtifactVerifierSlotForm::SignedBundle {
            received_form: SignedArtifactBundleFormDescriptor::AppleNotarizedTicket,
        },
        ArtifactVerifierSlotForm::ProvenanceBundle {
            received_form: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
        },
        ArtifactVerifierSlotForm::CompatibilitySuite {
            received_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        },
        ArtifactVerifierSlotForm::SignerKeyCommitment {
            received_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        },
        ArtifactVerifierSlotForm::RotationAnchor {
            received_form: None,
        },
        ArtifactVerifierSlotForm::RotationAnchor {
            received_form: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        },
        ArtifactVerifierSlotForm::SingleUseTicket {
            received_form: None,
        },
        ArtifactVerifierSlotForm::SingleUseTicket {
            received_form: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 32,
            }),
        },
    ];
    let recoverable_details = [
        RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
            verifier: None,
            slot_form: slot_forms[0],
        },
        RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
            verifier: Some(ArtifactVerifierIdentifier::Sigstore),
            slot_form: slot_forms[0],
        },
        RecoverableArtifactVerifierRefusalDetail::UnselectedIdentifier {
            identifier: ArtifactVerifierIdentifier::Sigstore,
        },
        RecoverableArtifactVerifierRefusalDetail::UnselectedIdentifier {
            identifier: ArtifactVerifierIdentifier::AppleNotarization,
        },
        RecoverableArtifactVerifierRefusalDetail::LiveLeaseConflict,
        RecoverableArtifactVerifierRefusalDetail::KeyPayloadMismatch,
    ];
    let guard_reasons = [
        ArtifactVerifierSingleUseGuardReason::PostOrInFlightDisposition {
            disposition: PostOrInFlightArtifactVerifierDisposition::SettledPostEffect,
        },
        ArtifactVerifierSingleUseGuardReason::PostOrInFlightDisposition {
            disposition: PostOrInFlightArtifactVerifierDisposition::AmbiguousInFlight,
        },
        ArtifactVerifierSingleUseGuardReason::NonRecoverableRefusalDetail {
            detail_kind: ArtifactVerifierRefusalDetailKind::ReplayedFailure,
        },
        ArtifactVerifierSingleUseGuardReason::NonRecoverableRefusalDetail {
            detail_kind: ArtifactVerifierRefusalDetailKind::AlreadyClaimedOutput,
        },
    ];

    // Act
    let sorted_narrowings: Vec<_> = narrowings
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_slot_forms: Vec<_> = slot_forms
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_recoverable: Vec<_> = recoverable_details
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_reasons: Vec<_> = guard_reasons
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(sorted_narrowings.as_slice(), &narrowings);
    assert_eq!(sorted_slot_forms.as_slice(), &slot_forms);
    assert_eq!(sorted_recoverable.as_slice(), &recoverable_details);
    assert_eq!(sorted_reasons.as_slice(), &guard_reasons);
} // parameterized_closed_sums_order_deterministically_by_variant_and_fields
