//! Unit tests for disposition narrowing, slot-form projections, and refusal-detail narrowing in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::CompatibilitySuiteIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactVerifierIdentifier,
    ArtifactVerifierInputFormsOverrides, ArtifactVerifierInputSlot,
    SignedArtifactBundleFormDescriptor, build_artifact_verifier_input_forms,
};

use super::interface::{
    ArtifactVerifierDisposition, ArtifactVerifierDispositionNarrowing,
    ArtifactVerifierRefusalDetail, ArtifactVerifierRefusalDetailKind,
    ArtifactVerifierRefusalDetailNarrowing, ArtifactVerifierSlotForm,
    PostOrInFlightArtifactVerifierDisposition, PreEffectArtifactVerifierDisposition,
    RecoverableArtifactVerifierRefusalDetail,
};

/// Covers: SI-04, IC-02, XA-04, XA-08, S30, BRANCH-DISPOSITION-NARROW-PRE-EFFECT
/// Contract: ValueRefusal and PreEffectFailure admit single-use recovery, narrow into ArtifactVerifierDispositionNarrowing::PreEffect, and widen losslessly via into_disposition.
/// Arrange: ValueRefusal and PreEffectFailure dispositions.
/// Act: inspect admits_single_use_recovery, narrow via into_narrowing, and widen back via PreEffectArtifactVerifierDisposition::into_disposition.
/// Assert: both dispositions return true, narrow to matching PreEffect variants, and round-trip identically.
#[test]
fn disposition_narrows_pre_effect_variants_and_widens_losslessly() {
    // Arrange
    let cases = [
        (
            "value_refusal",
            ArtifactVerifierDisposition::ValueRefusal,
            PreEffectArtifactVerifierDisposition::ValueRefusal,
        ),
        (
            "pre_effect_failure",
            ArtifactVerifierDisposition::PreEffectFailure,
            PreEffectArtifactVerifierDisposition::PreEffectFailure,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|&(name, disposition, expected_pre)| {
            (
                name,
                disposition,
                expected_pre,
                disposition.admits_single_use_recovery(),
                disposition.into_narrowing(),
                expected_pre.into_disposition(),
            )
        })
        .collect();

    // Assert
    for (name, disposition, expected_pre, admits, narrowing, widened) in results {
        assert!(admits, "case {name} (BRANCH-DISPOSITION-NARROW-PRE-EFFECT)");
        assert_eq!(
            narrowing,
            ArtifactVerifierDispositionNarrowing::PreEffect(expected_pre),
            "case {name} (BRANCH-DISPOSITION-NARROW-PRE-EFFECT)"
        );
        assert_eq!(
            widened, disposition,
            "case {name} (BRANCH-DISPOSITION-NARROW-PRE-EFFECT)"
        );
    }
} // disposition_narrows_pre_effect_variants_and_widens_losslessly

/// Covers: XA-04, S30, BRANCH-DISPOSITION-NARROW-POST-OR-IN-FLIGHT
/// Contract: SettledPostEffectFailure and AmbiguousInFlightFailure forbid single-use recovery, narrow into ArtifactVerifierDispositionNarrowing::PostOrInFlight, and widen losslessly via into_disposition.
/// Arrange: SettledPostEffectFailure and AmbiguousInFlightFailure dispositions.
/// Act: inspect admits_single_use_recovery, narrow via into_narrowing, and widen back via PostOrInFlightArtifactVerifierDisposition::into_disposition.
/// Assert: both dispositions return false, narrow to SettledPostEffect / AmbiguousInFlight, and round-trip identically.
#[test]
fn disposition_narrows_post_or_in_flight_variants_and_widens_losslessly() {
    // Arrange
    let cases = [
        (
            "settled_post_effect_failure",
            ArtifactVerifierDisposition::SettledPostEffectFailure,
            PostOrInFlightArtifactVerifierDisposition::SettledPostEffect,
        ),
        (
            "ambiguous_in_flight_failure",
            ArtifactVerifierDisposition::AmbiguousInFlightFailure,
            PostOrInFlightArtifactVerifierDisposition::AmbiguousInFlight,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|&(name, disposition, expected_post)| {
            (
                name,
                disposition,
                expected_post,
                disposition.admits_single_use_recovery(),
                disposition.into_narrowing(),
                expected_post.into_disposition(),
            )
        })
        .collect();

    // Assert
    for (name, disposition, expected_post, admits, narrowing, widened) in results {
        assert!(
            !admits,
            "case {name} (BRANCH-DISPOSITION-NARROW-POST-OR-IN-FLIGHT)"
        );
        assert_eq!(
            narrowing,
            ArtifactVerifierDispositionNarrowing::PostOrInFlight(expected_post),
            "case {name} (BRANCH-DISPOSITION-NARROW-POST-OR-IN-FLIGHT)"
        );
        assert_eq!(
            widened, disposition,
            "case {name} (BRANCH-DISPOSITION-NARROW-POST-OR-IN-FLIGHT)"
        );
    }
} // disposition_narrows_post_or_in_flight_variants_and_widens_losslessly

/// Covers: SI-04, IC-02, XA-08, S30, BRANCH-SLOT-FORM-PROJECT-REQUIRED-SLOTS
/// Contract: ArtifactVerifierSlotForm::from_input_forms projects SignedBundle, ProvenanceBundle, CompatibilitySuite, and SignerKeyCommitment into their matching typed variants whose slot() equals the input slot.
/// Arrange: built ArtifactVerifierInputForms carrying non-default Authenticode bundle and provenance forms.
/// Act: project all four required slots via ArtifactVerifierSlotForm::from_input_forms and query slot() on each result.
/// Assert: each projected variant carries its exact owning descriptor and reports the identical ArtifactVerifierInputSlot.
#[test]
fn slot_form_projects_all_required_input_slots() {
    // Arrange
    let forms = build_artifact_verifier_input_forms(ArtifactVerifierInputFormsOverrides {
        bundle_form: Some(SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary),
        provenance_form: Some(ArtifactProvenanceFormDescriptor::TimestampedCounterSignature),
        compatibility_suite_form: Some(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
        signer_commitment_form: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
        rotation_anchor_form: None,
        single_use_ticket_form: None,
    });

    // Act
    let signed_bundle =
        ArtifactVerifierSlotForm::from_input_forms(forms, ArtifactVerifierInputSlot::SignedBundle);
    let provenance = ArtifactVerifierSlotForm::from_input_forms(
        forms,
        ArtifactVerifierInputSlot::ProvenanceBundle,
    );
    let suite = ArtifactVerifierSlotForm::from_input_forms(
        forms,
        ArtifactVerifierInputSlot::CompatibilitySuite,
    );
    let signer = ArtifactVerifierSlotForm::from_input_forms(
        forms,
        ArtifactVerifierInputSlot::SignerKeyCommitment,
    );

    // Assert
    assert_eq!(
        signed_bundle,
        ArtifactVerifierSlotForm::SignedBundle {
            received_form: SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
        }
    );
    assert_eq!(
        signed_bundle.slot(),
        ArtifactVerifierInputSlot::SignedBundle
    );
    assert_eq!(
        provenance,
        ArtifactVerifierSlotForm::ProvenanceBundle {
            received_form: ArtifactProvenanceFormDescriptor::TimestampedCounterSignature,
        }
    );
    assert_eq!(
        provenance.slot(),
        ArtifactVerifierInputSlot::ProvenanceBundle
    );
    assert_eq!(
        suite,
        ArtifactVerifierSlotForm::CompatibilitySuite {
            received_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        }
    );
    assert_eq!(suite.slot(), ArtifactVerifierInputSlot::CompatibilitySuite);
    assert_eq!(
        signer,
        ArtifactVerifierSlotForm::SignerKeyCommitment {
            received_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        }
    );
    assert_eq!(
        signer.slot(),
        ArtifactVerifierInputSlot::SignerKeyCommitment
    );
} // slot_form_projects_all_required_input_slots

/// Covers: XA-04, XA-08, S30, BRANCH-SLOT-FORM-PROJECT-OPTIONAL-SLOTS
/// Contract: ArtifactVerifierSlotForm::from_input_forms projects RotationAnchor and SingleUseTicket across both None and Some descriptors (including public and secret-backed SingleUseFormDescriptor).
/// Arrange: three ArtifactVerifierInputForms fixtures covering None optional slots, Some rotated PqKeyCommitment + public ticket, and Some initial PqKeyCommitment + secret-backed VerificationSecret ticket.
/// Act: project RotationAnchor and SingleUseTicket via ArtifactVerifierSlotForm::from_input_forms and query slot() on each result.
/// Assert: each projected variant preserves exact None/Some descriptors and reports RotationAnchor or SingleUseTicket.
#[test]
fn slot_form_projects_optional_rotation_anchor_and_single_use_ticket_slots() {
    // Arrange
    let absent_forms = build_artifact_verifier_input_forms(ArtifactVerifierInputFormsOverrides {
        rotation_anchor_form: Some(None),
        single_use_ticket_form: Some(None),
        ..Default::default()
    });
    let public_forms = build_artifact_verifier_input_forms(ArtifactVerifierInputFormsOverrides {
        rotation_anchor_form: Some(Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)),
        single_use_ticket_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 32,
        })),
        ..Default::default()
    });
    let secret_forms = build_artifact_verifier_input_forms(ArtifactVerifierInputFormsOverrides {
        rotation_anchor_form: Some(Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor)),
        single_use_ticket_form: Some(Some(SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 32,
            },
        })),
        ..Default::default()
    });

    // Act
    let absent_anchor = ArtifactVerifierSlotForm::from_input_forms(
        absent_forms,
        ArtifactVerifierInputSlot::RotationAnchor,
    );
    let absent_ticket = ArtifactVerifierSlotForm::from_input_forms(
        absent_forms,
        ArtifactVerifierInputSlot::SingleUseTicket,
    );
    let rotated_anchor = ArtifactVerifierSlotForm::from_input_forms(
        public_forms,
        ArtifactVerifierInputSlot::RotationAnchor,
    );
    let public_ticket = ArtifactVerifierSlotForm::from_input_forms(
        public_forms,
        ArtifactVerifierInputSlot::SingleUseTicket,
    );
    let initial_anchor = ArtifactVerifierSlotForm::from_input_forms(
        secret_forms,
        ArtifactVerifierInputSlot::RotationAnchor,
    );
    let secret_ticket = ArtifactVerifierSlotForm::from_input_forms(
        secret_forms,
        ArtifactVerifierInputSlot::SingleUseTicket,
    );

    // Assert
    assert_eq!(
        absent_anchor,
        ArtifactVerifierSlotForm::RotationAnchor {
            received_form: None,
        }
    );
    assert_eq!(
        absent_anchor.slot(),
        ArtifactVerifierInputSlot::RotationAnchor
    );
    assert_eq!(
        absent_ticket,
        ArtifactVerifierSlotForm::SingleUseTicket {
            received_form: None,
        }
    );
    assert_eq!(
        absent_ticket.slot(),
        ArtifactVerifierInputSlot::SingleUseTicket
    );
    assert_eq!(
        rotated_anchor,
        ArtifactVerifierSlotForm::RotationAnchor {
            received_form: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        }
    );
    assert_eq!(
        rotated_anchor.slot(),
        ArtifactVerifierInputSlot::RotationAnchor
    );
    assert_eq!(
        public_ticket,
        ArtifactVerifierSlotForm::SingleUseTicket {
            received_form: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 32,
            }),
        }
    );
    assert_eq!(
        public_ticket.slot(),
        ArtifactVerifierInputSlot::SingleUseTicket
    );
    assert_eq!(
        initial_anchor,
        ArtifactVerifierSlotForm::RotationAnchor {
            received_form: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        }
    );
    assert_eq!(
        initial_anchor.slot(),
        ArtifactVerifierInputSlot::RotationAnchor
    );
    assert_eq!(
        secret_ticket,
        ArtifactVerifierSlotForm::SingleUseTicket {
            received_form: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: 32,
                },
            }),
        }
    );
    assert_eq!(
        secret_ticket.slot(),
        ArtifactVerifierInputSlot::SingleUseTicket
    );
} // slot_form_projects_optional_rotation_anchor_and_single_use_ticket_slots

/// Covers: SI-04, IC-02, XA-04, XA-08, S30, BRANCH-REFUSAL-DETAIL-NARROW-RECOVERABLE
/// Contract: ReceiptFormRefusal (with Some or None verifier), UnselectedIdentifier, LiveLeaseConflict, and KeyPayloadMismatch classify as recoverable for unconsumed single-use tickets, expose exact kind and verifier, and round-trip through RecoverableArtifactVerifierRefusalDetail.
/// Arrange: all five recoverable refusal-detail configurations.
/// Act: evaluate kind(), admits_unconsumed_single_use_ticket(), verifier(), into_narrowing(), and RecoverableArtifactVerifierRefusalDetail::{kind, verifier, into_refusal_detail}.
/// Assert: every variant returns true for single-use admission, exact kind and verifier, narrows into Recoverable, and widens identically.
#[test]
fn refusal_detail_narrows_recoverable_variants_and_widens_losslessly() {
    // Arrange
    let slot_form = ArtifactVerifierSlotForm::SignedBundle {
        received_form: SignedArtifactBundleFormDescriptor::AppleNotarizedTicket,
    };
    let cases = [
        (
            "receipt_form_with_verifier",
            ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                slot_form,
            },
            ArtifactVerifierRefusalDetailKind::ReceiptForm,
            Some(ArtifactVerifierIdentifier::AppleNotarization),
            RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                slot_form,
            },
        ),
        (
            "receipt_form_without_verifier",
            ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                verifier: None,
                slot_form,
            },
            ArtifactVerifierRefusalDetailKind::ReceiptForm,
            None,
            RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                verifier: None,
                slot_form,
            },
        ),
        (
            "unselected_identifier",
            ArtifactVerifierRefusalDetail::UnselectedIdentifier {
                identifier: ArtifactVerifierIdentifier::Authenticode,
            },
            ArtifactVerifierRefusalDetailKind::UnselectedIdentifier,
            Some(ArtifactVerifierIdentifier::Authenticode),
            RecoverableArtifactVerifierRefusalDetail::UnselectedIdentifier {
                identifier: ArtifactVerifierIdentifier::Authenticode,
            },
        ),
        (
            "live_lease_conflict",
            ArtifactVerifierRefusalDetail::LiveLeaseConflict,
            ArtifactVerifierRefusalDetailKind::LiveLeaseConflict,
            None,
            RecoverableArtifactVerifierRefusalDetail::LiveLeaseConflict,
        ),
        (
            "key_payload_mismatch",
            ArtifactVerifierRefusalDetail::KeyPayloadMismatch,
            ArtifactVerifierRefusalDetailKind::KeyPayloadMismatch,
            None,
            RecoverableArtifactVerifierRefusalDetail::KeyPayloadMismatch,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(name, detail, expected_kind, expected_verifier, expected_recoverable)| {
                let original_detail = detail.clone();
                let kind = detail.kind();
                let kind_admits = kind.admits_unconsumed_single_use_ticket();
                let detail_admits = detail.admits_unconsumed_single_use_ticket();
                let verifier = detail.verifier();
                let recoverable_kind = expected_recoverable.kind();
                let recoverable_verifier = expected_recoverable.verifier();
                let widened = expected_recoverable.into_refusal_detail();
                let narrowed = detail.into_narrowing();
                (
                    name,
                    original_detail,
                    expected_kind,
                    expected_verifier,
                    expected_recoverable,
                    kind,
                    kind_admits,
                    detail_admits,
                    verifier,
                    recoverable_kind,
                    recoverable_verifier,
                    widened,
                    narrowed,
                )
            },
        )
        .collect();

    // Assert
    for (
        name,
        original_detail,
        expected_kind,
        expected_verifier,
        expected_recoverable,
        kind,
        kind_admits,
        detail_admits,
        verifier,
        recoverable_kind,
        recoverable_verifier,
        widened,
        narrowed,
    ) in results
    {
        assert_eq!(
            kind, expected_kind,
            "case {name} (BRANCH-REFUSAL-DETAIL-NARROW-RECOVERABLE)"
        );
        assert!(
            kind_admits,
            "case {name} (BRANCH-REFUSAL-DETAIL-NARROW-RECOVERABLE)"
        );
        assert!(
            detail_admits,
            "case {name} (BRANCH-REFUSAL-DETAIL-NARROW-RECOVERABLE)"
        );
        assert_eq!(
            verifier, expected_verifier,
            "case {name} (BRANCH-REFUSAL-DETAIL-NARROW-RECOVERABLE)"
        );
        assert_eq!(
            recoverable_kind, expected_kind,
            "case {name} (BRANCH-REFUSAL-DETAIL-NARROW-RECOVERABLE)"
        );
        assert_eq!(
            recoverable_verifier, expected_verifier,
            "case {name} (BRANCH-REFUSAL-DETAIL-NARROW-RECOVERABLE)"
        );
        assert_eq!(
            widened, original_detail,
            "case {name} (BRANCH-REFUSAL-DETAIL-NARROW-RECOVERABLE)"
        );
        assert_eq!(
            narrowed,
            ArtifactVerifierRefusalDetailNarrowing::Recoverable(expected_recoverable),
            "case {name} (BRANCH-REFUSAL-DETAIL-NARROW-RECOVERABLE)"
        );
    }
} // refusal_detail_narrows_recoverable_variants_and_widens_losslessly

/// Covers: XA-04, S30, BRANCH-REFUSAL-DETAIL-NARROW-NON-RECOVERABLE
/// Contract: ReplayedFailure and AlreadyClaimedSingleUseOutput classify as non-recoverable for fresh single-use tickets, report None verifier, and narrow into ReplayedSettlement(outcome) or AlreadyClaimedOutput.
/// Arrange: ReplayedFailure carrying a built ObservedSettlementOutcome and AlreadyClaimedSingleUseOutput.
/// Act: evaluate kind(), admits_unconsumed_single_use_ticket(), verifier(), and into_narrowing() on both variants.
/// Assert: both return false for single-use admission, None for verifier(), and narrow into ReplayedSettlement(outcome) and AlreadyClaimedOutput.
#[test]
fn refusal_detail_narrows_non_recoverable_variants_without_ticket_admission() {
    // Arrange
    let replayed = ArtifactVerifierRefusalDetail::ReplayedFailure {
        outcome: build_observed_settlement_outcome(
            ObservedSettlementOutcomeConstructorParamsOverrides::default(),
        ),
    };
    let claimed = ArtifactVerifierRefusalDetail::AlreadyClaimedSingleUseOutput;

    // Act
    let replayed_kind = replayed.kind();
    let replayed_admits = replayed.admits_unconsumed_single_use_ticket();
    let replayed_verifier = replayed.verifier();
    let replayed_narrowed = replayed.into_narrowing();
    let claimed_kind = claimed.kind();
    let claimed_admits = claimed.admits_unconsumed_single_use_ticket();
    let claimed_verifier = claimed.verifier();
    let claimed_narrowed = claimed.into_narrowing();

    // Assert
    assert_eq!(
        replayed_kind,
        ArtifactVerifierRefusalDetailKind::ReplayedFailure
    );
    assert!(!replayed_kind.admits_unconsumed_single_use_ticket());
    assert!(!replayed_admits);
    assert_eq!(replayed_verifier, None);
    assert_eq!(
        replayed_narrowed,
        ArtifactVerifierRefusalDetailNarrowing::ReplayedSettlement(
            build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            )
        )
    );
    assert_eq!(
        claimed_kind,
        ArtifactVerifierRefusalDetailKind::AlreadyClaimedOutput
    );
    assert!(!claimed_kind.admits_unconsumed_single_use_ticket());
    assert!(!claimed_admits);
    assert_eq!(claimed_verifier, None);
    assert_eq!(
        claimed_narrowed,
        ArtifactVerifierRefusalDetailNarrowing::AlreadyClaimedOutput
    );
} // refusal_detail_narrows_non_recoverable_variants_without_ticket_admission
