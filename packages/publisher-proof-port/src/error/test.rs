//! Unit tests for closed-set ordering, identifier spellings/wire codes, retry policy, refusal-detail recovery actions, and secret-free refusal Display formatting in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_fencing_token, build_observed_service_settlement, build_observed_settlement_outcome,
};
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::declaration::{
    PackageProvenanceAvailability, PublisherProofDeclarationError,
    PublisherProofEvidenceFormDescriptor, PublisherProofIdentifier, PublisherProofInputSlot,
    PublisherProofPurpose, PublisherProofVerdictFormDescriptor, SigstoreTransparencyPolicy,
};

use super::{
    PublisherProofDisposition, PublisherProofErrorCauseKind, PublisherProofRecoveryAction,
    PublisherProofRefusalDetail,
};

fn assert_strictly_ascending_closed_set<T: Copy + Ord + std::fmt::Debug>(
    all: &[T],
    wire_code: fn(T) -> u8,
) {
    assert!(!all.is_empty());
    let mut prev_code = 0_u8;
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(wire_code(pair[0]) < wire_code(pair[1]));
    }
    for &item in all {
        let code = wire_code(item);
        assert!(code > prev_code);
        prev_code = code;
    }
    let set: BTreeSet<T> = all.iter().rev().copied().collect();
    let ordered: Vec<T> = set.into_iter().collect();
    assert_eq!(ordered.as_slice(), all);
}

/// Covers: XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: PublisherProofDisposition, PublisherProofRecoveryAction, and PublisherProofErrorCauseKind rank in strictly ascending ALL and nonzero wire_code order matching BTreeSet iteration.
/// Arrange: ALL arrays for PublisherProofDisposition, PublisherProofRecoveryAction, and PublisherProofErrorCauseKind.
/// Act: compare adjacent variants via Ord and wire_code, and round-trip reversed iterators through BTreeSet.
/// Assert: every closed set has strictly ascending Ord and nonzero wire codes and matches BTreeSet iteration order identically.
#[test]
fn closed_set_all_arrays_follow_strictly_ascending_ord_and_wire_code_order() {
    // Arrange
    let dispositions = &PublisherProofDisposition::ALL;
    let recovery_actions = &PublisherProofRecoveryAction::ALL;
    let cause_kinds = &PublisherProofErrorCauseKind::ALL;

    // Act
    let dispositions_ordered: Vec<PublisherProofDisposition> = dispositions
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let recovery_ordered: Vec<PublisherProofRecoveryAction> = recovery_actions
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cause_kinds_ordered: Vec<PublisherProofErrorCauseKind> = cause_kinds
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(dispositions_ordered.as_slice(), dispositions);
    assert_eq!(recovery_ordered.as_slice(), recovery_actions);
    assert_eq!(cause_kinds_ordered.as_slice(), cause_kinds);
    assert_strictly_ascending_closed_set(dispositions, PublisherProofDisposition::wire_code);
    assert_strictly_ascending_closed_set(recovery_actions, PublisherProofRecoveryAction::wire_code);
    assert_strictly_ascending_closed_set(cause_kinds, PublisherProofErrorCauseKind::wire_code);
} // closed_set_all_arrays_follow_strictly_ascending_ord_and_wire_code_order

/// Covers: XA-04, BRANCH-DISPOSITION-SPELLING-AND-CODE
/// Contract: every closed PublisherProofDisposition variant maps to its exact canonical lowercase snake-case spelling and distinct nonzero wire code 1_u8..=4_u8.
/// Arrange: expected (variant, spelling, wire_code) table covering all four PublisherProofDisposition variants.
/// Act: invoke name() and wire_code() on each variant.
/// Assert: ALL matches the table order and every variant returns its exact expected spelling and nonzero wire code.
#[test]
fn disposition_name_and_wire_code_match_canonical_table() {
    // Arrange
    let expected = [
        (
            PublisherProofDisposition::ValueRefusal,
            "value_refusal",
            1_u8,
        ),
        (
            PublisherProofDisposition::PreEffectFailure,
            "pre_effect_failure",
            2_u8,
        ),
        (
            PublisherProofDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
            3_u8,
        ),
        (
            PublisherProofDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
            4_u8,
        ),
    ];

    // Act
    let actual: Vec<(PublisherProofDisposition, &'static str, u8)> = PublisherProofDisposition::ALL
        .iter()
        .copied()
        .map(|variant| (variant, variant.name(), variant.wire_code()))
        .collect();

    // Assert
    assert_eq!(actual.as_slice(), &expected);
} // disposition_name_and_wire_code_match_canonical_table

/// Covers: XA-04, BRANCH-DISPOSITION-SAFE-RETRY-ADMITTED
/// Contract: PublisherProofDisposition::allows_safe_retry returns true for PreEffectFailure.
/// Arrange: PublisherProofDisposition::PreEffectFailure.
/// Act: invoke allows_safe_retry().
/// Assert: returns true.
#[test]
fn disposition_allows_safe_retry_returns_true_for_pre_effect_failure() {
    // Arrange
    let disposition = PublisherProofDisposition::PreEffectFailure;

    // Act
    let allowed = disposition.allows_safe_retry();

    // Assert
    assert!(allowed);
} // disposition_allows_safe_retry_returns_true_for_pre_effect_failure

/// Covers: XA-04, BRANCH-DISPOSITION-SAFE-RETRY-REFUSED
/// Contract: PublisherProofDisposition::allows_safe_retry returns false for ValueRefusal, SettledPostEffectFailure, and AmbiguousInFlightFailure.
/// Arrange: the three non-pre-effect PublisherProofDisposition variants.
/// Act: invoke allows_safe_retry() on each variant.
/// Assert: every non-pre-effect disposition returns false.
#[test]
fn disposition_allows_safe_retry_refuses_non_pre_effect_dispositions() {
    // Arrange
    let refused = [
        PublisherProofDisposition::ValueRefusal,
        PublisherProofDisposition::SettledPostEffectFailure,
        PublisherProofDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    let results: Vec<bool> = refused
        .iter()
        .copied()
        .map(PublisherProofDisposition::allows_safe_retry)
        .collect();

    // Assert
    assert_eq!(results, vec![false, false, false]);
} // disposition_allows_safe_retry_refuses_non_pre_effect_dispositions

/// Covers: XA-04, BRANCH-RECOVERY-ACTION-SPELLING-AND-CODE
/// Contract: every closed PublisherProofRecoveryAction variant maps to its exact canonical lowercase snake-case spelling and distinct nonzero wire code 1_u8..=6_u8.
/// Arrange: expected (variant, spelling, wire_code) table covering all six PublisherProofRecoveryAction variants.
/// Act: invoke name() and wire_code() on each variant in PublisherProofRecoveryAction::ALL.
/// Assert: ALL matches the table order and every variant returns its exact expected spelling and nonzero wire code.
#[test]
fn recovery_action_name_and_wire_code_match_canonical_table() {
    // Arrange
    let expected = [
        (
            PublisherProofRecoveryAction::ReauthenticateAndResubmitProof,
            "reauthenticate_and_resubmit_proof",
            1_u8,
        ),
        (
            PublisherProofRecoveryAction::ProvideStrongerProvenanceProof,
            "provide_stronger_provenance_proof",
            2_u8,
        ),
        (
            PublisherProofRecoveryAction::CorrectAuthorityPosture,
            "correct_authority_posture",
            3_u8,
        ),
        (
            PublisherProofRecoveryAction::ReconcilePlanAndFormContract,
            "reconcile_plan_and_form_contract",
            4_u8,
        ),
        (
            PublisherProofRecoveryAction::RetrySafelyWithBackoff,
            "retry_safely_with_backoff",
            5_u8,
        ),
        (
            PublisherProofRecoveryAction::InspectSettledOutcomeAndEscalate,
            "inspect_settled_outcome_and_escalate",
            6_u8,
        ),
    ];

    // Act
    let actual: Vec<(PublisherProofRecoveryAction, &'static str, u8)> =
        PublisherProofRecoveryAction::ALL
            .iter()
            .copied()
            .map(|variant| (variant, variant.name(), variant.wire_code()))
            .collect();

    // Assert
    assert_eq!(actual.as_slice(), &expected);
} // recovery_action_name_and_wire_code_match_canonical_table

/// Covers: XA-04, BRANCH-CAUSE-KIND-SPELLING-AND-CODE
/// Contract: PublisherProofErrorCauseKind maps MemberSource to "member_source"/1_u8 and RefusalDetail to "refusal_detail"/2_u8.
/// Arrange: expected (variant, spelling, wire_code) table covering both PublisherProofErrorCauseKind variants.
/// Act: invoke name() and wire_code() on each variant in PublisherProofErrorCauseKind::ALL.
/// Assert: ALL matches the table order and both variants return their exact expected spelling and wire code.
#[test]
fn cause_kind_name_and_wire_code_match_canonical_table() {
    // Arrange
    let expected = [
        (
            PublisherProofErrorCauseKind::MemberSource,
            "member_source",
            1_u8,
        ),
        (
            PublisherProofErrorCauseKind::RefusalDetail,
            "refusal_detail",
            2_u8,
        ),
    ];

    // Act
    let actual: Vec<(PublisherProofErrorCauseKind, &'static str, u8)> =
        PublisherProofErrorCauseKind::ALL
            .iter()
            .copied()
            .map(|variant| (variant, variant.name(), variant.wire_code()))
            .collect();

    // Assert
    assert_eq!(actual.as_slice(), &expected);
} // cause_kind_name_and_wire_code_match_canonical_table

/// Covers: PC-01, PC-03, XA-04, BRANCH-REFUSAL-RECOVERY-STRONGER-PROVENANCE
/// Contract: InsufficientProofStrength and ProvenanceRequired map to ProvideStrongerProvenanceProof.
/// Arrange: InsufficientProofStrength and ProvenanceRequired refusal details.
/// Act: invoke recovery_action() on both variants.
/// Assert: both return PublisherProofRecoveryAction::ProvideStrongerProvenanceProof.
#[test]
fn refusal_detail_recovery_action_for_strength_and_provenance_refusals() {
    // Arrange
    let insufficient = PublisherProofRefusalDetail::InsufficientProofStrength {
        minimum_proof_class: ClaimProofClassIdentifier::Provenance,
        presented_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
    };
    let provenance_required = PublisherProofRefusalDetail::ProvenanceRequired {
        availability: PackageProvenanceAvailability::Available,
        presented_identifier: PublisherProofIdentifier::MaintainerOauth,
    };

    // Act
    let insufficient_action = insufficient.recovery_action();
    let provenance_action = provenance_required.recovery_action();

    // Assert
    assert_eq!(
        insufficient_action,
        PublisherProofRecoveryAction::ProvideStrongerProvenanceProof
    );
    assert_eq!(
        provenance_action,
        PublisherProofRecoveryAction::ProvideStrongerProvenanceProof
    );
} // refusal_detail_recovery_action_for_strength_and_provenance_refusals

/// Covers: PC-01, PC-02, XA-04, BRANCH-REFUSAL-RECOVERY-AUTHORITY-POSTURE
/// Contract: AuthorityPostureMismatch maps to CorrectAuthorityPosture.
/// Arrange: AuthorityPostureMismatch pairing ExplicitPublishing with FirstFinderEscrow.
/// Act: invoke recovery_action().
/// Assert: returns PublisherProofRecoveryAction::CorrectAuthorityPosture.
#[test]
fn refusal_detail_recovery_action_for_authority_posture_mismatch() {
    // Arrange
    let detail = PublisherProofRefusalDetail::AuthorityPostureMismatch {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        expected_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        actual_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
    };

    // Act
    let action = detail.recovery_action();

    // Assert
    assert_eq!(
        action,
        PublisherProofRecoveryAction::CorrectAuthorityPosture
    );
} // refusal_detail_recovery_action_for_authority_posture_mismatch

/// Covers: XA-04, BRANCH-REFUSAL-RECOVERY-PLAN-AND-FORM
/// Contract: ReceiptFormRefusal, UnselectedIdentifier, KeyPayloadMismatch, AlreadyClaimedSingleUseOutput, and EmittedVerdictFormMismatch map to ReconcilePlanAndFormContract.
/// Arrange: all five plan/form/key/output contract refusal detail variants.
/// Act: invoke recovery_action() on each variant.
/// Assert: every variant returns PublisherProofRecoveryAction::ReconcilePlanAndFormContract.
#[test]
fn refusal_detail_recovery_action_for_plan_and_form_contract_refusals() {
    // Arrange
    let details = [
        PublisherProofRefusalDetail::ReceiptFormRefusal {
            expected_slot: PublisherProofInputSlot::Evidence,
            expected_form: PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            },
            actual_form: PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        },
        PublisherProofRefusalDetail::UnselectedIdentifier {
            identifier: PublisherProofIdentifier::MaintainerOauth,
        },
        PublisherProofRefusalDetail::KeyPayloadMismatch,
        PublisherProofRefusalDetail::AlreadyClaimedSingleUseOutput,
        PublisherProofRefusalDetail::EmittedVerdictFormMismatch {
            expected_form: PublisherProofVerdictFormDescriptor::Provenance {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            },
            actual_form: PublisherProofVerdictFormDescriptor::MaintainerOauth {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        },
    ];

    // Act
    let actions: Vec<PublisherProofRecoveryAction> = details
        .iter()
        .map(PublisherProofRefusalDetail::recovery_action)
        .collect();

    // Assert
    assert_eq!(
        actions,
        vec![PublisherProofRecoveryAction::ReconcilePlanAndFormContract; 5]
    );
} // refusal_detail_recovery_action_for_plan_and_form_contract_refusals

/// Covers: XA-04, BRANCH-REFUSAL-RECOVERY-RESUBMIT-PROOF
/// Contract: Declaration(_) maps to ReauthenticateAndResubmitProof.
/// Arrange: PublisherProofRefusalDetail::Declaration wrapping PublisherProofDeclarationError::ZeroTimestamp.
/// Act: invoke recovery_action().
/// Assert: returns PublisherProofRecoveryAction::ReauthenticateAndResubmitProof.
#[test]
fn refusal_detail_recovery_action_for_declaration_error() {
    // Arrange
    let detail =
        PublisherProofRefusalDetail::Declaration(PublisherProofDeclarationError::ZeroTimestamp);

    // Act
    let action = detail.recovery_action();

    // Assert
    assert_eq!(
        action,
        PublisherProofRecoveryAction::ReauthenticateAndResubmitProof
    );
} // refusal_detail_recovery_action_for_declaration_error

/// Covers: XA-04, BRANCH-REFUSAL-RECOVERY-SAFE-RETRY
/// Contract: LiveLeaseConflict maps to RetrySafelyWithBackoff.
/// Arrange: PublisherProofRefusalDetail::LiveLeaseConflict.
/// Act: invoke recovery_action().
/// Assert: returns PublisherProofRecoveryAction::RetrySafelyWithBackoff.
#[test]
fn refusal_detail_recovery_action_for_live_lease_conflict() {
    // Arrange
    let detail = PublisherProofRefusalDetail::LiveLeaseConflict;

    // Act
    let action = detail.recovery_action();

    // Assert
    assert_eq!(action, PublisherProofRecoveryAction::RetrySafelyWithBackoff);
} // refusal_detail_recovery_action_for_live_lease_conflict

/// Covers: XA-04, BRANCH-REFUSAL-RECOVERY-SETTLED-OUTCOME
/// Contract: ReplayedFailure { outcome } maps to InspectSettledOutcomeAndEscalate.
/// Arrange: ReplayedFailure carrying a data-only ObservedSettlementOutcome built from boundary-wrappers test-support.
/// Act: invoke recovery_action().
/// Assert: returns PublisherProofRecoveryAction::InspectSettledOutcomeAndEscalate.
#[test]
fn refusal_detail_recovery_action_for_replayed_failure() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let detail = PublisherProofRefusalDetail::ReplayedFailure { outcome };

    // Act
    let action = detail.recovery_action();

    // Assert
    assert_eq!(
        action,
        PublisherProofRecoveryAction::InspectSettledOutcomeAndEscalate
    );
} // refusal_detail_recovery_action_for_replayed_failure

/// Covers: PC-01, PC-02, PC-03, XA-04, BRANCH-REFUSAL-DISPLAY-SECRET-FREE
/// Contract: Display on every PublisherProofRefusalDetail variant renders canonical identifier spellings, form descriptor variant_names, ObservedSettlementOutcome metadata, or PublisherProofDeclarationError text with zero Debug-as-name output.
/// Arrange: all eleven PublisherProofRefusalDetail variants with deterministic canonical inputs.
/// Act: format each variant via Display (to_string()).
/// Assert: each formatted string contains its expected canonical spellings/metadata and omits Rust Debug variant identifiers.
#[test]
fn refusal_detail_display_renders_canonical_spellings_and_zero_secrets() {
    // Arrange
    let outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides {
                    sequence: Some(7_u64),
                },
            )),
            observation: Some(build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
                    observed_at_unix_millis: None,
                    observed_fact_bytes: None,
                },
            )),
            ..Default::default()
        });
    let declaration_err = PublisherProofDeclarationError::EmptyProductEncoding;
    let declaration_text = declaration_err.to_string();

    let cases: [(PublisherProofRefusalDetail, &[&str], &[&str]); 11] = [
        (
            PublisherProofRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublisherProofInputSlot::Evidence,
                expected_form: PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                    purpose: PublisherProofPurpose::ExplicitPublishing,
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
                },
                actual_form: PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                    purpose: PublisherProofPurpose::ExplicitPublishing,
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                },
            },
            &["evidence", "sigstore_provenance", "npm_maintainer_oauth"],
            &["SigstoreProvenance", "NpmMaintainerOauth"],
        ),
        (
            PublisherProofRefusalDetail::UnselectedIdentifier {
                identifier: PublisherProofIdentifier::Provenance,
            },
            &["unselected_identifier", "provenance"],
            &["Provenance"],
        ),
        (
            PublisherProofRefusalDetail::ReplayedFailure { outcome },
            &["replayed_failure", "v1", "7", "reverted_on_service_state"],
            &["RevertedOnServiceState"],
        ),
        (
            PublisherProofRefusalDetail::LiveLeaseConflict,
            &["live_lease_conflict"],
            &["LiveLeaseConflict"],
        ),
        (
            PublisherProofRefusalDetail::KeyPayloadMismatch,
            &["key_payload_mismatch"],
            &["KeyPayloadMismatch"],
        ),
        (
            PublisherProofRefusalDetail::AlreadyClaimedSingleUseOutput,
            &["already_claimed_single_use_output"],
            &["AlreadyClaimedSingleUseOutput"],
        ),
        (
            PublisherProofRefusalDetail::Declaration(declaration_err),
            &["declaration", declaration_text.as_str()],
            &["EmptyProductEncoding"],
        ),
        (
            PublisherProofRefusalDetail::InsufficientProofStrength {
                minimum_proof_class: ClaimProofClassIdentifier::Provenance,
                presented_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
            },
            &[
                "insufficient_proof_strength",
                "provenance",
                "maintainer_oauth",
            ],
            &["MaintainerOauth"],
        ),
        (
            PublisherProofRefusalDetail::ProvenanceRequired {
                availability: PackageProvenanceAvailability::Available,
                presented_identifier: PublisherProofIdentifier::MaintainerOauth,
            },
            &[
                "provenance_required",
                "provenance_available",
                "maintainer_oauth",
            ],
            &["Available", "MaintainerOauth"],
        ),
        (
            PublisherProofRefusalDetail::AuthorityPostureMismatch {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                expected_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                actual_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            },
            &[
                "authority_posture_mismatch",
                "explicit_publishing",
                "explicit_publisher",
                "first_finder_escrow",
            ],
            &["ExplicitPublishing", "FirstFinderEscrow"],
        ),
        (
            PublisherProofRefusalDetail::EmittedVerdictFormMismatch {
                expected_form: PublisherProofVerdictFormDescriptor::Provenance {
                    purpose: PublisherProofPurpose::EscrowClaim,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
                },
                actual_form: PublisherProofVerdictFormDescriptor::MaintainerOauth {
                    purpose: PublisherProofPurpose::EscrowClaim,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                },
            },
            &[
                "emitted_verdict_form_mismatch",
                "verified_provenance",
                "verified_maintainer_oauth",
            ],
            &["MaintainerOauth", "Provenance"],
        ),
    ];

    // Act
    let rendered_cases: Vec<(String, &[&str], &[&str])> = cases
        .into_iter()
        .map(|(detail, required, forbidden)| (detail.to_string(), required, forbidden))
        .collect();

    // Assert
    for (rendered, required_substrings, forbidden_substrings) in rendered_cases {
        for expected in required_substrings {
            assert!(
                rendered.contains(expected),
                "missing expected substring `{expected}` in `{rendered}`"
            );
        }
        for forbidden in forbidden_substrings {
            assert!(
                !rendered.contains(forbidden),
                "unexpected Debug substring `{forbidden}` in `{rendered}`"
            );
        }
    }
} // refusal_detail_display_renders_canonical_spellings_and_zero_secrets
