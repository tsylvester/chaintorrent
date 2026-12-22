//! Unit tests for closed-set canonical ordering, canonical spellings, boundary admission, decision/quorum/device/zeroization predicates, and non-irreversible posture in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};

use super::interface::{
    AcquisitionSourceKind, AuthorizationDecisionKind, ConsumptionCrashRepetition,
    ConsumptionCrossSlotRelation, ConsumptionDeclarationDomain, ConsumptionDeclarationError,
    ConsumptionEffectClassification, ConsumptionInnerFamilyKind, ConsumptionInputSlot,
    ConsumptionOperationKind, ConsumptionOutputFormDescriptor, ConsumptionOutputSlot,
    ConsumptionPostAdmissionRefusal, ConsumptionStageIdentifier, DecryptedPlaintextOutputForm,
    DeviceAuthorizationStatus, IntervalZeroizationAction, QuorumAgreementOutcome,
};
use super::mock::{
    AttemptAuthorizationFormParamsOverrides, ConsumptionOutputInheritanceOverrides,
    DecryptAndZeroizationFormParamsOverrides, PieceAcquisitionReceiptFormParamsOverrides,
    build_attempt_authorization_form_descriptor, build_consumption_output_inheritance,
    build_decrypt_and_zeroization_form_descriptor, build_piece_acquisition_receipt_form_descriptor,
};

fn assert_closed_set_order_and_admission<T>(
    all: &[T],
    domain: ConsumptionDeclarationDomain,
    name_fn: fn(T) -> &'static str,
    try_from_name_fn: fn(&str) -> Result<T, ConsumptionDeclarationError>,
) where
    T: Copy + Ord + std::fmt::Debug + TryFrom<&'static str, Error = ConsumptionDeclarationError>,
{
    assert!(!all.is_empty());
    let mut seen_names = BTreeSet::new();
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    let collected: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(collected.as_slice(), all);
    for &variant in all {
        let spelling = name_fn(variant);
        assert!(seen_names.insert(spelling));
        assert_eq!(try_from_name_fn(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
    }
    assert_eq!(
        try_from_name_fn("unrecognized_consumption_spelling"),
        Err(ConsumptionDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unrecognized_consumption_spelling".to_owned(),
        })
    );
    assert_eq!(
        T::try_from("unrecognized_consumption_spelling"),
        Err(ConsumptionDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unrecognized_consumption_spelling".to_owned(),
        })
    );
}

/// Covers: EC-01, EC-02, EC-03, EC-04, EC-05, EC-06, EC-07, EC-08, CR-01, CR-04, CR-07, CR-08, XA-06, XA-10, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: all 15 closed identifier enums have strictly ascending ALL order, distinct snake-case spellings, round-trip try_from_name/TryFrom<&str>, fail-closed UnknownIdentifierName refusals, and deterministic Ord on DecryptedPlaintextOutputForm and ConsumptionOutputFormDescriptor.
/// Arrange: ALL slices for all 15 closed identifier enums plus distinct variants of DecryptedPlaintextOutputForm and ConsumptionOutputFormDescriptor.
/// Act: verify adjacent Ord order, reversed-insertion BTreeSet order, spellings, known/unknown admission, and deterministic Ord comparisons across output form enums.
/// Assert: every closed identifier matches BTreeSet iteration with unique spellings, ConsumptionStageIdentifier::ReadPath maps to "read_path", unknown spellings return exact UnknownIdentifierName errors, and output form descriptors sort deterministically by variant then carried fields.
#[test]
fn closed_set_enums_and_output_forms_satisfy_order_spelling_and_admission() {
    // Arrange
    let plaintext_forms = [
        DecryptedPlaintextOutputForm::VerifiedPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        DecryptedPlaintextOutputForm::VerifiedPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        DecryptedPlaintextOutputForm::VerifiedKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        DecryptedPlaintextOutputForm::VerifiedKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        DecryptedPlaintextOutputForm::VerifiedKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        DecryptedPlaintextOutputForm::VerifiedKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        DecryptedPlaintextOutputForm::UnverifiedAbsent,
    ];
    let inheritance =
        build_consumption_output_inheritance(ConsumptionOutputInheritanceOverrides::default());
    let output_forms = [
        ConsumptionOutputFormDescriptor::AttemptAuthorization {
            authorization_form: build_attempt_authorization_form_descriptor(
                AttemptAuthorizationFormParamsOverrides::default(),
            ),
            inheritance,
        },
        ConsumptionOutputFormDescriptor::DecryptedPieceGroup {
            acquisition_form: build_piece_acquisition_receipt_form_descriptor(
                PieceAcquisitionReceiptFormParamsOverrides::default(),
            ),
            decrypt_form: build_decrypt_and_zeroization_form_descriptor(
                DecryptAndZeroizationFormParamsOverrides::default(),
            ),
            piece_geometry_form: PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            },
            plaintext_output_form: plaintext_forms[1],
            inheritance,
        },
        ConsumptionOutputFormDescriptor::IntervalZeroization {
            stop_attempts_tier: SettlementTierIdentifier::Included,
            zeroization_tier: SettlementTierIdentifier::Hard,
            inheritance,
        },
        ConsumptionOutputFormDescriptor::IntervalZeroization {
            stop_attempts_tier: SettlementTierIdentifier::Soft,
            zeroization_tier: SettlementTierIdentifier::Hard,
            inheritance,
        },
    ];

    // Act
    assert_closed_set_order_and_admission(
        &ConsumptionDeclarationDomain::ALL,
        ConsumptionDeclarationDomain::Domain,
        ConsumptionDeclarationDomain::name,
        ConsumptionDeclarationDomain::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &ConsumptionStageIdentifier::ALL,
        ConsumptionDeclarationDomain::Member,
        ConsumptionStageIdentifier::name,
        ConsumptionStageIdentifier::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &ConsumptionOperationKind::ALL,
        ConsumptionDeclarationDomain::Operation,
        ConsumptionOperationKind::name,
        ConsumptionOperationKind::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &ConsumptionEffectClassification::ALL,
        ConsumptionDeclarationDomain::EffectClassification,
        ConsumptionEffectClassification::name,
        ConsumptionEffectClassification::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &ConsumptionCrashRepetition::ALL,
        ConsumptionDeclarationDomain::CrashRepetition,
        ConsumptionCrashRepetition::name,
        ConsumptionCrashRepetition::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &ConsumptionPostAdmissionRefusal::ALL,
        ConsumptionDeclarationDomain::PostAdmissionRefusal,
        ConsumptionPostAdmissionRefusal::name,
        ConsumptionPostAdmissionRefusal::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &ConsumptionInnerFamilyKind::ALL,
        ConsumptionDeclarationDomain::InnerFamily,
        ConsumptionInnerFamilyKind::name,
        ConsumptionInnerFamilyKind::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &ConsumptionCrossSlotRelation::ALL,
        ConsumptionDeclarationDomain::CrossSlotRelation,
        ConsumptionCrossSlotRelation::name,
        ConsumptionCrossSlotRelation::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &AuthorizationDecisionKind::ALL,
        ConsumptionDeclarationDomain::AuthorizationDecision,
        AuthorizationDecisionKind::name,
        AuthorizationDecisionKind::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &QuorumAgreementOutcome::ALL,
        ConsumptionDeclarationDomain::QuorumOutcome,
        QuorumAgreementOutcome::name,
        QuorumAgreementOutcome::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &DeviceAuthorizationStatus::ALL,
        ConsumptionDeclarationDomain::DeviceStatus,
        DeviceAuthorizationStatus::name,
        DeviceAuthorizationStatus::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &IntervalZeroizationAction::ALL,
        ConsumptionDeclarationDomain::ZeroizationAction,
        IntervalZeroizationAction::name,
        IntervalZeroizationAction::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &AcquisitionSourceKind::ALL,
        ConsumptionDeclarationDomain::AcquisitionSource,
        AcquisitionSourceKind::name,
        AcquisitionSourceKind::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &ConsumptionInputSlot::ALL,
        ConsumptionDeclarationDomain::InputSlot,
        ConsumptionInputSlot::name,
        ConsumptionInputSlot::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &ConsumptionOutputSlot::ALL,
        ConsumptionDeclarationDomain::OutputSlot,
        ConsumptionOutputSlot::name,
        ConsumptionOutputSlot::try_from_name,
    );

    // Assert
    assert_eq!(ConsumptionStageIdentifier::ReadPath.name(), "read_path");
    assert_eq!(ConsumptionStageIdentifier::ALL.len(), 1);
    for pair in plaintext_forms.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in output_forms.windows(2) {
        assert!(pair[0] < pair[1]);
    }
} // closed_set_enums_and_output_forms_satisfy_order_spelling_and_admission

/// Covers: EC-05, BRANCH-AUTH-DECISION-AUTHORIZED, BRANCH-AUTH-DECISION-PENDING-SETTLEMENT, BRANCH-AUTH-DECISION-DENIED
/// Contract: AuthorizationDecisionKind separates Authorized (decapsulation), PendingSettlement (bounded backoff retry), and Denied (terminal refusal) into mutually exclusive predicates.
/// Arrange: all three AuthorizationDecisionKind variants.
/// Act: evaluate permits_decapsulation, requires_bounded_backoff_retry, and is_terminal_refusal across all three variants.
/// Assert: each variant sets exactly its own predicate true and the other two false.
#[test]
fn authorization_decision_kind_predicates_are_mutually_exclusive() {
    // Arrange
    let cases = [
        (
            "authorized",
            "BRANCH-AUTH-DECISION-AUTHORIZED",
            AuthorizationDecisionKind::Authorized,
            (true, false, false),
        ),
        (
            "pending_settlement",
            "BRANCH-AUTH-DECISION-PENDING-SETTLEMENT",
            AuthorizationDecisionKind::PendingSettlement,
            (false, true, false),
        ),
        (
            "denied",
            "BRANCH-AUTH-DECISION-DENIED",
            AuthorizationDecisionKind::Denied,
            (false, false, true),
        ),
    ];

    // Act
    let actual: Vec<(&str, &str, (bool, bool, bool))> = cases
        .iter()
        .map(|&(case_name, branch, decision, _)| {
            (
                case_name,
                branch,
                (
                    decision.permits_decapsulation(),
                    decision.requires_bounded_backoff_retry(),
                    decision.is_terminal_refusal(),
                ),
            )
        })
        .collect();

    // Assert
    for ((case_name, branch, flags), &(_, _, _, expected)) in actual.into_iter().zip(cases.iter()) {
        assert_eq!(flags, expected, "case {case_name} ({branch})");
    }
} // authorization_decision_kind_predicates_are_mutually_exclusive

/// Covers: XA-06, EC-04, BRANCH-QUORUM-OUTCOME-AGREED, BRANCH-QUORUM-OUTCOME-FAIL-CLOSED, BRANCH-DEVICE-STATUS-ADMITTED, BRANCH-DEVICE-STATUS-FRESHNESS-OR-MISSING-DENIED, BRANCH-DEVICE-STATUS-REVOKED-PURGE
/// Contract: QuorumAgreementOutcome admits solely QuorumAgreed and fails closed on all other outcomes; DeviceAuthorizationStatus permits attempts solely when fresh and requires envelope purge solely on revocation.
/// Arrange: all QuorumAgreementOutcome and DeviceAuthorizationStatus variants.
/// Act: evaluate is_admitted_view on quorum outcomes and permits_attempt/requires_local_envelope_purge on device statuses.
/// Assert: only QuorumAgreed returns true; only AdmittedWithinFreshnessWindow permits attempts; only RevokedPurgeRequired requires local envelope purge.
#[test]
fn quorum_outcome_and_device_status_predicates_enforce_fail_closed_rules() {
    // Arrange
    let quorum_cases = [
        (
            "quorum_agreed",
            "BRANCH-QUORUM-OUTCOME-AGREED",
            QuorumAgreementOutcome::QuorumAgreed,
            true,
        ),
        (
            "divergent_state",
            "BRANCH-QUORUM-OUTCOME-FAIL-CLOSED",
            QuorumAgreementOutcome::DivergentStateAtCommonReference,
            false,
        ),
        (
            "insufficient_reachable",
            "BRANCH-QUORUM-OUTCOME-FAIL-CLOSED",
            QuorumAgreementOutcome::InsufficientFreshReachableNodes,
            false,
        ),
        (
            "stale_view",
            "BRANCH-QUORUM-OUTCOME-FAIL-CLOSED",
            QuorumAgreementOutcome::StaleViewExceedsTauSoft,
            false,
        ),
        (
            "invalid_chain_pq_proof",
            "BRANCH-QUORUM-OUTCOME-FAIL-CLOSED",
            QuorumAgreementOutcome::InvalidChainPqProof,
            false,
        ),
    ];
    let device_cases = [
        (
            "device_admitted",
            "BRANCH-DEVICE-STATUS-ADMITTED",
            DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow,
            (true, false),
        ),
        (
            "device_stale_tau_wallet",
            "BRANCH-DEVICE-STATUS-FRESHNESS-OR-MISSING-DENIED",
            DeviceAuthorizationStatus::AssertionExceedsTauWallet,
            (false, false),
        ),
        (
            "device_assertion_missing",
            "BRANCH-DEVICE-STATUS-FRESHNESS-OR-MISSING-DENIED",
            DeviceAuthorizationStatus::AssertionMissing,
            (false, false),
        ),
        (
            "device_revoked_purge",
            "BRANCH-DEVICE-STATUS-REVOKED-PURGE",
            DeviceAuthorizationStatus::RevokedPurgeRequired,
            (false, true),
        ),
    ];

    // Act
    let actual_quorum: Vec<(&str, &str, bool)> = quorum_cases
        .iter()
        .map(|&(case_name, branch, outcome, _)| (case_name, branch, outcome.is_admitted_view()))
        .collect();
    let actual_device: Vec<(&str, &str, (bool, bool))> = device_cases
        .iter()
        .map(|&(case_name, branch, status, _)| {
            (
                case_name,
                branch,
                (
                    status.permits_attempt(),
                    status.requires_local_envelope_purge(),
                ),
            )
        })
        .collect();

    // Assert
    for ((case_name, branch, got), &(_, _, _, expected)) in
        actual_quorum.into_iter().zip(quorum_cases.iter())
    {
        assert_eq!(got, expected, "case {case_name} ({branch})");
    }
    for ((case_name, branch, got), &(_, _, _, expected)) in
        actual_device.into_iter().zip(device_cases.iter())
    {
        assert_eq!(got, expected, "case {case_name} ({branch})");
    }
} // quorum_outcome_and_device_status_predicates_enforce_fail_closed_rules

/// Covers: EC-04, EC-08, CR-07, BRANCH-ZEROIZATION-REVOKED-DEVICE-PURGE, BRANCH-ZEROIZATION-HARD-OR-SETTLED-DESTROY, BRANCH-ZEROIZATION-DECLARED-TIER-STOP-ATTEMPTS, BRANCH-ZEROIZATION-CONTINUE-ATTEMPTS, BRANCH-NON-IRREVERSIBLE-NO-EFFECT
/// Contract: resolve_for_transfer_tier prioritizes revoked-device purge, destroys decrypt material at Hard/Settled, stops new attempts at declared_min_tier below Hard, and continues otherwise; post-admission refusal never follows an irreversible effect.
/// Arrange: transfer-tier and device-status combinations spanning revocation, Hard/Settled transfer, Soft stop, below-tier, and no transfer, plus ConsumptionPostAdmissionRefusal.
/// Act: invoke IntervalZeroizationAction::resolve_for_transfer_tier on every case and query can_follow_own_irreversible_effect.
/// Assert: each case resolves to its exact expected IntervalZeroizationAction and can_follow_own_irreversible_effect returns false.
#[test]
fn resolve_for_transfer_tier_and_non_irreversible_posture_match_contract() {
    // Arrange
    let cases = [
        (
            "revoked_overrides_hard",
            "BRANCH-ZEROIZATION-REVOKED-DEVICE-PURGE",
            Some(SettlementTierIdentifier::Hard),
            SettlementTierIdentifier::Soft,
            DeviceAuthorizationStatus::RevokedPurgeRequired,
            IntervalZeroizationAction::PurgeEnvelopesAndDecryptMaterialForRevokedDevice,
        ),
        (
            "revoked_without_transfer",
            "BRANCH-ZEROIZATION-REVOKED-DEVICE-PURGE",
            None,
            SettlementTierIdentifier::Soft,
            DeviceAuthorizationStatus::RevokedPurgeRequired,
            IntervalZeroizationAction::PurgeEnvelopesAndDecryptMaterialForRevokedDevice,
        ),
        (
            "hard_destroys_decrypt",
            "BRANCH-ZEROIZATION-HARD-OR-SETTLED-DESTROY",
            Some(SettlementTierIdentifier::Hard),
            SettlementTierIdentifier::Soft,
            DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow,
            IntervalZeroizationAction::DestroyDecryptMaterialRetainPersistentCustody,
        ),
        (
            "settled_destroys_decrypt",
            "BRANCH-ZEROIZATION-HARD-OR-SETTLED-DESTROY",
            Some(SettlementTierIdentifier::Settled),
            SettlementTierIdentifier::Soft,
            DeviceAuthorizationStatus::AssertionMissing,
            IntervalZeroizationAction::DestroyDecryptMaterialRetainPersistentCustody,
        ),
        (
            "soft_stops_new_attempts",
            "BRANCH-ZEROIZATION-DECLARED-TIER-STOP-ATTEMPTS",
            Some(SettlementTierIdentifier::Soft),
            SettlementTierIdentifier::Soft,
            DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow,
            IntervalZeroizationAction::StopNewAttemptsRetainDecryptState,
        ),
        (
            "included_continues",
            "BRANCH-ZEROIZATION-CONTINUE-ATTEMPTS",
            Some(SettlementTierIdentifier::Included),
            SettlementTierIdentifier::Soft,
            DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow,
            IntervalZeroizationAction::ContinueAttempts,
        ),
        (
            "none_continues",
            "BRANCH-ZEROIZATION-CONTINUE-ATTEMPTS",
            None,
            SettlementTierIdentifier::Soft,
            DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow,
            IntervalZeroizationAction::ContinueAttempts,
        ),
    ];

    // Act
    let actual: Vec<(&str, &str, IntervalZeroizationAction)> = cases
        .iter()
        .map(|&(case_name, branch, observed, declared, status, _)| {
            (
                case_name,
                branch,
                IntervalZeroizationAction::resolve_for_transfer_tier(observed, declared, status),
            )
        })
        .collect();
    let can_follow_effect = ConsumptionPostAdmissionRefusal::CanRefuseWithoutIrreversibleEffect
        .can_follow_own_irreversible_effect();

    // Assert
    for ((case_name, branch, got), &(_, _, _, _, _, expected)) in
        actual.into_iter().zip(cases.iter())
    {
        assert_eq!(got, expected, "case {case_name} ({branch})");
    }
    assert!(!can_follow_effect);
} // resolve_for_transfer_tier_and_non_irreversible_posture_match_contract
