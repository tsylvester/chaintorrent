//! Unit tests for closed-set ordering, spellings, wire codes, boundary admissions, mutating-operation target widening, and disposition narrowing/widening in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MerkleCodecKind, MerkleRootForm,
    build_ct_merkle_512_root,
};

use crate::declaration::{
    CasCiphertextIsolationForm, CasEvictionWarningKind, CasHitAccessBoundaryForm, CasInputSlotName,
    CasOperationKind, CasPinFormDescriptor, CasPrimaryIrreversibleOperationKind,
    CasProjectPinIdConstructorParamsOverrides, CasQuotaBytesConstructorParamsOverrides,
    CasSymlinkPolicyForm, CasTarballByteLimitConstructorParamsOverrides, build_cas_project_pin_id,
    build_cas_quota_bytes, build_cas_tarball_byte_limit,
};

use super::interface::{
    CasDisposition, CasDispositionNarrowing, CasErrorAdmissionError, CasErrorDomain,
    CasIrreversibleOperationTarget, CasPostCustodyDisposition, CasPostCustodyEligibleRefusalDetail,
    CasPreEffectDisposition, CasRecoveryAction, CasTicketEligibleRefusalDetail,
};

fn assert_strictly_ascending<T: Ord + Clone + std::fmt::Debug>(label: &str, items: &[T]) {
    assert!(!items.is_empty(), "{label}: ALL must be non-empty");
    for window in items.windows(2) {
        assert!(
            window[0] < window[1],
            "{label}: expected {:?} < {:?}",
            window[0],
            window[1]
        );
    }
    let set: BTreeSet<T> = items.iter().rev().cloned().collect();
    let ordered: Vec<T> = set.into_iter().collect();
    assert_eq!(
        ordered.as_slice(),
        items,
        "{label}: BTreeSet order must match ALL"
    );
}

fn assert_boundary_closed_set<T>(
    label: &str,
    domain: CasErrorDomain,
    all: &[T],
    name_of: fn(T) -> &'static str,
    code_of: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, CasErrorAdmissionError>,
    from_code: fn(u8) -> Result<T, CasErrorAdmissionError>,
) where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = CasErrorAdmissionError>
        + TryFrom<u8, Error = CasErrorAdmissionError>,
{
    assert_strictly_ascending(label, all);
    let mut seen_names = BTreeSet::new();
    for (index, &variant) in all.iter().enumerate() {
        let one_based = index.checked_add(1).expect("index + 1 fits in usize");
        let expected_code = u8::try_from(one_based).expect("closed set fits in u8");
        let code = code_of(variant);
        assert_eq!(
            code, expected_code,
            "{label}: ascending wire_code for {variant:?}"
        );
        let spelling = name_of(variant);
        assert!(
            !spelling.is_empty(),
            "{label}: spelling must be non-empty for {variant:?}"
        );
        assert!(
            spelling
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "{label}: spelling {spelling} must be lowercase snake_case"
        );
        assert!(
            seen_names.insert(spelling),
            "{label}: duplicate spelling {spelling}"
        );
        assert_eq!(from_name(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!(from_code(code), Ok(variant));
        assert_eq!(T::try_from(code), Ok(variant));
    }

    assert_eq!(
        from_name("unrecognized_cas_error_token"),
        Err(CasErrorAdmissionError::UnknownBoundarySpelling { domain })
    );
    assert_eq!(
        T::try_from(""),
        Err(CasErrorAdmissionError::UnknownBoundarySpelling { domain })
    );
    assert_eq!(
        from_code(0_u8),
        Err(CasErrorAdmissionError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    let overflow_code = u8::try_from(all.len().checked_add(1).expect("len + 1 fits in usize"))
        .expect("overflow wire_code fits in u8");
    assert_eq!(
        from_code(overflow_code),
        Err(CasErrorAdmissionError::UnknownWireCode {
            domain,
            wire_code: overflow_code,
        })
    );
    assert_eq!(
        T::try_from(u8::MAX),
        Err(CasErrorAdmissionError::UnknownWireCode {
            domain,
            wire_code: u8::MAX,
        })
    );
}

/// Covers: XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL on every boundary-admitted unit closed set and CasIrreversibleOperationTarget is strictly ascending under Ord and matches BTreeSet iteration order, and parameterized closed sets order deterministically by discriminant then carried fields.
/// Arrange: ALL slices for all five unit closed sets, CasIrreversibleOperationTarget::ALL, and ordered samples of CasDispositionNarrowing, CasTicketEligibleRefusalDetail, and CasPostCustodyEligibleRefusalDetail.
/// Act: compare adjacent pairs, collect into BTreeSet, and compare parameterized variants and carried fields.
/// Assert: every ALL slice is strictly ascending matching BTreeSet order, and every parameterized sample sorts deterministically.
#[test]
fn closed_set_all_and_parameterized_descriptors_order_strictly_ascending() {
    // Arrange
    let root_a = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x11_u8; 64]),
    });
    let root_b = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x22_u8; 64]),
    });
    let pin_id = build_cas_project_pin_id(CasProjectPinIdConstructorParamsOverrides {
        bytes: Some([0x33_u8; 64]),
    });
    let quota_a = build_cas_quota_bytes(CasQuotaBytesConstructorParamsOverrides {
        max_retained_bytes: Some(1_024),
    });
    let tarball_limit =
        build_cas_tarball_byte_limit(CasTarballByteLimitConstructorParamsOverrides {
            max_tarball_bytes: Some(4_096),
        });

    let narrowings = [
        CasDispositionNarrowing::PreEffect(CasPreEffectDisposition::ValueRefusal),
        CasDispositionNarrowing::PreEffect(CasPreEffectDisposition::PreEffectFailure),
        CasDispositionNarrowing::PostCustody(CasPostCustodyDisposition::SettledPostEffectFailure),
        CasDispositionNarrowing::PostCustody(CasPostCustodyDisposition::AmbiguousInFlightFailure),
    ];

    let ticket_eligible_samples = [
        CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
            expected_slot: CasInputSlotName::TargetRoot,
        },
        CasTicketEligibleRefusalDetail::KeyPayloadMismatch,
        CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
            actual_scope: IdempotencyScopeKind::SagaRun,
        },
        CasTicketEligibleRefusalDetail::MerkleRootMismatch {
            expected_root: root_a,
            computed_root: root_b,
        },
        CasTicketEligibleRefusalDetail::NonPlaintextPublicRootRejected {
            actual_form: MerkleRootForm::PlaintextAbsent {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
        CasTicketEligibleRefusalDetail::IncompleteArtifactStream {
            declared_total_bytes: 100,
            received_bytes: 40,
        },
        CasTicketEligibleRefusalDetail::TarballByteLengthExceedsLimit {
            actual_bytes: 8_192,
            max_tarball_bytes: tarball_limit,
        },
        CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
        CasTicketEligibleRefusalDetail::SecretMaterialForbiddenInPlaintextCas {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        },
        CasTicketEligibleRefusalDetail::DeploymentProvenanceRefusal {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        CasTicketEligibleRefusalDetail::QuotaExceeded {
            quota_ceiling: quota_a,
            pinned_bytes: 512,
            required_bytes: 1_024,
            available_evictable_bytes: 256,
        },
        CasTicketEligibleRefusalDetail::NonReauthorizableEvictionRefused {
            candidate_root: root_a,
            warning_kind: CasEvictionWarningKind::NonReauthorizablePlaintextEvicted,
        },
        CasTicketEligibleRefusalDetail::LiveProjectPinConflict {
            target_root: root_a,
            project_pin_id: pin_id,
            pin_form: CasPinFormDescriptor::LiveProjectPinned,
        },
        CasTicketEligibleRefusalDetail::PolicyViolation {
            symlink_policy: CasSymlinkPolicyForm::SymlinksPermitted,
            ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
            hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
        },
        CasTicketEligibleRefusalDetail::ArtifactNotFound {
            target_root: root_a,
        },
        CasTicketEligibleRefusalDetail::ArtifactNotFound {
            target_root: root_b,
        },
    ];

    let post_custody_samples = [
        CasPostCustodyEligibleRefusalDetail::TicketEligible(
            CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
        ),
        CasPostCustodyEligibleRefusalDetail::TicketEligible(
            CasTicketEligibleRefusalDetail::ArtifactNotFound {
                target_root: root_a,
            },
        ),
        CasPostCustodyEligibleRefusalDetail::LiveLeaseConflict,
    ];

    // Act
    let domain_ordered: Vec<CasErrorDomain> = CasErrorDomain::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(domain_ordered.as_slice(), &CasErrorDomain::ALL);
    assert_strictly_ascending("CasErrorDomain", &CasErrorDomain::ALL);
    assert_strictly_ascending("CasDisposition", &CasDisposition::ALL);
    assert_strictly_ascending("CasPreEffectDisposition", &CasPreEffectDisposition::ALL);
    assert_strictly_ascending("CasPostCustodyDisposition", &CasPostCustodyDisposition::ALL);
    assert_strictly_ascending("CasRecoveryAction", &CasRecoveryAction::ALL);
    assert_strictly_ascending(
        "CasIrreversibleOperationTarget",
        &CasIrreversibleOperationTarget::ALL,
    );
    assert_strictly_ascending("CasDispositionNarrowing", &narrowings);
    assert_strictly_ascending("CasTicketEligibleRefusalDetail", &ticket_eligible_samples);
    assert_strictly_ascending("CasPostCustodyEligibleRefusalDetail", &post_custody_samples);
} // closed_set_all_and_parameterized_descriptors_order_strictly_ascending

/// Covers: XA-04, BRANCH-CLOSED-IDENTIFIER-SPELLING, BRANCH-CLOSED-IDENTIFIER-WIRE-CODE, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every boundary-admitted unit closed set exposes distinct snake-case spellings and nonzero wire codes 1..=N, round-trips known names and wire codes through try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and rejects unknown spellings, zero, and out-of-range codes with typed domain errors.
/// Arrange: all five boundary-admitted unit closed sets and expected canonical spellings.
/// Act: evaluate name, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid and invalid inputs.
/// Assert: exact documented spellings match, valid names/codes round-trip identically, and invalid names/zero/overflow codes return exact typed CasErrorAdmissionError values.
#[test]
fn boundary_unit_closed_sets_admit_known_and_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let expected_domain_names = [
        "domain",
        "disposition",
        "pre_effect_disposition",
        "post_custody_disposition",
        "recovery_action",
    ];
    let expected_disposition_names = [
        "value_refusal",
        "pre_effect_failure",
        "settled_post_effect_failure",
        "ambiguous_in_flight_failure",
    ];
    let expected_recovery_names = [
        "verify_plan_and_member_wiring",
        "discard_staged_bytes_and_refetch_verified_source",
        "advance_to_next_resolution_source",
        "adjust_plaintext_quota_or_unpin_inactive_projects",
        "await_active_lease_or_reconcile_lapsed_key",
        "issue_fresh_idempotency_key_for_distinct_payload",
        "inspect_settled_outcome_and_compensate_or_escalate",
        "inspect_member_adapter_diagnostics_and_retry_pre_effect",
    ];

    // Act
    let actual_domain_names: Vec<&'static str> =
        CasErrorDomain::ALL.iter().map(|d| d.name()).collect();
    let actual_disposition_names: Vec<&'static str> =
        CasDisposition::ALL.iter().map(|d| d.name()).collect();
    let actual_recovery_names: Vec<&'static str> =
        CasRecoveryAction::ALL.iter().map(|a| a.name()).collect();

    // Assert
    assert_eq!(actual_domain_names.as_slice(), &expected_domain_names);
    assert_eq!(
        actual_disposition_names.as_slice(),
        &expected_disposition_names
    );
    assert_eq!(actual_recovery_names.as_slice(), &expected_recovery_names);

    assert_boundary_closed_set(
        "CasErrorDomain",
        CasErrorDomain::Domain,
        &CasErrorDomain::ALL,
        CasErrorDomain::name,
        CasErrorDomain::wire_code,
        CasErrorDomain::try_from_name,
        CasErrorDomain::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasDisposition",
        CasErrorDomain::Disposition,
        &CasDisposition::ALL,
        CasDisposition::name,
        CasDisposition::wire_code,
        CasDisposition::try_from_name,
        CasDisposition::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasPreEffectDisposition",
        CasErrorDomain::PreEffectDisposition,
        &CasPreEffectDisposition::ALL,
        CasPreEffectDisposition::name,
        CasPreEffectDisposition::wire_code,
        CasPreEffectDisposition::try_from_name,
        CasPreEffectDisposition::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasPostCustodyDisposition",
        CasErrorDomain::PostCustodyDisposition,
        &CasPostCustodyDisposition::ALL,
        CasPostCustodyDisposition::name,
        CasPostCustodyDisposition::wire_code,
        CasPostCustodyDisposition::try_from_name,
        CasPostCustodyDisposition::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasRecoveryAction",
        CasErrorDomain::RecoveryAction,
        &CasRecoveryAction::ALL,
        CasRecoveryAction::name,
        CasRecoveryAction::wire_code,
        CasRecoveryAction::try_from_name,
        CasRecoveryAction::try_from_wire_code,
    );
} // boundary_unit_closed_sets_admit_known_and_refuse_unknown_names_and_wire_codes

/// Covers: XA-04, BRANCH-IRREVERSIBLE-TARGET-WIDEN
/// Contract: CasIrreversibleOperationTarget::into_operation_kind widens all six mutating targets to their exact irreversible CasOperationKind counterparts.
/// Arrange: all six targets in CasIrreversibleOperationTarget::ALL paired with expected CasOperationKind values.
/// Act: call into_operation_kind on every target.
/// Assert: each widened CasOperationKind matches its expected mutating variant and performs_irreversible_effect() is true for all six.
#[test]
fn irreversible_operation_target_widens_all_six_mutating_operations() {
    // Arrange
    let expected = [
        (
            CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::CommitArtifact,
            ),
            CasOperationKind::CommitArtifact,
        ),
        (
            CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::PinProject,
            ),
            CasOperationKind::PinProject,
        ),
        (
            CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::UnpinProject,
            ),
            CasOperationKind::UnpinProject,
        ),
        (
            CasIrreversibleOperationTarget::FinalizeCommit,
            CasOperationKind::FinalizeCommit,
        ),
        (
            CasIrreversibleOperationTarget::CompensateCommit,
            CasOperationKind::CompensateCommit,
        ),
        (
            CasIrreversibleOperationTarget::EnforceQuotaEviction,
            CasOperationKind::EnforceQuotaEviction,
        ),
    ];

    // Act
    let widened: Vec<(CasIrreversibleOperationTarget, CasOperationKind)> =
        CasIrreversibleOperationTarget::ALL
            .iter()
            .map(|&target| (target, target.into_operation_kind()))
            .collect();

    // Assert
    assert_eq!(widened.as_slice(), &expected);
    for (_, operation) in widened {
        assert!(operation.performs_irreversible_effect());
    }
} // irreversible_operation_target_widens_all_six_mutating_operations

/// Covers: XA-04, BRANCH-DISPOSITION-ADMITS-SINGLE-USE-PRE-EFFECT, BRANCH-DISPOSITION-NARROW-PRE-EFFECT, BRANCH-NARROWED-DISPOSITION-WIDEN
/// Contract: ValueRefusal and PreEffectFailure admit single-use recovery, narrow to CasDispositionNarrowing::PreEffect, and widen back to identical CasDisposition variants.
/// Arrange: CasDisposition::ValueRefusal and CasDisposition::PreEffectFailure.
/// Act: evaluate admits_single_use_recovery(), into_narrowing(), and CasPreEffectDisposition::into_disposition().
/// Assert: both return true, narrow to matching CasPreEffectDisposition variants, and widen back to exact originals.
#[test]
fn pre_effect_dispositions_admit_single_use_and_round_trip_narrowing() {
    // Arrange
    let cases = [
        (
            CasDisposition::ValueRefusal,
            CasPreEffectDisposition::ValueRefusal,
        ),
        (
            CasDisposition::PreEffectFailure,
            CasPreEffectDisposition::PreEffectFailure,
        ),
    ];

    // Act
    let evaluated: Vec<(bool, CasDispositionNarrowing, CasDisposition)> = cases
        .iter()
        .map(|&(full, expected_narrowed)| {
            (
                full.admits_single_use_recovery(),
                full.into_narrowing(),
                expected_narrowed.into_disposition(),
            )
        })
        .collect();

    // Assert
    for ((full, expected_narrowed), (admits, narrowed, widened)) in cases.into_iter().zip(evaluated)
    {
        assert!(admits);
        assert_eq!(
            narrowed,
            CasDispositionNarrowing::PreEffect(expected_narrowed)
        );
        assert_eq!(widened, full);
    }
} // pre_effect_dispositions_admit_single_use_and_round_trip_narrowing

/// Covers: XA-04, BRANCH-DISPOSITION-REFUSES-SINGLE-USE-POST-CUSTODY, BRANCH-DISPOSITION-NARROW-POST-CUSTODY, BRANCH-NARROWED-DISPOSITION-WIDEN
/// Contract: SettledPostEffectFailure and AmbiguousInFlightFailure refuse single-use recovery, narrow to CasDispositionNarrowing::PostCustody, and widen back to identical CasDisposition variants.
/// Arrange: CasDisposition::SettledPostEffectFailure and CasDisposition::AmbiguousInFlightFailure.
/// Act: evaluate admits_single_use_recovery(), into_narrowing(), and CasPostCustodyDisposition::into_disposition().
/// Assert: both return false, narrow to matching CasPostCustodyDisposition variants, and widen back to exact originals.
#[test]
fn post_custody_dispositions_refuse_single_use_and_round_trip_narrowing() {
    // Arrange
    let cases = [
        (
            CasDisposition::SettledPostEffectFailure,
            CasPostCustodyDisposition::SettledPostEffectFailure,
        ),
        (
            CasDisposition::AmbiguousInFlightFailure,
            CasPostCustodyDisposition::AmbiguousInFlightFailure,
        ),
    ];

    // Act
    let evaluated: Vec<(bool, CasDispositionNarrowing, CasDisposition)> = cases
        .iter()
        .map(|&(full, expected_narrowed)| {
            (
                full.admits_single_use_recovery(),
                full.into_narrowing(),
                expected_narrowed.into_disposition(),
            )
        })
        .collect();

    // Assert
    for ((full, expected_narrowed), (admits, narrowed, widened)) in cases.into_iter().zip(evaluated)
    {
        assert!(!admits);
        assert_eq!(
            narrowed,
            CasDispositionNarrowing::PostCustody(expected_narrowed)
        );
        assert_eq!(widened, full);
    }
} // post_custody_dispositions_refuse_single_use_and_round_trip_narrowing
