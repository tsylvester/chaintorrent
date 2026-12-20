//! Unit tests for closed-set ordering, spellings, nonzero wire codes, boundary admissions, and disposition narrowing/posture gates in [`super`].

use std::collections::BTreeSet;

use crate::declaration::{IngestEffectPosture, IngestInputSlot, IngestOutputSlot};

use super::interface::{
    IngestBoundarySlot, IngestDisposition, IngestDispositionNarrowing, IngestErrorDomain,
    IngestErrorValidationError, IngestFailedCapability, IngestRecoveryAction,
    PostCustodyIngestDisposition, PreEffectIngestDisposition,
};

fn assert_strictly_ascending_wire_coded<T>(all: &[T], code_fn: fn(T) -> u8)
where
    T: Copy + Ord + std::fmt::Debug,
{
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    let codes: Vec<u8> = all.iter().copied().map(code_fn).collect();
    assert!(codes.iter().all(|&code| code != 0_u8));
    assert!(codes.windows(2).all(|pair| pair[0] < pair[1]));
    let from_set: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(from_set.as_slice(), all);
}

/// Covers: XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed parameterless identifier ranks strictly ascending in ALL matching strictly ascending nonzero wire_code and BTreeSet iteration order, narrowed disposition subsets match widened order, and composite IngestDispositionNarrowing and IngestBoundarySlot order deterministically.
/// Arrange: ALL slices for IngestErrorDomain, IngestDisposition, PreEffectIngestDisposition, PostCustodyIngestDisposition, IngestFailedCapability, IngestRecoveryAction, plus all IngestDispositionNarrowing and IngestBoundarySlot variants.
/// Act: compare adjacent pairs, inspect wire codes and widened dispositions, and collect each set into a BTreeSet.
/// Assert: every parameterless ALL slice is strictly ascending with nonzero ascending wire codes and matches BTreeSet iteration order, narrowed subsets align with widened IngestDisposition order, and composite enums iterate in exact variant-then-payload order.
#[test]
fn closed_set_identifiers_and_composites_follow_canonical_ascending_order() {
    // Arrange
    let narrowing_all = [
        IngestDispositionNarrowing::PreEffect(PreEffectIngestDisposition::ValueRefusal),
        IngestDispositionNarrowing::PreEffect(PreEffectIngestDisposition::PreEffectFailure),
        IngestDispositionNarrowing::PostCustody(
            PostCustodyIngestDisposition::SettledPostEffectFailure,
        ),
        IngestDispositionNarrowing::PostCustody(
            PostCustodyIngestDisposition::AmbiguousInFlightFailure,
        ),
    ];
    let boundary_slots: Vec<IngestBoundarySlot> = IngestInputSlot::ALL
        .into_iter()
        .map(IngestBoundarySlot::Input)
        .chain(
            IngestOutputSlot::ALL
                .into_iter()
                .map(IngestBoundarySlot::Output),
        )
        .collect();

    // Act
    let pre_set: Vec<PreEffectIngestDisposition> = PreEffectIngestDisposition::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let post_set: Vec<PostCustodyIngestDisposition> = PostCustodyIngestDisposition::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let narrowing_set: Vec<IngestDispositionNarrowing> = narrowing_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let boundary_slot_set: Vec<IngestBoundarySlot> = boundary_slots
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_strictly_ascending_wire_coded(&IngestErrorDomain::ALL, IngestErrorDomain::wire_code);
    assert_strictly_ascending_wire_coded(&IngestDisposition::ALL, IngestDisposition::wire_code);
    assert_strictly_ascending_wire_coded(
        &IngestFailedCapability::ALL,
        IngestFailedCapability::wire_code,
    );
    assert_strictly_ascending_wire_coded(
        &IngestRecoveryAction::ALL,
        IngestRecoveryAction::wire_code,
    );
    assert_eq!(pre_set.as_slice(), &PreEffectIngestDisposition::ALL);
    assert!(
        PreEffectIngestDisposition::ALL[0].into_disposition()
            < PreEffectIngestDisposition::ALL[1].into_disposition()
    );
    assert_eq!(post_set.as_slice(), &PostCustodyIngestDisposition::ALL);
    assert!(
        PostCustodyIngestDisposition::ALL[0].into_disposition()
            < PostCustodyIngestDisposition::ALL[1].into_disposition()
    );
    assert!(narrowing_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(narrowing_set.as_slice(), &narrowing_all);
    assert!(boundary_slots.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(boundary_slot_set, boundary_slots);
} // closed_set_identifiers_and_composites_follow_canonical_ascending_order

/// Covers: FF-01, PC-02, XA-04, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE
/// Contract: every closed error identifier variant maps to its exact distinct lowercase snake-case spelling and distinct nonzero wire code, and IngestBoundarySlot delegates name() to IngestInputSlot and IngestOutputSlot.
/// Arrange: ALL variants of IngestErrorDomain, IngestDisposition, PreEffectIngestDisposition, PostCustodyIngestDisposition, IngestFailedCapability, IngestRecoveryAction, and IngestBoundarySlot across all input and output slots.
/// Act: evaluate name() and wire_code() on every variant.
/// Assert: every returned spelling and wire code matches the documented canonical table identically.
#[test]
fn closed_identifiers_project_exact_canonical_spellings_and_nonzero_wire_codes() {
    // Arrange
    let input_slots = IngestInputSlot::ALL.map(IngestBoundarySlot::Input);
    let output_slots = IngestOutputSlot::ALL.map(IngestBoundarySlot::Output);

    // Act
    let domain_pairs = IngestErrorDomain::ALL.map(|v| (v.name(), v.wire_code()));
    let disposition_pairs = IngestDisposition::ALL.map(|v| (v.name(), v.wire_code()));
    let pre_names = PreEffectIngestDisposition::ALL.map(PreEffectIngestDisposition::name);
    let post_names = PostCustodyIngestDisposition::ALL.map(PostCustodyIngestDisposition::name);
    let capability_pairs = IngestFailedCapability::ALL.map(|v| (v.name(), v.wire_code()));
    let recovery_pairs = IngestRecoveryAction::ALL.map(|v| (v.name(), v.wire_code()));
    let input_slot_names = input_slots.map(IngestBoundarySlot::name);
    let output_slot_names = output_slots.map(IngestBoundarySlot::name);

    // Assert
    assert_eq!(
        domain_pairs,
        [
            ("domain", 1_u8),
            ("disposition", 2_u8),
            ("failed_capability", 3_u8),
            ("recovery_action", 4_u8),
        ]
    );
    assert_eq!(
        disposition_pairs,
        [
            ("value_refusal", 1_u8),
            ("pre_effect_failure", 2_u8),
            ("settled_post_effect_failure", 3_u8),
            ("ambiguous_in_flight_failure", 4_u8),
        ]
    );
    assert_eq!(pre_names, ["value_refusal", "pre_effect_failure"]);
    assert_eq!(
        post_names,
        ["settled_post_effect_failure", "ambiguous_in_flight_failure",]
    );
    assert_eq!(
        capability_pairs,
        [
            ("family_dispatch", 1_u8),
            ("receipt_validation", 2_u8),
            ("upstream_transport", 3_u8),
            ("tarball_integrity", 4_u8),
            ("attestation_verification", 5_u8),
            ("escrow_provenance_binding", 6_u8),
        ]
    );
    assert_eq!(
        recovery_pairs,
        [
            ("fallback_to_swarm_grant_or_cache", 1_u8),
            ("mark_root_dead_and_bootstrap_fresh_alias", 2_u8),
            ("inspect_package_specifier_and_lockfile", 3_u8),
            ("refresh_governance_source_keys", 4_u8),
            ("reconcile_or_escalate_in_flight_key", 5_u8),
            ("correct_admitted_plan_selection", 6_u8),
        ]
    );
    assert_eq!(
        input_slot_names,
        IngestInputSlot::ALL.map(IngestInputSlot::name)
    );
    assert_eq!(
        output_slot_names,
        IngestOutputSlot::ALL.map(IngestOutputSlot::name)
    );
} // closed_identifiers_project_exact_canonical_spellings_and_nonzero_wire_codes

/// Covers: XA-04, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME-AND-WIRE-CODE
/// Contract: try_from_name (and TryFrom<&str>) and try_from_wire_code (and TryFrom<u8>) admit every declared variant across all four wire-coded identifier domains.
/// Arrange: every variant in ALL for IngestErrorDomain, IngestDisposition, IngestFailedCapability, and IngestRecoveryAction.
/// Act: round-trip each variant's name() and wire_code() through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Assert: every admission returns Ok(variant) equal to the original variant.
#[test]
fn boundary_admissions_round_trip_every_declared_name_and_wire_code() {
    // Arrange
    let domains = IngestErrorDomain::ALL;
    let dispositions = IngestDisposition::ALL;
    let capabilities = IngestFailedCapability::ALL;
    let recoveries = IngestRecoveryAction::ALL;

    // Act
    let domain_round_trips = domains.map(|variant| {
        [
            IngestErrorDomain::try_from_name(variant.name()),
            IngestErrorDomain::try_from(variant.name()),
            IngestErrorDomain::try_from_wire_code(variant.wire_code()),
            IngestErrorDomain::try_from(variant.wire_code()),
        ]
    });
    let disposition_round_trips = dispositions.map(|variant| {
        [
            IngestDisposition::try_from_name(variant.name()),
            IngestDisposition::try_from(variant.name()),
            IngestDisposition::try_from_wire_code(variant.wire_code()),
            IngestDisposition::try_from(variant.wire_code()),
        ]
    });
    let capability_round_trips = capabilities.map(|variant| {
        [
            IngestFailedCapability::try_from_name(variant.name()),
            IngestFailedCapability::try_from(variant.name()),
            IngestFailedCapability::try_from_wire_code(variant.wire_code()),
            IngestFailedCapability::try_from(variant.wire_code()),
        ]
    });
    let recovery_round_trips = recoveries.map(|variant| {
        [
            IngestRecoveryAction::try_from_name(variant.name()),
            IngestRecoveryAction::try_from(variant.name()),
            IngestRecoveryAction::try_from_wire_code(variant.wire_code()),
            IngestRecoveryAction::try_from(variant.wire_code()),
        ]
    });

    // Assert
    assert_eq!(
        domain_round_trips,
        domains.map(|v| [Ok(v), Ok(v), Ok(v), Ok(v)])
    );
    assert_eq!(
        disposition_round_trips,
        dispositions.map(|v| [Ok(v), Ok(v), Ok(v), Ok(v)])
    );
    assert_eq!(
        capability_round_trips,
        capabilities.map(|v| [Ok(v), Ok(v), Ok(v), Ok(v)])
    );
    assert_eq!(
        recovery_round_trips,
        recoveries.map(|v| [Ok(v), Ok(v), Ok(v), Ok(v)])
    );
} // boundary_admissions_round_trip_every_declared_name_and_wire_code

/// Covers: XA-04, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: boundary text matching no declared variant spelling fails closed with UnknownIdentifierName carrying the exact domain and unrecognized_name.
/// Arrange: unknown spellings including empty string, wrong case, and cross-domain spelling for each of the four wire-coded identifier domains.
/// Act: invoke try_from_name and TryFrom<&str> on each unknown spelling.
/// Assert: every call returns Err(IngestErrorValidationError::UnknownIdentifierName { domain, unrecognized_name }) with exact field values.
#[test]
fn boundary_name_admission_refuses_unknown_spellings_fail_closed() {
    // Arrange
    let bad_domain = "DOMAIN";
    let bad_disposition = "unknown_disposition";
    let bad_capability = "";
    let bad_recovery = "skip_tls_verification";

    // Act
    let domain_err = IngestErrorDomain::try_from_name(bad_domain);
    let domain_try_err = IngestErrorDomain::try_from(bad_domain);
    let disposition_err = IngestDisposition::try_from_name(bad_disposition);
    let capability_err = IngestFailedCapability::try_from_name(bad_capability);
    let recovery_err = IngestRecoveryAction::try_from_name(bad_recovery);

    // Assert
    let expected_domain_err = Err(IngestErrorValidationError::UnknownIdentifierName {
        domain: IngestErrorDomain::Domain,
        unrecognized_name: bad_domain.to_owned(),
    });
    assert_eq!(domain_err, expected_domain_err);
    assert_eq!(domain_try_err, expected_domain_err);
    assert_eq!(
        disposition_err,
        Err(IngestErrorValidationError::UnknownIdentifierName {
            domain: IngestErrorDomain::Disposition,
            unrecognized_name: bad_disposition.to_owned(),
        })
    );
    assert_eq!(
        capability_err,
        Err(IngestErrorValidationError::UnknownIdentifierName {
            domain: IngestErrorDomain::FailedCapability,
            unrecognized_name: bad_capability.to_owned(),
        })
    );
    assert_eq!(
        recovery_err,
        Err(IngestErrorValidationError::UnknownIdentifierName {
            domain: IngestErrorDomain::RecoveryAction,
            unrecognized_name: bad_recovery.to_owned(),
        })
    );
} // boundary_name_admission_refuses_unknown_spellings_fail_closed

/// Covers: XA-04, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: boundary wire_code outside a domain's nonzero wire codes (including reserved 0_u8 and out-of-range bytes) fails closed with UnknownWireCode.
/// Arrange: reserved 0_u8 and first out-of-range u8 wire codes for all four wire-coded identifier domains.
/// Act: invoke try_from_wire_code and TryFrom<u8> for reserved 0_u8 and out-of-range codes.
/// Assert: every call returns Err(IngestErrorValidationError::UnknownWireCode { domain, wire_code }) with exact fields.
#[test]
fn boundary_wire_code_admission_refuses_zero_and_out_of_range_codes() {
    // Arrange
    let reserved = 0_u8;

    // Act
    let domain_zero = IngestErrorDomain::try_from_wire_code(reserved);
    let domain_high = IngestErrorDomain::try_from(5_u8);
    let disposition_zero = IngestDisposition::try_from_wire_code(reserved);
    let disposition_high = IngestDisposition::try_from(5_u8);
    let capability_zero = IngestFailedCapability::try_from_wire_code(reserved);
    let capability_high = IngestFailedCapability::try_from(7_u8);
    let recovery_zero = IngestRecoveryAction::try_from_wire_code(reserved);
    let recovery_high = IngestRecoveryAction::try_from(7_u8);

    // Assert
    assert_eq!(
        domain_zero,
        Err(IngestErrorValidationError::UnknownWireCode {
            domain: IngestErrorDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        domain_high,
        Err(IngestErrorValidationError::UnknownWireCode {
            domain: IngestErrorDomain::Domain,
            wire_code: 5_u8,
        })
    );
    assert_eq!(
        disposition_zero,
        Err(IngestErrorValidationError::UnknownWireCode {
            domain: IngestErrorDomain::Disposition,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        disposition_high,
        Err(IngestErrorValidationError::UnknownWireCode {
            domain: IngestErrorDomain::Disposition,
            wire_code: 5_u8,
        })
    );
    assert_eq!(
        capability_zero,
        Err(IngestErrorValidationError::UnknownWireCode {
            domain: IngestErrorDomain::FailedCapability,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        capability_high,
        Err(IngestErrorValidationError::UnknownWireCode {
            domain: IngestErrorDomain::FailedCapability,
            wire_code: 7_u8,
        })
    );
    assert_eq!(
        recovery_zero,
        Err(IngestErrorValidationError::UnknownWireCode {
            domain: IngestErrorDomain::RecoveryAction,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        recovery_high,
        Err(IngestErrorValidationError::UnknownWireCode {
            domain: IngestErrorDomain::RecoveryAction,
            wire_code: 7_u8,
        })
    );
} // boundary_wire_code_admission_refuses_zero_and_out_of_range_codes

/// Covers: FF-01, XA-04, BRANCH-DISPOSITION-NARROWING-AND-POSTURE-GATES
/// Contract: ValueRefusal and PreEffectFailure admit single-use recovery and ReadOnlyNonIrreversible posture and narrow into PreEffect, while SettledPostEffectFailure and AmbiguousInFlightFailure refuse both and narrow into PostCustody, widening back losslessly.
/// Arrange: all four IngestDisposition::ALL variants and IngestEffectPosture::ReadOnlyNonIrreversible.
/// Act: evaluate admits_single_use_recovery, is_admitted_for_effect_posture, into_narrowing, and into_disposition across every variant.
/// Assert: booleans, narrowed variants, and widened round-trips match the exact pre-effect vs post-custody partition.
#[test]
fn disposition_narrowing_and_read_only_posture_gates_partition_all_four_arms() {
    // Arrange
    let posture = IngestEffectPosture::ReadOnlyNonIrreversible;
    let all = IngestDisposition::ALL;

    // Act
    let results: Vec<(bool, bool, IngestDispositionNarrowing, IngestDisposition)> = all
        .into_iter()
        .map(|disposition| {
            let narrowed = disposition.into_narrowing();
            let widened = match narrowed {
                IngestDispositionNarrowing::PreEffect(pre) => pre.into_disposition(),
                IngestDispositionNarrowing::PostCustody(post) => post.into_disposition(),
            };
            (
                disposition.admits_single_use_recovery(),
                disposition.is_admitted_for_effect_posture(posture),
                narrowed,
                widened,
            )
        })
        .collect();

    // Assert
    assert_eq!(
        results,
        vec![
            (
                true,
                true,
                IngestDispositionNarrowing::PreEffect(PreEffectIngestDisposition::ValueRefusal),
                IngestDisposition::ValueRefusal,
            ),
            (
                true,
                true,
                IngestDispositionNarrowing::PreEffect(PreEffectIngestDisposition::PreEffectFailure),
                IngestDisposition::PreEffectFailure,
            ),
            (
                false,
                false,
                IngestDispositionNarrowing::PostCustody(
                    PostCustodyIngestDisposition::SettledPostEffectFailure
                ),
                IngestDisposition::SettledPostEffectFailure,
            ),
            (
                false,
                false,
                IngestDispositionNarrowing::PostCustody(
                    PostCustodyIngestDisposition::AmbiguousInFlightFailure
                ),
                IngestDisposition::AmbiguousInFlightFailure,
            ),
        ]
    );
} // disposition_narrowing_and_read_only_posture_gates_partition_all_four_arms
