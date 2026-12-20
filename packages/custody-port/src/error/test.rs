//! Unit tests for closed-set ordering, identifier spellings/wire codes, disposition narrowing/widening, and [`CustodyErrorConstructionError`] diagnostics.

use std::collections::BTreeSet;
use std::error::Error;

use crate::declaration::{CustodyInputSlot, CustodyOutputSlot};

use super::interface::{
    CustodyDisposition, CustodyDispositionNarrowing, CustodyErrorConstructionError,
    CustodyErrorDomain, CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusalDetailKind,
    CustodyRefusedSlot, ExpectedWireIdentifierSpec, IdentifierNameAdmissionFn, IdentifierNameOfFn,
    IdentifierWireAdmissionFn, IdentifierWireCodeOfFn, MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS,
    MAX_UNCONSUMED_SECRET_WRAPPERS, MAX_UNCONSUMED_SINGLE_USE_WRAPPERS, PostCustodyDisposition,
    PreCustodyDisposition,
};

fn assert_strictly_ascending<T: Copy + Ord + std::fmt::Debug>(items: &[T]) {
    assert!(!items.is_empty());
    for pair in items.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{:?} must sort before {:?}",
            pair[0],
            pair[1]
        );
    }
    let btree_order: Vec<T> = BTreeSet::from_iter(items.iter().copied())
        .into_iter()
        .collect();
    assert_eq!(btree_order.as_slice(), items);
}

fn assert_wire_coded_identifier<T>(
    all: &[T],
    expected_specs: &[ExpectedWireIdentifierSpec],
    domain: CustodyErrorDomain,
    name_of: IdentifierNameOfFn<T>,
    wire_of: IdentifierWireCodeOfFn<T>,
    from_name: IdentifierNameAdmissionFn<T>,
    from_wire: IdentifierWireAdmissionFn<T>,
) where
    T: Copy
        + Eq
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = CustodyErrorConstructionError>
        + TryFrom<u8, Error = CustodyErrorConstructionError>,
{
    assert_strictly_ascending(all);
    for pair in all.windows(2) {
        assert!(wire_of(pair[0]) < wire_of(pair[1]));
    }
    assert_eq!(all.len(), expected_specs.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    for (variant, expected) in all.iter().copied().zip(expected_specs.iter().copied()) {
        assert_eq!(name_of(variant), expected.name);
        assert_eq!(wire_of(variant), expected.wire_code);
        assert_ne!(expected.wire_code, 0_u8);
        assert!(seen_names.insert(expected.name));
        assert!(seen_codes.insert(expected.wire_code));
        assert_eq!(from_name(expected.name), Ok(variant));
        assert_eq!(T::try_from(expected.name), Ok(variant));
        assert_eq!(from_wire(expected.wire_code), Ok(variant));
        assert_eq!(T::try_from(expected.wire_code), Ok(variant));
    }
    let unknown_name = "unrecognized_custody_error_identifier";
    assert_eq!(
        from_name(unknown_name),
        Err(CustodyErrorConstructionError::UnknownIdentifierName {
            domain,
            unrecognized_name: unknown_name.to_owned(),
        })
    );
    assert_eq!(
        T::try_from(unknown_name),
        Err(CustodyErrorConstructionError::UnknownIdentifierName {
            domain,
            unrecognized_name: unknown_name.to_owned(),
        })
    );
    assert_eq!(
        from_wire(0_u8),
        Err(CustodyErrorConstructionError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        T::try_from(u8::MAX),
        Err(CustodyErrorConstructionError::UnknownWireCode {
            domain,
            wire_code: u8::MAX,
        })
    );
}

const fn expected_wire_spec(name: &'static str, wire_code: u8) -> ExpectedWireIdentifierSpec {
    ExpectedWireIdentifierSpec { name, wire_code }
}

/// Covers: IW-02, IW-04, IW-05, CR-07, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: all seven wire-coded unit closed-set identifiers expose strictly ascending ALL and nonzero wire_code order, distinct canonical spellings, round-tripping boundary admissions, and fail-closed refusals on unknown names and 0/out-of-range wire codes.
/// Arrange: expected (name, wire_code) tables across all seven wire-coded unit closed-set enums.
/// Act: evaluate ALL, Ord/BTreeSet ordering, name, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid and unknown inputs.
/// Assert: every variant round-trips and sorts identically to BTreeSet order while unknown names and wire codes return UnknownIdentifierName and UnknownWireCode under the target domain.
#[test]
fn wire_coded_identifiers_enforce_ascending_order_and_boundary_admissions() {
    // Arrange
    let domain_specs = [
        expected_wire_spec("domain", 1_u8),
        expected_wire_spec("disposition", 2_u8),
        expected_wire_spec("pre_custody_disposition", 3_u8),
        expected_wire_spec("post_custody_disposition", 4_u8),
        expected_wire_spec("failed_capability", 5_u8),
        expected_wire_spec("recovery_action", 6_u8),
        expected_wire_spec("refusal_detail_kind", 7_u8),
    ];
    let disposition_specs = [
        expected_wire_spec("value_refusal", 1_u8),
        expected_wire_spec("pre_effect_failure", 2_u8),
        expected_wire_spec("settled_post_effect_failure", 3_u8),
        expected_wire_spec("ambiguous_in_flight_failure", 4_u8),
    ];
    let pre_disposition_specs = [
        expected_wire_spec("value_refusal", 1_u8),
        expected_wire_spec("pre_effect_failure", 2_u8),
    ];
    let post_disposition_specs = [
        expected_wire_spec("settled_post_effect", 1_u8),
        expected_wire_spec("ambiguous_in_flight", 2_u8),
    ];
    let capability_specs = [
        expected_wire_spec("member_selection", 1_u8),
        expected_wire_spec("slot_form_acceptance", 2_u8),
        expected_wire_spec("role_and_secret_confinement", 3_u8),
        expected_wire_spec("signing_and_anchor_authority", 4_u8),
        expected_wire_spec("recipient_envelope_storage", 5_u8),
        expected_wire_spec("single_use_issuance_storage", 6_u8),
        expected_wire_spec("publisher_seed_derivation", 7_u8),
        expected_wire_spec("wrapping_key_and_user_presence", 8_u8),
        expected_wire_spec("in_place_upgrade_verification", 9_u8),
        expected_wire_spec("root_seed_and_envelope_recovery", 10_u8),
        expected_wire_spec("revoked_device_purge", 11_u8),
        expected_wire_spec("idempotency_lease_and_outcome", 12_u8),
    ];
    let recovery_specs = [
        expected_wire_spec("correct_input_form_or_selection", 1_u8),
        expected_wire_spec("unlock_keystore_or_confirm_presence", 2_u8),
        expected_wire_spec("retain_previous_blob_and_rollback_upgrade", 3_u8),
        expected_wire_spec("recover_from_holder_seed_or_chain_history", 4_u8),
        expected_wire_spec("await_active_lease_or_reconcile_by_key", 5_u8),
        expected_wire_spec("inspect_settled_outcome_or_issue_fresh_key", 6_u8),
    ];
    let refusal_kind_specs = [
        expected_wire_spec("receipt_form_refusal", 1_u8),
        expected_wire_spec("unselected_identifier", 2_u8),
        expected_wire_spec("replayed_failure", 3_u8),
        expected_wire_spec("live_lease_conflict", 4_u8),
        expected_wire_spec("key_payload_mismatch", 5_u8),
        expected_wire_spec("already_claimed_single_use_output", 6_u8),
        expected_wire_spec("invalid_execution_idempotency_key", 7_u8),
        expected_wire_spec("missing_in_flight_resume_record", 8_u8),
        expected_wire_spec("declaration", 9_u8),
        expected_wire_spec("memory_only_secret_persistence_forbidden", 10_u8),
        expected_wire_spec("role_confinement_violation", 11_u8),
        expected_wire_spec("pairwise_pairing_material_forbidden", 12_u8),
        expected_wire_spec("issuance_parameter_set_digest_mismatch", 13_u8),
        expected_wire_spec("upgrade_identity_binding_mismatch", 14_u8),
        expected_wire_spec("held_envelope_upgrade_verification_failed", 15_u8),
        expected_wire_spec("root_recovery_binding_mismatch", 16_u8),
        expected_wire_spec("missing_custodied_entitlement_envelope", 17_u8),
    ];

    // Act
    let domain_actual = CustodyErrorDomain::ALL.map(|v| ExpectedWireIdentifierSpec {
        name: v.name(),
        wire_code: v.wire_code(),
    });
    let disposition_actual = CustodyDisposition::ALL.map(|v| ExpectedWireIdentifierSpec {
        name: v.name(),
        wire_code: v.wire_code(),
    });
    let pre_disposition_actual = PreCustodyDisposition::ALL.map(|v| ExpectedWireIdentifierSpec {
        name: v.name(),
        wire_code: v.wire_code(),
    });
    let post_disposition_actual = PostCustodyDisposition::ALL.map(|v| ExpectedWireIdentifierSpec {
        name: v.name(),
        wire_code: v.wire_code(),
    });
    let capability_actual = CustodyFailedCapability::ALL.map(|v| ExpectedWireIdentifierSpec {
        name: v.name(),
        wire_code: v.wire_code(),
    });
    let recovery_actual = CustodyRecoveryAction::ALL.map(|v| ExpectedWireIdentifierSpec {
        name: v.name(),
        wire_code: v.wire_code(),
    });
    let refusal_kind_actual = CustodyRefusalDetailKind::ALL.map(|v| ExpectedWireIdentifierSpec {
        name: v.name(),
        wire_code: v.wire_code(),
    });

    // Assert
    assert_eq!(domain_actual, domain_specs);
    assert_eq!(disposition_actual, disposition_specs);
    assert_eq!(pre_disposition_actual, pre_disposition_specs);
    assert_eq!(post_disposition_actual, post_disposition_specs);
    assert_eq!(capability_actual, capability_specs);
    assert_eq!(recovery_actual, recovery_specs);
    assert_eq!(refusal_kind_actual, refusal_kind_specs);
    assert_wire_coded_identifier(
        &CustodyErrorDomain::ALL,
        &domain_specs,
        CustodyErrorDomain::Domain,
        CustodyErrorDomain::name,
        CustodyErrorDomain::wire_code,
        CustodyErrorDomain::try_from_name,
        CustodyErrorDomain::try_from_wire_code,
    );
    assert_wire_coded_identifier(
        &CustodyDisposition::ALL,
        &disposition_specs,
        CustodyErrorDomain::Disposition,
        CustodyDisposition::name,
        CustodyDisposition::wire_code,
        CustodyDisposition::try_from_name,
        CustodyDisposition::try_from_wire_code,
    );
    assert_wire_coded_identifier(
        &PreCustodyDisposition::ALL,
        &pre_disposition_specs,
        CustodyErrorDomain::PreCustodyDisposition,
        PreCustodyDisposition::name,
        PreCustodyDisposition::wire_code,
        PreCustodyDisposition::try_from_name,
        PreCustodyDisposition::try_from_wire_code,
    );
    assert_wire_coded_identifier(
        &PostCustodyDisposition::ALL,
        &post_disposition_specs,
        CustodyErrorDomain::PostCustodyDisposition,
        PostCustodyDisposition::name,
        PostCustodyDisposition::wire_code,
        PostCustodyDisposition::try_from_name,
        PostCustodyDisposition::try_from_wire_code,
    );
    assert_wire_coded_identifier(
        &CustodyFailedCapability::ALL,
        &capability_specs,
        CustodyErrorDomain::FailedCapability,
        CustodyFailedCapability::name,
        CustodyFailedCapability::wire_code,
        CustodyFailedCapability::try_from_name,
        CustodyFailedCapability::try_from_wire_code,
    );
    assert_wire_coded_identifier(
        &CustodyRecoveryAction::ALL,
        &recovery_specs,
        CustodyErrorDomain::RecoveryAction,
        CustodyRecoveryAction::name,
        CustodyRecoveryAction::wire_code,
        CustodyRecoveryAction::try_from_name,
        CustodyRecoveryAction::try_from_wire_code,
    );
    assert_wire_coded_identifier(
        &CustodyRefusalDetailKind::ALL,
        &refusal_kind_specs,
        CustodyErrorDomain::RefusalDetailKind,
        CustodyRefusalDetailKind::name,
        CustodyRefusalDetailKind::wire_code,
        CustodyRefusalDetailKind::try_from_name,
        CustodyRefusalDetailKind::try_from_wire_code,
    );
} // wire_coded_identifiers_enforce_ascending_order_and_boundary_admissions

/// Covers: IW-02, XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: parameterized closed sums CustodyDispositionNarrowing and CustodyRefusedSlot sort deterministically by variant then carried identifier order across BTreeSet insertion.
/// Arrange: complete ordered slices of CustodyDispositionNarrowing and CustodyRefusedSlot across all variants and carried slots.
/// Act: compare adjacent elements and round-trip through BTreeSet ordering.
/// Assert: every adjacent pair satisfies strictly ascending Ord and BTreeSet iteration matches the expected order.
#[test]
fn parameterized_closed_sums_sort_deterministically() {
    // Arrange
    let narrowings = [
        CustodyDispositionNarrowing::BeforeInFlightCustody(PreCustodyDisposition::ValueRefusal),
        CustodyDispositionNarrowing::BeforeInFlightCustody(PreCustodyDisposition::PreEffectFailure),
        CustodyDispositionNarrowing::InFlightOrSettled(PostCustodyDisposition::SettledPostEffect),
        CustodyDispositionNarrowing::InFlightOrSettled(PostCustodyDisposition::AmbiguousInFlight),
    ];
    let mut slots: Vec<CustodyRefusedSlot> = CustodyInputSlot::ALL
        .into_iter()
        .map(CustodyRefusedSlot::Input)
        .collect();
    slots.extend(
        CustodyOutputSlot::ALL
            .into_iter()
            .map(CustodyRefusedSlot::Output),
    );

    // Act
    let narrowing_set: Vec<CustodyDispositionNarrowing> =
        BTreeSet::from_iter(narrowings).into_iter().collect();
    let slot_set: Vec<CustodyRefusedSlot> = BTreeSet::from_iter(slots.iter().copied())
        .into_iter()
        .collect();

    // Assert
    assert_strictly_ascending(&narrowings);
    assert_strictly_ascending(&slots);
    assert_eq!(narrowing_set.as_slice(), &narrowings);
    assert_eq!(slot_set, slots);
} // parameterized_closed_sums_sort_deterministically

/// Covers: IW-02, CR-07, BRANCH-DISPOSITION-PERMITS-RECOVERY-PRE-CUSTODY, BRANCH-DISPOSITION-FORBIDS-RECOVERY-POST-CUSTODY, BRANCH-DISPOSITION-NARROWING-AND-WIDENING
/// Contract: CustodyDisposition permits unconsumed input recovery solely on ValueRefusal and PreEffectFailure, forbids it on SettledPostEffectFailure and AmbiguousInFlightFailure, and narrows/widens bijectively across PreCustodyDisposition and PostCustodyDisposition.
/// Arrange: all four closed CustodyDisposition variants.
/// Act: evaluate permits_unconsumed_input_recovery, into_narrowing, and into_disposition on every variant.
/// Assert: pre-custody variants return true and BeforeInFlightCustody, post-custody variants return false and InFlightOrSettled, and widening recovers the exact original CustodyDisposition.
#[test]
fn disposition_recovery_gating_and_narrowing_are_bijective() {
    // Arrange
    let expected = [
        (
            CustodyDisposition::ValueRefusal,
            true,
            CustodyDispositionNarrowing::BeforeInFlightCustody(PreCustodyDisposition::ValueRefusal),
        ),
        (
            CustodyDisposition::PreEffectFailure,
            true,
            CustodyDispositionNarrowing::BeforeInFlightCustody(
                PreCustodyDisposition::PreEffectFailure,
            ),
        ),
        (
            CustodyDisposition::SettledPostEffectFailure,
            false,
            CustodyDispositionNarrowing::InFlightOrSettled(
                PostCustodyDisposition::SettledPostEffect,
            ),
        ),
        (
            CustodyDisposition::AmbiguousInFlightFailure,
            false,
            CustodyDispositionNarrowing::InFlightOrSettled(
                PostCustodyDisposition::AmbiguousInFlight,
            ),
        ),
    ];

    // Act
    let actual: Vec<(
        CustodyDisposition,
        bool,
        CustodyDispositionNarrowing,
        CustodyDisposition,
    )> = CustodyDisposition::ALL
        .into_iter()
        .map(|disposition| {
            let permits = disposition.permits_unconsumed_input_recovery();
            let narrowed = disposition.into_narrowing();
            let widened = match narrowed {
                CustodyDispositionNarrowing::BeforeInFlightCustody(pre) => pre.into_disposition(),
                CustodyDispositionNarrowing::InFlightOrSettled(post) => post.into_disposition(),
            };
            (disposition, permits, narrowed, widened)
        })
        .collect();

    // Assert
    assert_eq!(actual.len(), expected.len());
    for ((disposition, permits, narrowed, widened), (exp_disp, exp_permits, exp_narrowed)) in
        actual.into_iter().zip(expected)
    {
        assert_eq!(disposition, exp_disp);
        assert_eq!(permits, exp_permits);
        assert_eq!(narrowed, exp_narrowed);
        assert_eq!(widened, exp_disp);
    }
} // disposition_recovery_gating_and_narrowing_are_bijective

/// Covers: CR-07, XA-04, BRANCH-CONSTRUCTION-ERROR-DISPLAY-AND-SOURCE
/// Contract: CustodyErrorConstructionError formats every variant with secret-free domain, wire-code, count-bound, or disposition/replay details and returns None from std::error::Error::source.
/// Arrange: one instance of each of the 8 CustodyErrorConstructionError variants.
/// Act: format each variant via Display and query std::error::Error::source().
/// Assert: every rendered string names the expected domain, bound, disposition, or detail kind and source() returns None.
#[test]
fn construction_error_display_and_source_cover_all_variants() {
    // Arrange
    let cases = [
        (
            CustodyErrorConstructionError::UnknownIdentifierName {
                domain: CustodyErrorDomain::Disposition,
                unrecognized_name: "bad_name".to_owned(),
            },
            "disposition",
            "bad_name",
        ),
        (
            CustodyErrorConstructionError::UnknownWireCode {
                domain: CustodyErrorDomain::RecoveryAction,
                wire_code: 0_u8,
            },
            "recovery_action",
            "0",
        ),
        (
            CustodyErrorConstructionError::TooManyUnconsumedSecrets {
                actual_count: 17,
                max_count: MAX_UNCONSUMED_SECRET_WRAPPERS,
            },
            "17",
            "16",
        ),
        (
            CustodyErrorConstructionError::TooManyUnconsumedEnvelopeSecrets {
                actual_count: 8,
                max_count: MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS,
            },
            "8",
            "7",
        ),
        (
            CustodyErrorConstructionError::TooManyUnconsumedSingleUseWrappers {
                actual_count: 19,
                max_count: MAX_UNCONSUMED_SINGLE_USE_WRAPPERS,
            },
            "19",
            "16",
        ),
        (
            CustodyErrorConstructionError::UnconsumedInputsForbiddenForPostCustodyDisposition {
                disposition: CustodyDisposition::SettledPostEffectFailure,
            },
            "settled_post_effect_failure",
            "unconsumed",
        ),
        (
            CustodyErrorConstructionError::UnconsumedInputsForbiddenOnReplayOrClaimRefusal {
                detail_kind: CustodyRefusalDetailKind::ReplayedFailure,
            },
            "replayed_failure",
            "unconsumed",
        ),
        (
            CustodyErrorConstructionError::InvalidDispositionForReplayOrClaimRefusal {
                disposition: CustodyDisposition::AmbiguousInFlightFailure,
                detail_kind: CustodyRefusalDetailKind::AlreadyClaimedSingleUseOutput,
            },
            "ambiguous_in_flight_failure",
            "already_claimed_single_use_output",
        ),
    ];

    // Act
    let rendered: Vec<(String, bool)> = cases
        .iter()
        .map(|(err, _, _)| (err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    for ((text, source_is_none), (_, first_needle, second_needle)) in
        rendered.iter().zip(cases.iter())
    {
        assert!(source_is_none);
        assert!(
            text.contains(first_needle),
            "expected `{first_needle}` in `{text}`"
        );
        assert!(
            text.contains(second_needle),
            "expected `{second_needle}` in `{text}`"
        );
    }
} // construction_error_display_and_source_cover_all_variants
