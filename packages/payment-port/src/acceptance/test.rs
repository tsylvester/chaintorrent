//! Unit tests for [`DownstreamRefusalPosture`], [`PaymentStageFinalityWiring`], canonical ordering, and `test-support` builders in [`super`].

use std::collections::BTreeSet;

use crate::declaration::PaymentOperationKind;

use super::{
    AdmitPaymentCompositionFn, DownstreamRefusalPosture, PaymentAcceptanceDepsOverrides,
    PaymentAcceptanceParamsOverrides, PaymentAcceptancePayloadOverrides,
    PaymentAcceptedFormsOverrides, PaymentCompositionRefusal, PaymentStageFinalityWiringOverrides,
    admit_payment_composition, build_payment_acceptance_deps, build_payment_acceptance_params,
    build_payment_acceptance_payload, build_payment_accepted_forms,
    build_payment_stage_finality_wiring, mock_admit_payment_composition,
};

/// Covers: IC-05, LC-05, LC-10, BRANCH-CLOSED-SET-ORDER
/// Contract: DownstreamRefusalPosture::ALL is strictly ascending in derived Ord and wire_code order, matches BTreeSet iteration order, and PaymentStageFinalityWiring compares deterministically by fields in declared order.
/// Arrange: DownstreamRefusalPosture::ALL and six PaymentStageFinalityWiring values spanning distinct finalizer, compensation, and downstream_refusal_posture fields, including finalizer-only and compensation-only values.
/// Act: inspect adjacent pairs and BTreeSet collection of DownstreamRefusalPosture::ALL, and collect scrambled PaymentStageFinalityWiring values into a BTreeSet.
/// Assert: ALL matches BTreeSet order with strictly ascending wire codes [1, 2], and BTreeSet orders the wiring values deterministically by declared field order.
#[test]
fn closed_set_posture_and_wiring_canonical_order() {
    // Arrange
    let all = DownstreamRefusalPosture::ALL;
    let wiring_terminal_isolated =
        build_payment_stage_finality_wiring(PaymentStageFinalityWiringOverrides {
            finalizer_operation: Some(None),
            compensation_operation: Some(None),
            downstream_refusal_posture: Some(DownstreamRefusalPosture::Isolated),
        });
    let wiring_terminal_upstream =
        build_payment_stage_finality_wiring(PaymentStageFinalityWiringOverrides {
            finalizer_operation: Some(None),
            compensation_operation: Some(None),
            downstream_refusal_posture: Some(DownstreamRefusalPosture::UpstreamOfRefusal),
        });
    let wiring_compensable_isolated =
        build_payment_stage_finality_wiring(PaymentStageFinalityWiringOverrides::default());
    let wiring_compensable_upstream =
        build_payment_stage_finality_wiring(PaymentStageFinalityWiringOverrides {
            downstream_refusal_posture: Some(DownstreamRefusalPosture::UpstreamOfRefusal),
            ..PaymentStageFinalityWiringOverrides::default()
        });

    let wiring_compensation_only =
        build_payment_stage_finality_wiring(PaymentStageFinalityWiringOverrides {
            finalizer_operation: Some(None),
            ..PaymentStageFinalityWiringOverrides::default()
        });
    let wiring_finalizer_only =
        build_payment_stage_finality_wiring(PaymentStageFinalityWiringOverrides {
            compensation_operation: Some(None),
            ..PaymentStageFinalityWiringOverrides::default()
        });

    // Act
    let posture_set: BTreeSet<DownstreamRefusalPosture> = all.into_iter().collect();
    let posture_from_set: Vec<DownstreamRefusalPosture> = posture_set.into_iter().collect();
    let wire_codes: Vec<u8> = all
        .into_iter()
        .map(DownstreamRefusalPosture::wire_code)
        .collect();
    let wiring_set: BTreeSet<_> = [
        wiring_compensable_upstream,
        wiring_terminal_upstream,
        wiring_compensable_isolated,
        wiring_terminal_isolated,
        wiring_finalizer_only,
        wiring_compensation_only,
    ]
    .into_iter()
    .collect();
    let ordered_wirings: Vec<_> = wiring_set.into_iter().collect();

    // Assert
    assert_eq!(
        all,
        [
            DownstreamRefusalPosture::Isolated,
            DownstreamRefusalPosture::UpstreamOfRefusal
        ]
    );
    assert_eq!(posture_from_set, all);
    assert!(all[0] < all[1]);
    assert_eq!(wire_codes, vec![1_u8, 2_u8]);
    assert_eq!(
        ordered_wirings,
        vec![
            wiring_terminal_isolated,
            wiring_terminal_upstream,
            wiring_compensation_only,
            wiring_finalizer_only,
            wiring_compensable_isolated,
            wiring_compensable_upstream,
        ]
    );
} // closed_set_posture_and_wiring_canonical_order

/// Covers: IC-05, LC-05, LC-10, BRANCH-POSTURE-SPELLING, BRANCH-POSTURE-WIRE-CODE, BRANCH-POSTURE-ADMIT-KNOWN-NAME, BRANCH-POSTURE-ADMIT-KNOWN-WIRE-CODE
/// Contract: every DownstreamRefusalPosture variant maps to its distinct snake-case spelling and nonzero u8 wire code and round-trips through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Arrange: canonical pairs of (DownstreamRefusalPosture, expected spelling, expected wire code) across ALL.
/// Act: read name(), read wire_code(), and admit both via try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Assert: spellings equal "isolated" and "upstream_of_refusal", wire codes equal 1_u8 and 2_u8, and every boundary admission returns Ok(expected_variant).
#[test]
fn downstream_refusal_posture_spelling_wire_code_and_round_trip() {
    // Arrange
    let cases = [
        (
            "isolated",
            DownstreamRefusalPosture::Isolated,
            "isolated",
            1_u8,
        ),
        (
            "upstream of refusal",
            DownstreamRefusalPosture::UpstreamOfRefusal,
            "upstream_of_refusal",
            2_u8,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|&(_, variant, expected_name, expected_code)| {
            (
                variant.name(),
                variant.wire_code(),
                DownstreamRefusalPosture::try_from_name(expected_name),
                DownstreamRefusalPosture::try_from(expected_name),
                DownstreamRefusalPosture::try_from_wire_code(expected_code),
                DownstreamRefusalPosture::try_from(expected_code),
            )
        })
        .collect();

    // Assert
    for ((case, variant, expected_name, expected_code), row) in cases.iter().zip(actual.iter()) {
        assert_eq!(row.0, *expected_name, "{case}");
        assert_eq!(row.1, *expected_code, "{case}");
        assert_eq!(row.2, Ok(*variant), "{case}");
        assert_eq!(row.3, Ok(*variant), "{case}");
        assert_eq!(row.4, Ok(*variant), "{case}");
        assert_eq!(row.5, Ok(*variant), "{case}");
    }
} // downstream_refusal_posture_spelling_wire_code_and_round_trip

/// Covers: IC-05, LC-05, LC-10, BRANCH-POSTURE-REFUSE-UNKNOWN-NAME, BRANCH-POSTURE-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: DownstreamRefusalPosture boundary admission fails closed on unrecognized spellings and on 0_u8 or out-of-range wire codes.
/// Arrange: unrecognized posture spellings ("", "Isolated", "isolated ", "concurrent") and unrecognized wire codes (0_u8, 3_u8, u8::MAX).
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across all invalid boundary inputs.
/// Assert: every unknown name returns Err(UnknownPostureName) with exact unrecognized_name and every unknown wire code returns Err(UnknownPostureWireCode) with exact wire_code.
#[test]
fn downstream_refusal_posture_refuses_unknown_names_and_wire_codes() {
    // Arrange
    let bad_names = [
        ("empty name", ""),
        ("capitalized name", "Isolated"),
        ("trailing space", "isolated "),
        ("undeclared name", "concurrent"),
    ];
    let bad_codes = [
        ("reserved zero", 0_u8),
        ("first code past the range", 3_u8),
        ("largest code", u8::MAX),
    ];

    // Act
    let name_outcomes: Vec<_> = bad_names
        .iter()
        .map(|&(_, bad)| {
            (
                DownstreamRefusalPosture::try_from_name(bad),
                DownstreamRefusalPosture::try_from(bad),
            )
        })
        .collect();
    let code_outcomes: Vec<_> = bad_codes
        .iter()
        .map(|&(_, code)| {
            (
                DownstreamRefusalPosture::try_from_wire_code(code),
                DownstreamRefusalPosture::try_from(code),
            )
        })
        .collect();

    // Assert
    for (&(case, bad), (direct, via_try_from)) in bad_names.iter().zip(name_outcomes.iter()) {
        let expected = Err(PaymentCompositionRefusal::UnknownPostureName {
            unrecognized_name: bad.to_owned(),
        });
        assert_eq!(direct, &expected, "{case}");
        assert_eq!(via_try_from, &expected, "{case}");
    }
    for (&(case, code), (direct, via_try_from)) in bad_codes.iter().zip(code_outcomes.iter()) {
        let expected = Err(PaymentCompositionRefusal::UnknownPostureWireCode { wire_code: code });
        assert_eq!(direct, &expected, "{case}");
        assert_eq!(via_try_from, &expected, "{case}");
    }
} // downstream_refusal_posture_refuses_unknown_names_and_wire_codes

/// Covers: IC-05, LC-05, LC-10, RO-02, BS28, BRANCH-ACCEPT-COMPENSABLE-LOCK-ADMITTED
/// Contract: test-support builders produce valid aligned default acceptance inputs and mock_admit_payment_composition satisfies AdmitPaymentCompositionFn returning matching PaymentAcceptedForms.
/// Arrange: default acceptance deps, params, payload, expected accepted forms, and function-pointer bindings for both admit_payment_composition and mock_admit_payment_composition.
/// Act: invoke both function pointers with default built inputs.
/// Assert: both return Ok equal to build_payment_accepted_forms defaults with CreateLock operation kind.
#[test]
fn acceptance_builders_and_function_mock_align_with_production_signature() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides::default());
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides::default());
    let expected = build_payment_accepted_forms(PaymentAcceptedFormsOverrides::default());
    let prod_fn: AdmitPaymentCompositionFn = admit_payment_composition;
    let mock_fn: AdmitPaymentCompositionFn = mock_admit_payment_composition;

    // Act
    let prod_outcome = prod_fn(&deps, params.clone(), payload);
    let mock_outcome = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(expected.operation_kind, PaymentOperationKind::CreateLock);
    assert_eq!(prod_outcome, Ok(expected.clone()));
    assert_eq!(mock_outcome, Ok(expected));
} // acceptance_builders_and_function_mock_align_with_production_signature
