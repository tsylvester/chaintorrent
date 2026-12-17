//! Unit tests for `transport-port::acceptance` closed identifiers, provenance tokens, and canonical closed-set ordering.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::TransportOperationKind;

use super::{
    AcceptTransportCompositionDeps, AcceptTransportCompositionDepsOverrides,
    AcceptTransportCompositionParams, AcceptTransportCompositionParamsOverrides,
    AcceptTransportCompositionPayload, AcceptTransportCompositionPayloadOverrides,
    MIN_PROVENANCE_LINEAGE_ID, TransportAcceptanceDomain, TransportAcceptedComposition,
    TransportAcceptedCompositionOverrides, TransportCompositionRefusal, TransportDagSlotProvenance,
    TransportDagSlotProvenanceOverrides, TransportLocatorSetProvenance,
    TransportLocatorSetProvenanceOverrides, TransportObjectTargetSlotForms,
    TransportObjectTargetSlotFormsOverrides, TransportPieceCoverageMode, TransportProvenanceToken,
    TransportProvenanceTokenConstructorParamsOverrides, TransportProvenanceTokenOverrides,
    TransportTargetProvenance, TransportTargetProvenanceOverrides,
    TransportVerifiedPiecesProvenance, TransportVerifiedPiecesProvenanceOverrides,
    TransportVerifiedPiecesSlotForms, TransportVerifiedPiecesSlotFormsOverrides,
    build_accept_transport_composition_deps, build_accept_transport_composition_params,
    build_accept_transport_composition_payload, build_transport_accepted_composition,
    build_transport_dag_slot_provenance, build_transport_locator_set_provenance,
    build_transport_object_target_slot_forms, build_transport_provenance_token,
    build_transport_provenance_token_constructor_params, build_transport_target_provenance,
    build_transport_verified_pieces_provenance, build_transport_verified_pieces_slot_forms,
};

/// Covers: IC-05, SW-01, BRANCH-ACCEPTANCE-IDENTIFIER-SPELLING, BRANCH-ACCEPTANCE-IDENTIFIER-WIRE-CODE, BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: TransportAcceptanceDomain and TransportPieceCoverageMode map ALL variants to distinct canonical snake-case spellings and nonzero wire codes (1_u8, 2_u8) that round-trip try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Arrange: ALL slices and expected canonical spellings for TransportAcceptanceDomain and TransportPieceCoverageMode.
/// Act: project name and wire_code and admit back through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Assert: every variant matches its declared spelling and nonzero wire code and round-trips every admission entrypoint.
#[test]
fn closed_acceptance_identifiers_project_spellings_and_nonzero_wire_codes_and_round_trip() {
    // Arrange
    let domain_expected = [
        (TransportAcceptanceDomain::Domain, "domain", 1_u8),
        (
            TransportAcceptanceDomain::PieceCoverageMode,
            "piece_coverage_mode",
            2_u8,
        ),
    ];
    let coverage_expected = [
        (
            TransportPieceCoverageMode::CompleteObjectExtent,
            "complete_object_extent",
            1_u8,
        ),
        (
            TransportPieceCoverageMode::IncrementalPieceWindow,
            "incremental_piece_window",
            2_u8,
        ),
    ];

    // Act
    let domain_actual: Vec<(TransportAcceptanceDomain, &'static str, u8)> =
        TransportAcceptanceDomain::ALL
            .into_iter()
            .map(|variant| (variant, variant.name(), variant.wire_code()))
            .collect();
    let coverage_actual: Vec<(TransportPieceCoverageMode, &'static str, u8)> =
        TransportPieceCoverageMode::ALL
            .into_iter()
            .map(|variant| (variant, variant.name(), variant.wire_code()))
            .collect();

    // Assert
    assert_eq!(domain_actual, domain_expected);
    assert_eq!(coverage_actual, coverage_expected);
    for (variant, spelling, code) in domain_expected {
        assert_eq!(
            TransportAcceptanceDomain::try_from_name(spelling),
            Ok(variant)
        );
        assert_eq!(TransportAcceptanceDomain::try_from(spelling), Ok(variant));
        assert_eq!(
            TransportAcceptanceDomain::try_from_wire_code(code),
            Ok(variant)
        );
        assert_eq!(TransportAcceptanceDomain::try_from(code), Ok(variant));
    }
    for (variant, spelling, code) in coverage_expected {
        assert_eq!(
            TransportPieceCoverageMode::try_from_name(spelling),
            Ok(variant)
        );
        assert_eq!(TransportPieceCoverageMode::try_from(spelling), Ok(variant));
        assert_eq!(
            TransportPieceCoverageMode::try_from_wire_code(code),
            Ok(variant)
        );
        assert_eq!(TransportPieceCoverageMode::try_from(code), Ok(variant));
    }
} // closed_acceptance_identifiers_project_spellings_and_nonzero_wire_codes_and_round_trip

/// Covers: IC-05, SW-01, BRANCH-ACCEPTANCE-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-ACCEPTANCE-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: TransportAcceptanceDomain and TransportPieceCoverageMode refuse unrecognized spellings with UnknownIdentifierName and refuse 0_u8 and out-of-range wire codes with UnknownWireCode.
/// Arrange: unrecognized spelling "partial_extent" and wire codes 0_u8, 3_u8, and u8::MAX.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> on both closed identifier types.
/// Assert: every call returns Err(UnknownIdentifierName) or Err(UnknownWireCode) carrying the exact owning TransportAcceptanceDomain.
#[test]
fn closed_acceptance_identifiers_refuse_unknown_spellings_and_unmapped_wire_codes() {
    // Arrange
    let bad_name = "partial_extent";

    // Act
    let domain_bad_name = TransportAcceptanceDomain::try_from_name(bad_name);
    let coverage_bad_name = TransportPieceCoverageMode::try_from(bad_name);
    let domain_zero_code = TransportAcceptanceDomain::try_from_wire_code(0_u8);
    let domain_high_code = TransportAcceptanceDomain::try_from(3_u8);
    let coverage_zero_code = TransportPieceCoverageMode::try_from_wire_code(0_u8);
    let coverage_high_code = TransportPieceCoverageMode::try_from(u8::MAX);

    // Assert
    assert_eq!(
        domain_bad_name,
        Err(TransportCompositionRefusal::UnknownIdentifierName {
            domain: TransportAcceptanceDomain::Domain,
            unrecognized_name: String::from(bad_name),
        })
    );
    assert_eq!(
        coverage_bad_name,
        Err(TransportCompositionRefusal::UnknownIdentifierName {
            domain: TransportAcceptanceDomain::PieceCoverageMode,
            unrecognized_name: String::from(bad_name),
        })
    );
    assert_eq!(
        domain_zero_code,
        Err(TransportCompositionRefusal::UnknownWireCode {
            domain: TransportAcceptanceDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        domain_high_code,
        Err(TransportCompositionRefusal::UnknownWireCode {
            domain: TransportAcceptanceDomain::Domain,
            wire_code: 3_u8,
        })
    );
    assert_eq!(
        coverage_zero_code,
        Err(TransportCompositionRefusal::UnknownWireCode {
            domain: TransportAcceptanceDomain::PieceCoverageMode,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        coverage_high_code,
        Err(TransportCompositionRefusal::UnknownWireCode {
            domain: TransportAcceptanceDomain::PieceCoverageMode,
            wire_code: u8::MAX,
        })
    );
} // closed_acceptance_identifiers_refuse_unknown_spellings_and_unmapped_wire_codes

/// Covers: IC-05, BRANCH-PROVENANCE-TOKEN-REFUSE-ZERO, BRANCH-PROVENANCE-TOKEN-VALID
/// Contract: TransportProvenanceToken::try_new refuses 0_u64 (< MIN_PROVENANCE_LINEAGE_ID) with ZeroProvenanceLineageId and stores nonzero u64 lineage identifiers readable via lineage_id().
/// Arrange: constructor params with lineage_id 0_u64, MIN_PROVENANCE_LINEAGE_ID (1_u64), and u64::MAX.
/// Act: invoke TransportProvenanceToken::try_new on each parameter struct and query lineage_id() on admitted tokens.
/// Assert: MIN_PROVENANCE_LINEAGE_ID equals 1_u64, 0_u64 returns Err(ZeroProvenanceLineageId), 1_u64 returns Ok with lineage_id() == 1_u64, and u64::MAX returns Ok with lineage_id() == u64::MAX.
#[test]
fn provenance_token_refuses_zero_lineage_id_and_admits_nonzero_lineages() {
    // Arrange
    let zero_params = build_transport_provenance_token_constructor_params(
        TransportProvenanceTokenConstructorParamsOverrides {
            lineage_id: Some(0_u64),
        },
    );
    let floor_params = build_transport_provenance_token_constructor_params(
        TransportProvenanceTokenConstructorParamsOverrides {
            lineage_id: Some(MIN_PROVENANCE_LINEAGE_ID),
        },
    );
    let max_params = build_transport_provenance_token_constructor_params(
        TransportProvenanceTokenConstructorParamsOverrides {
            lineage_id: Some(u64::MAX),
        },
    );

    // Act
    let zero_outcome = TransportProvenanceToken::try_new(zero_params);
    let floor_token =
        TransportProvenanceToken::try_new(floor_params).expect("floor lineage id is admitted");
    let max_token =
        TransportProvenanceToken::try_new(max_params).expect("max u64 lineage id is admitted");

    // Assert
    assert_eq!(MIN_PROVENANCE_LINEAGE_ID, 1_u64);
    assert_eq!(
        zero_outcome,
        Err(TransportCompositionRefusal::ZeroProvenanceLineageId)
    );
    assert_eq!(floor_token.lineage_id(), 1_u64);
    assert_eq!(max_token.lineage_id(), u64::MAX);
} // provenance_token_refuses_zero_lineage_id_and_admits_nonzero_lineages

/// Covers: IC-05, SW-01, BRANCH-CLOSED-SET-ORDER
/// Contract: closed-set identifiers rank strictly ascending across ALL and wire_code, and provenance tokens, slot bundles, and acceptance structs order deterministically in BTreeSet by declared field order.
/// Arrange: ALL slices of TransportAcceptanceDomain and TransportPieceCoverageMode, plus distinct pairs of provenance tokens, slot bundles, provenance bundles, deps, params, payload, and accepted composition records.
/// Act: compare adjacent ALL members and wire codes and insert distinct pairs into BTreeSet collections.
/// Assert: every ALL slice and wire_code sequence is strictly ascending and every BTreeSet orders records lexicographically by declared fields.
#[test]
fn closed_sets_provenance_bundles_and_acceptance_records_order_deterministically() {
    // Arrange
    let tok_low = build_transport_provenance_token(TransportProvenanceTokenOverrides {
        lineage_id: Some(1_u64),
    });
    let tok_high = build_transport_provenance_token(TransportProvenanceTokenOverrides {
        lineage_id: Some(2_u64),
    });
    let target_slot_low = build_transport_object_target_slot_forms(
        TransportObjectTargetSlotFormsOverrides::default(),
    );
    let target_slot_high =
        build_transport_object_target_slot_forms(TransportObjectTargetSlotFormsOverrides {
            deployment_id_form: Some(None),
            ..Default::default()
        });
    let vp_slot_low =
        build_transport_verified_pieces_slot_forms(TransportVerifiedPiecesSlotFormsOverrides {
            coverage_mode: Some(TransportPieceCoverageMode::CompleteObjectExtent),
            ..Default::default()
        });
    let vp_slot_high =
        build_transport_verified_pieces_slot_forms(TransportVerifiedPiecesSlotFormsOverrides {
            coverage_mode: Some(TransportPieceCoverageMode::IncrementalPieceWindow),
            ..Default::default()
        });
    let target_prov_low = build_transport_target_provenance(TransportTargetProvenanceOverrides {
        root_lineage: Some(tok_low),
        ..Default::default()
    });
    let target_prov_high = build_transport_target_provenance(TransportTargetProvenanceOverrides {
        root_lineage: Some(tok_high),
        ..Default::default()
    });
    let vp_prov_low =
        build_transport_verified_pieces_provenance(TransportVerifiedPiecesProvenanceOverrides {
            root_lineage: Some(tok_low),
            ..Default::default()
        });
    let vp_prov_high =
        build_transport_verified_pieces_provenance(TransportVerifiedPiecesProvenanceOverrides {
            root_lineage: Some(tok_high),
            ..Default::default()
        });
    let loc_prov_low =
        build_transport_locator_set_provenance(TransportLocatorSetProvenanceOverrides {
            root_lineage: Some(tok_low),
            ..Default::default()
        });
    let loc_prov_high =
        build_transport_locator_set_provenance(TransportLocatorSetProvenanceOverrides {
            root_lineage: Some(tok_high),
            ..Default::default()
        });
    let dag_prov_low = build_transport_dag_slot_provenance(TransportDagSlotProvenanceOverrides {
        target: Some(target_prov_low),
        ..Default::default()
    });
    let dag_prov_high = build_transport_dag_slot_provenance(TransportDagSlotProvenanceOverrides {
        target: Some(target_prov_high),
        ..Default::default()
    });
    let deps_a = build_accept_transport_composition_deps(AcceptTransportCompositionDepsOverrides);
    let params_low =
        build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
            execution_scope: Some(IdempotencyScopeKind::StageExecution),
            ..Default::default()
        });
    let params_high =
        build_accept_transport_composition_params(AcceptTransportCompositionParamsOverrides {
            execution_scope: Some(IdempotencyScopeKind::InnerFamilyCall),
            ..Default::default()
        });
    let payload_low =
        build_accept_transport_composition_payload(AcceptTransportCompositionPayloadOverrides {
            dag_provenance: Some(None),
            ..Default::default()
        });
    let payload_high =
        build_accept_transport_composition_payload(AcceptTransportCompositionPayloadOverrides {
            dag_provenance: Some(Some(dag_prov_low)),
            ..Default::default()
        });
    let accepted_low =
        build_transport_accepted_composition(TransportAcceptedCompositionOverrides {
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            ..Default::default()
        });
    let accepted_high =
        build_transport_accepted_composition(TransportAcceptedCompositionOverrides {
            operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
            ..Default::default()
        });

    // Act
    let domain_set: Vec<TransportAcceptanceDomain> = BTreeSet::from([
        TransportAcceptanceDomain::PieceCoverageMode,
        TransportAcceptanceDomain::Domain,
    ])
    .into_iter()
    .collect();
    let coverage_set: Vec<TransportPieceCoverageMode> = BTreeSet::from([
        TransportPieceCoverageMode::IncrementalPieceWindow,
        TransportPieceCoverageMode::CompleteObjectExtent,
    ])
    .into_iter()
    .collect();
    let tok_set: Vec<TransportProvenanceToken> =
        BTreeSet::from([tok_high, tok_low]).into_iter().collect();
    let target_slot_set: Vec<TransportObjectTargetSlotForms> =
        BTreeSet::from([target_slot_low, target_slot_high])
            .into_iter()
            .collect();
    let vp_slot_set: Vec<TransportVerifiedPiecesSlotForms> =
        BTreeSet::from([vp_slot_high.clone(), vp_slot_low.clone()])
            .into_iter()
            .collect();
    let target_prov_set: Vec<TransportTargetProvenance> =
        BTreeSet::from([target_prov_high, target_prov_low])
            .into_iter()
            .collect();
    let vp_prov_set: Vec<TransportVerifiedPiecesProvenance> =
        BTreeSet::from([vp_prov_high, vp_prov_low])
            .into_iter()
            .collect();
    let loc_prov_set: Vec<TransportLocatorSetProvenance> =
        BTreeSet::from([loc_prov_high, loc_prov_low])
            .into_iter()
            .collect();
    let dag_prov_set: Vec<TransportDagSlotProvenance> =
        BTreeSet::from([dag_prov_high, dag_prov_low])
            .into_iter()
            .collect();
    let deps_set: Vec<AcceptTransportCompositionDeps> =
        BTreeSet::from([deps_a, deps_a]).into_iter().collect();
    let params_set: Vec<AcceptTransportCompositionParams> =
        BTreeSet::from([params_high.clone(), params_low.clone()])
            .into_iter()
            .collect();
    let payload_set: Vec<AcceptTransportCompositionPayload> =
        BTreeSet::from([payload_high.clone(), payload_low.clone()])
            .into_iter()
            .collect();
    let accepted_set: Vec<TransportAcceptedComposition> =
        BTreeSet::from([accepted_high, accepted_low])
            .into_iter()
            .collect();

    // Assert
    assert!(TransportAcceptanceDomain::ALL[0] < TransportAcceptanceDomain::ALL[1]);
    assert_eq!(domain_set, TransportAcceptanceDomain::ALL);
    assert!(
        TransportAcceptanceDomain::ALL[0].wire_code()
            < TransportAcceptanceDomain::ALL[1].wire_code()
    );
    assert!(TransportPieceCoverageMode::ALL[0] < TransportPieceCoverageMode::ALL[1]);
    assert_eq!(coverage_set, TransportPieceCoverageMode::ALL);
    assert!(
        TransportPieceCoverageMode::ALL[0].wire_code()
            < TransportPieceCoverageMode::ALL[1].wire_code()
    );
    assert!(tok_low < tok_high);
    assert_eq!(tok_set, vec![tok_low, tok_high]);
    assert!(target_slot_high < target_slot_low);
    assert_eq!(target_slot_set, vec![target_slot_high, target_slot_low]);
    assert!(vp_slot_low < vp_slot_high);
    assert_eq!(vp_slot_set, vec![vp_slot_low, vp_slot_high]);
    assert!(target_prov_low < target_prov_high);
    assert_eq!(target_prov_set, vec![target_prov_low, target_prov_high]);
    assert!(vp_prov_low < vp_prov_high);
    assert_eq!(vp_prov_set, vec![vp_prov_low, vp_prov_high]);
    assert!(loc_prov_low < loc_prov_high);
    assert_eq!(loc_prov_set, vec![loc_prov_low, loc_prov_high]);
    assert!(dag_prov_low < dag_prov_high);
    assert_eq!(dag_prov_set, vec![dag_prov_low, dag_prov_high]);
    assert_eq!(deps_set, vec![deps_a]);
    assert!(params_low < params_high);
    assert_eq!(params_set, vec![params_low, params_high]);
    assert!(payload_low < payload_high);
    assert_eq!(payload_set, vec![payload_low, payload_high]);
    assert!(accepted_low < accepted_high);
    assert_eq!(accepted_set, vec![accepted_low, accepted_high]);
} // closed_sets_provenance_bundles_and_acceptance_records_order_deterministically
