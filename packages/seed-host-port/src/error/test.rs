//! Unit tests for closed-set identifier canonical spellings, wire codes, total ordering, boundary admissions, disposition classification, slot boundaries, and upstream boundary errors in [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Debug, Display};

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};
use protocol_products::piece_geometry::PieceGeometryError;
use protocol_products::swarm_locators::SwarmLocatorsError;

use crate::declaration::{SeedHostDeclarationError, SeedHostInputSlot, SeedHostOutputSlot};

use super::{
    SeedHostBoundaryError, SeedHostCustodyChallengeFailureKind, SeedHostDisposition,
    SeedHostErrorCauseKind, SeedHostErrorDomain, SeedHostHoldingConflictKind, SeedHostSlotBoundary,
    SeedHostSlotDirection, SeedHostValidationError,
};

struct ClosedIdentifierSpec<'a, T> {
    domain: SeedHostErrorDomain,
    all: &'a [T],
    expected: &'a [(T, &'static str, u8)],
    name_of: fn(T) -> &'static str,
    wire_code_of: fn(T) -> u8,
    try_from_name: fn(&str) -> Result<T, SeedHostValidationError>,
    try_from_wire_code: fn(u8) -> Result<T, SeedHostValidationError>,
    out_of_range_code: u8,
}

fn assert_closed_identifier_contract<T>(spec: &ClosedIdentifierSpec<'_, T>)
where
    T: Copy
        + Debug
        + Display
        + Eq
        + Ord
        + TryFrom<&'static str, Error = SeedHostValidationError>
        + TryFrom<u8, Error = SeedHostValidationError>,
{
    assert_eq!(spec.all.len(), spec.expected.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    for window in spec.all.windows(2) {
        assert!(window[0] < window[1]);
        assert!((spec.wire_code_of)(window[0]) < (spec.wire_code_of)(window[1]));
    }
    for (actual_variant, (expected_variant, expected_name, expected_code)) in
        spec.all.iter().copied().zip(spec.expected.iter().copied())
    {
        assert_eq!(actual_variant, expected_variant);
        assert_eq!((spec.name_of)(actual_variant), expected_name);
        assert_eq!(actual_variant.to_string(), expected_name);
        assert_eq!((spec.wire_code_of)(actual_variant), expected_code);
        assert_ne!(expected_code, 0_u8);
        assert!(seen_names.insert(expected_name));
        assert!(seen_codes.insert(expected_code));
        assert_eq!((spec.try_from_name)(expected_name), Ok(actual_variant));
        assert_eq!(T::try_from(expected_name), Ok(actual_variant));
        assert_eq!((spec.try_from_wire_code)(expected_code), Ok(actual_variant));
        assert_eq!(T::try_from(expected_code), Ok(actual_variant));
    }

    let expected_unknown_name = Err(SeedHostValidationError::UnknownIdentifierName {
        domain: spec.domain,
        unrecognized_name: String::from("unrecognized_boundary_token"),
    });
    assert_eq!(
        (spec.try_from_name)("unrecognized_boundary_token"),
        expected_unknown_name
    );
    assert_eq!(
        T::try_from("unrecognized_boundary_token"),
        expected_unknown_name
    );

    let expected_zero_code = Err(SeedHostValidationError::UnknownWireCode {
        domain: spec.domain,
        wire_code: 0_u8,
    });
    assert_eq!((spec.try_from_wire_code)(0_u8), expected_zero_code);
    assert_eq!(T::try_from(0_u8), expected_zero_code);

    let expected_out_of_range = Err(SeedHostValidationError::UnknownWireCode {
        domain: spec.domain,
        wire_code: spec.out_of_range_code,
    });
    assert_eq!(
        (spec.try_from_wire_code)(spec.out_of_range_code),
        expected_out_of_range
    );
    assert_eq!(T::try_from(spec.out_of_range_code), expected_out_of_range);
}

/// Covers: SW-03, SW-04, BRANCH-IDENTIFIER-CANONICAL-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every closed-set identifier enum in seed_host_port::error maps ALL in strict ascending Ord and nonzero wire_code order to distinct canonical snake-case spellings, round-trips known names and wire codes, and fails closed on unknown names, 0_u8, and out-of-range wire codes.
/// Arrange: expected (variant, canonical spelling, nonzero u8 wire_code) tables for all six closed-set identifier enums.
/// Act: evaluate ALL, name, Display, wire_code, Ord, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid and invalid inputs.
/// Assert: every enum's ALL slice is strictly ascending, every spelling and wire code matches its declared literal and round-trips, and unrecognized names and 0_u8/out-of-range codes return UnknownIdentifierName and UnknownWireCode under the target SeedHostErrorDomain.
#[test]
fn closed_identifiers_round_trip_canonical_spellings_wire_codes_and_refuse_unknowns() {
    // Arrange
    let domain_expected = [
        (SeedHostErrorDomain::Domain, "domain", 1_u8),
        (SeedHostErrorDomain::Disposition, "disposition", 2_u8),
        (SeedHostErrorDomain::SlotDirection, "slot_direction", 3_u8),
        (
            SeedHostErrorDomain::ChallengeFailureKind,
            "challenge_failure_kind",
            4_u8,
        ),
        (
            SeedHostErrorDomain::HoldingConflictKind,
            "holding_conflict_kind",
            5_u8,
        ),
        (SeedHostErrorDomain::CauseKind, "cause_kind", 6_u8),
    ];
    let disposition_expected = [
        (SeedHostDisposition::ValueRefusal, "value_refusal", 1_u8),
        (
            SeedHostDisposition::PreEffectFailure,
            "pre_effect_failure",
            2_u8,
        ),
        (
            SeedHostDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
            3_u8,
        ),
        (
            SeedHostDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
            4_u8,
        ),
    ];
    let direction_expected = [
        (SeedHostSlotDirection::Input, "input", 1_u8),
        (SeedHostSlotDirection::Output, "output", 2_u8),
    ];
    let challenge_expected = [
        (
            SeedHostCustodyChallengeFailureKind::FalsePossessionMissingObject,
            "false_possession_missing_object",
            1_u8,
        ),
        (
            SeedHostCustodyChallengeFailureKind::ExternalLocatorUnmapped,
            "external_locator_unmapped",
            2_u8,
        ),
        (
            SeedHostCustodyChallengeFailureKind::ChallengeResponseRelationMismatch,
            "challenge_response_relation_mismatch",
            3_u8,
        ),
        (
            SeedHostCustodyChallengeFailureKind::MerkleAuthenticationInvalid,
            "merkle_authentication_invalid",
            4_u8,
        ),
        (
            SeedHostCustodyChallengeFailureKind::UnverifiedCustodyState,
            "unverified_custody_state",
            5_u8,
        ),
    ];
    let conflict_expected = [
        (
            SeedHostHoldingConflictKind::HoldingNotFound,
            "holding_not_found",
            1_u8,
        ),
        (
            SeedHostHoldingConflictKind::ObligatedHoldingNonEvictable,
            "obligated_holding_non_evictable",
            2_u8,
        ),
        (
            SeedHostHoldingConflictKind::ObligatedHoldingDowngradeForbidden,
            "obligated_holding_downgrade_forbidden",
            3_u8,
        ),
        (
            SeedHostHoldingConflictKind::InvalidCustodyStateTransition,
            "invalid_custody_state_transition",
            4_u8,
        ),
        (
            SeedHostHoldingConflictKind::ImmutableMetadataMismatch,
            "immutable_metadata_mismatch",
            5_u8,
        ),
    ];
    let cause_expected = [
        (SeedHostErrorCauseKind::MemberSource, "member_source", 1_u8),
        (
            SeedHostErrorCauseKind::RefusalDetail,
            "refusal_detail",
            2_u8,
        ),
    ];

    // Act
    assert_closed_identifier_contract(&ClosedIdentifierSpec {
        domain: SeedHostErrorDomain::Domain,
        all: &SeedHostErrorDomain::ALL,
        expected: &domain_expected,
        name_of: SeedHostErrorDomain::name,
        wire_code_of: SeedHostErrorDomain::wire_code,
        try_from_name: SeedHostErrorDomain::try_from_name,
        try_from_wire_code: SeedHostErrorDomain::try_from_wire_code,
        out_of_range_code: 7_u8,
    });
    assert_closed_identifier_contract(&ClosedIdentifierSpec {
        domain: SeedHostErrorDomain::Disposition,
        all: &SeedHostDisposition::ALL,
        expected: &disposition_expected,
        name_of: SeedHostDisposition::name,
        wire_code_of: SeedHostDisposition::wire_code,
        try_from_name: SeedHostDisposition::try_from_name,
        try_from_wire_code: SeedHostDisposition::try_from_wire_code,
        out_of_range_code: 5_u8,
    });
    assert_closed_identifier_contract(&ClosedIdentifierSpec {
        domain: SeedHostErrorDomain::SlotDirection,
        all: &SeedHostSlotDirection::ALL,
        expected: &direction_expected,
        name_of: SeedHostSlotDirection::name,
        wire_code_of: SeedHostSlotDirection::wire_code,
        try_from_name: SeedHostSlotDirection::try_from_name,
        try_from_wire_code: SeedHostSlotDirection::try_from_wire_code,
        out_of_range_code: 3_u8,
    });
    assert_closed_identifier_contract(&ClosedIdentifierSpec {
        domain: SeedHostErrorDomain::ChallengeFailureKind,
        all: &SeedHostCustodyChallengeFailureKind::ALL,
        expected: &challenge_expected,
        name_of: SeedHostCustodyChallengeFailureKind::name,
        wire_code_of: SeedHostCustodyChallengeFailureKind::wire_code,
        try_from_name: SeedHostCustodyChallengeFailureKind::try_from_name,
        try_from_wire_code: SeedHostCustodyChallengeFailureKind::try_from_wire_code,
        out_of_range_code: 6_u8,
    });
    assert_closed_identifier_contract(&ClosedIdentifierSpec {
        domain: SeedHostErrorDomain::HoldingConflictKind,
        all: &SeedHostHoldingConflictKind::ALL,
        expected: &conflict_expected,
        name_of: SeedHostHoldingConflictKind::name,
        wire_code_of: SeedHostHoldingConflictKind::wire_code,
        try_from_name: SeedHostHoldingConflictKind::try_from_name,
        try_from_wire_code: SeedHostHoldingConflictKind::try_from_wire_code,
        out_of_range_code: 6_u8,
    });
    let final_domain_count = SeedHostErrorDomain::ALL.len();

    // Assert
    assert_closed_identifier_contract(&ClosedIdentifierSpec {
        domain: SeedHostErrorDomain::CauseKind,
        all: &SeedHostErrorCauseKind::ALL,
        expected: &cause_expected,
        name_of: SeedHostErrorCauseKind::name,
        wire_code_of: SeedHostErrorCauseKind::wire_code,
        try_from_name: SeedHostErrorCauseKind::try_from_name,
        try_from_wire_code: SeedHostErrorCauseKind::try_from_wire_code,
        out_of_range_code: 3_u8,
    });
    assert_eq!(final_domain_count, 6);
} // closed_identifiers_round_trip_canonical_spellings_wire_codes_and_refuse_unknowns

/// Covers: SW-03, BRANCH-DISPOSITION-RECOVERY-AND-RECONCILIATION
/// Contract: SeedHostDisposition admits single-use ticket recovery solely on ValueRefusal and PreEffectFailure, and requires crash/lease reconciliation solely on AmbiguousInFlightFailure.
/// Arrange: SeedHostDisposition::ALL across all four closed failure dispositions.
/// Act: project (variant, admits_single_use_recovery(), requires_reconciliation()) for every variant.
/// Assert: ValueRefusal -> (true, false), PreEffectFailure -> (true, false), SettledPostEffectFailure -> (false, false), and AmbiguousInFlightFailure -> (false, true).
#[test]
fn disposition_classifies_single_use_recovery_and_reconciliation_obligations() {
    // Arrange
    let all = SeedHostDisposition::ALL;

    // Act
    let actual: Vec<(SeedHostDisposition, bool, bool)> = all
        .into_iter()
        .map(|d| {
            (
                d,
                d.admits_single_use_recovery(),
                d.requires_reconciliation(),
            )
        })
        .collect();

    // Assert
    assert_eq!(
        actual,
        vec![
            (SeedHostDisposition::ValueRefusal, true, false),
            (SeedHostDisposition::PreEffectFailure, true, false),
            (SeedHostDisposition::SettledPostEffectFailure, false, false),
            (SeedHostDisposition::AmbiguousInFlightFailure, false, true),
        ]
    );
} // disposition_classifies_single_use_recovery_and_reconciliation_obligations

/// Covers: SW-03, BRANCH-SLOT-BOUNDARY-PROJECTIONS-AND-DISPLAY
/// Contract: SeedHostSlotBoundary projects direction, typed input/output slot accessors, canonical slot_name, <direction>:<slot_name> Display text, and total Ord ordering by variant then inner slot.
/// Arrange: Input(TargetRoot), Input(SingleUseTicket), Output(Root), and Output(AuditPacket).
/// Act: evaluate direction, input_slot, output_slot, slot_name, Display::to_string, and Ord comparisons across Input and Output variants.
/// Assert: Input projects (Input, Some(slot), None, slot.name(), "input:<slot>"), Output projects (Output, None, Some(slot), slot.name(), "output:<slot>"), and Input(TargetRoot) < Input(SingleUseTicket) < Output(Root) < Output(AuditPacket).
#[test]
fn slot_boundary_projects_direction_typed_slots_display_and_total_order() {
    // Arrange
    let input_root = SeedHostSlotBoundary::Input(SeedHostInputSlot::TargetRoot);
    let input_ticket = SeedHostSlotBoundary::Input(SeedHostInputSlot::SingleUseTicket);
    let output_root = SeedHostSlotBoundary::Output(SeedHostOutputSlot::Root);
    let output_audit = SeedHostSlotBoundary::Output(SeedHostOutputSlot::AuditPacket);

    // Act
    let input_projection = (
        input_root.direction(),
        input_root.input_slot(),
        input_root.output_slot(),
        input_root.slot_name(),
        input_root.to_string(),
    );
    let output_projection = (
        output_audit.direction(),
        output_audit.input_slot(),
        output_audit.output_slot(),
        output_audit.slot_name(),
        output_audit.to_string(),
    );

    // Assert
    assert_eq!(
        input_projection,
        (
            SeedHostSlotDirection::Input,
            Some(SeedHostInputSlot::TargetRoot),
            None,
            "target_root",
            String::from("input:target_root"),
        )
    );
    assert_eq!(
        output_projection,
        (
            SeedHostSlotDirection::Output,
            None,
            Some(SeedHostOutputSlot::AuditPacket),
            "emitted_audit_packet",
            String::from("output:emitted_audit_packet"),
        )
    );
    assert!(input_root < input_ticket);
    assert!(input_ticket < output_root);
    assert!(output_root < output_audit);
} // slot_boundary_projects_direction_typed_slots_display_and_total_order

/// Covers: SW-03, SW-04, BRANCH-BOUNDARY-ERROR-CONVERSION-DISPLAY-AND-SOURCE
/// Contract: SeedHostBoundaryError wraps all eight upstream declaration, wrapper, and protocol-product errors unchanged via From, delegates Display to the inner error, and exposes the inner error via std::error::Error::source.
/// Arrange: one representative typed error value from each of the eight upstream modules cross-referenced by seed_host_port::error.
/// Act: convert each upstream error into SeedHostBoundaryError via From, format via Display, and downcast std::error::Error::source back to the upstream error type.
/// Assert: every variant equals its expected SeedHostBoundaryError constructor, renders the exact inner Display message, and downcasts Error::source to Some(&upstream_error).
#[test]
fn boundary_error_wraps_all_eight_upstream_errors_unchanged_with_display_and_source() {
    // Arrange
    let decl_err = SeedHostDeclarationError::ObligatedHoldingEvictionForbidden;
    let secret_err = SecretWrapperError::EmptyDigestKey;
    let single_use_err = SingleUseWrapperError::ZeroDeclaredByteLength;
    let idem_err = IdempotencyPrimitiveError::ZeroCorrelationId;
    let deploy_err = DeploymentIdentityError::ZeroDeploymentId;
    let geom_err = PieceGeometryError::EmptyProductEncoding;
    let merkle_err = MerkleCommitmentError::AllZeroMerkleRoot {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let swarm_err = SwarmLocatorsError::EmptyCanonicalEncoding;

    // Act
    let b_decl = SeedHostBoundaryError::from(decl_err.clone());
    let b_secret = SeedHostBoundaryError::from(secret_err);
    let b_single = SeedHostBoundaryError::from(single_use_err);
    let b_idem = SeedHostBoundaryError::from(idem_err);
    let b_deploy = SeedHostBoundaryError::from(deploy_err.clone());
    let b_geom = SeedHostBoundaryError::from(geom_err.clone());
    let b_merkle = SeedHostBoundaryError::from(merkle_err.clone());
    let b_swarm = SeedHostBoundaryError::from(swarm_err.clone());

    // Assert
    assert_eq!(b_decl, SeedHostBoundaryError::Declaration(decl_err.clone()));
    assert_eq!(b_decl.to_string(), decl_err.to_string());
    assert_eq!(
        b_decl
            .source()
            .and_then(|s| s.downcast_ref::<SeedHostDeclarationError>()),
        Some(&decl_err)
    );

    assert_eq!(b_secret, SeedHostBoundaryError::SecretWrapper(secret_err));
    assert_eq!(b_secret.to_string(), secret_err.to_string());
    assert_eq!(
        b_secret
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&secret_err)
    );

    assert_eq!(
        b_single,
        SeedHostBoundaryError::SingleUseWrapper(single_use_err)
    );
    assert_eq!(b_single.to_string(), single_use_err.to_string());
    assert_eq!(
        b_single
            .source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&single_use_err)
    );

    assert_eq!(
        b_idem,
        SeedHostBoundaryError::IdempotencyPrimitive(idem_err)
    );
    assert_eq!(b_idem.to_string(), idem_err.to_string());
    assert_eq!(
        b_idem
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>()),
        Some(&idem_err)
    );

    assert_eq!(
        b_deploy,
        SeedHostBoundaryError::DeploymentIdentity(deploy_err.clone())
    );
    assert_eq!(b_deploy.to_string(), deploy_err.to_string());
    assert_eq!(
        b_deploy
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&deploy_err)
    );

    assert_eq!(
        b_geom,
        SeedHostBoundaryError::PieceGeometry(geom_err.clone())
    );
    assert_eq!(b_geom.to_string(), geom_err.to_string());
    assert_eq!(
        b_geom
            .source()
            .and_then(|s| s.downcast_ref::<PieceGeometryError>()),
        Some(&geom_err)
    );

    assert_eq!(
        b_merkle,
        SeedHostBoundaryError::MerkleCommitment(merkle_err.clone())
    );
    assert_eq!(b_merkle.to_string(), merkle_err.to_string());
    assert_eq!(
        b_merkle
            .source()
            .and_then(|s| s.downcast_ref::<MerkleCommitmentError>()),
        Some(&merkle_err)
    );

    assert_eq!(
        b_swarm,
        SeedHostBoundaryError::SwarmLocators(swarm_err.clone())
    );
    assert_eq!(b_swarm.to_string(), swarm_err.to_string());
    assert_eq!(
        b_swarm
            .source()
            .and_then(|s| s.downcast_ref::<SwarmLocatorsError>()),
        Some(&swarm_err)
    );
} // boundary_error_wraps_all_eight_upstream_errors_unchanged_with_display_and_source
