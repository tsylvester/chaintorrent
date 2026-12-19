//! Unit tests for `transport-port::declaration` closed identifier spellings, wire codes, boundary admissions, and domain projections.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::MerkleObjectRole;
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmLocatorScope};

use super::{
    MAX_TRANSPORT_CANDIDATE_PEERS, MAX_TRANSPORT_LOCATOR_SET_COUNT,
    MAX_TRANSPORT_PIECE_BATCH_COUNT, MAX_TRANSPORT_PIECE_PAYLOAD_BYTES,
    MAX_VERIFIED_SLICES_PER_PIECE, TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION,
    TransportCapabilityField, TransportCrashRepetitionPolicy, TransportDeclarationError,
    TransportDialingOperationKind, TransportDialingOperationNarrowing, TransportDomain,
    TransportFinalityProfile, TransportIdentifier, TransportInputSlot, TransportObjectKind,
    TransportOperationKind, TransportPeerDialPolicy, TransportPieceVerificationAuthority,
    TransportPostAdmissionRefusalCapability, TransportSlotRelation,
};

fn assert_closed_identifier_surface<T>(
    all: &[T],
    expected_domain: TransportDomain,
    expected_names: &[&'static str],
    name_of: fn(T) -> &'static str,
    code_of: fn(T) -> u8,
    admit_name: fn(&str) -> super::interface_declaration::InternalAdmissionReturn<T>,
    admit_code: fn(u8) -> super::interface_declaration::InternalAdmissionReturn<T>,
) where
    T: Copy
        + Eq
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = TransportDeclarationError>
        + TryFrom<u8, Error = TransportDeclarationError>,
{
    assert_eq!(all.len(), expected_names.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    for (idx, (&variant, &expected_name)) in all.iter().zip(expected_names.iter()).enumerate() {
        let next_idx = idx
            .checked_add(1)
            .expect("variant index plus one fits usize");
        let expected_code = u8::try_from(next_idx).expect("wire code fits u8");
        assert_eq!(name_of(variant), expected_name);
        assert_eq!(code_of(variant), expected_code);
        assert!(expected_code != 0_u8);
        assert!(seen_names.insert(expected_name));
        assert!(seen_codes.insert(expected_code));
        assert_eq!(admit_name(expected_name), Ok(variant));
        assert_eq!(T::try_from(expected_name), Ok(variant));
        assert_eq!(admit_code(expected_code), Ok(variant));
        assert_eq!(T::try_from(expected_code), Ok(variant));
    }
    let _ = expected_domain;
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-IDENTIFIER-SPELLING@v2, BRANCH-IDENTIFIER-WIRE-CODE@v2, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME@v2, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE@v2
/// Contract: every closed identifier enum in declaration maps ALL variants to distinct snake-case spellings and ascending nonzero wire codes that round-trip try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Arrange: ALL arrays and expected canonical spellings across all thirteen closed identifier enums plus declared bounds constants.
/// Act: query name, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> over every variant.
/// Assert: every variant matches its declared spelling and 1..=N wire code, 0_u8 is unmapped, and all bounds constants match specifications.
#[test]
fn closed_identifiers_project_distinct_spellings_and_nonzero_wire_codes_and_round_trip_admissions()
{
    // Arrange
    let domain_names = [
        "domain",
        "member_identifier",
        "object_kind",
        "operation_kind",
        "input_slot",
        "slot_relation",
        "verification_authority",
        "finality_profile",
        "crash_repetition_policy",
        "post_admission_refusal_capability",
        "capability_field",
        "peer_dial_policy",
        "dialing_operation_kind",
    ];
    let capability_field_names = [
        "allowed_operations",
        "allowed_object_kinds",
        "allowed_locator_kinds",
        "allowed_peer_dial_policies",
        "supported_operations",
        "accepted_object_kinds",
        "accepted_commitment_schemes",
        "accepted_locator_kinds",
        "accepted_merkle_codecs",
        "accepted_swarm_codecs",
        "accepted_geometry_forms",
        "accepted_peer_dial_policies",
        "required_slot_relations",
    ];

    // Act
    assert_closed_identifier_surface(
        &TransportDomain::ALL,
        TransportDomain::Domain,
        &domain_names,
        TransportDomain::name,
        TransportDomain::wire_code,
        TransportDomain::try_from_name,
        TransportDomain::try_from_wire_code,
    );
    assert_closed_identifier_surface(
        &TransportIdentifier::ALL,
        TransportDomain::MemberIdentifier,
        &["rqbit"],
        TransportIdentifier::name,
        TransportIdentifier::wire_code,
        TransportIdentifier::try_from_name,
        TransportIdentifier::try_from_wire_code,
    );
    assert_closed_identifier_surface(
        &TransportObjectKind::ALL,
        TransportDomain::ObjectKind,
        &[
            "deployment_ciphertext",
            "header_sidecar",
            "root_scoped_ciphertext",
        ],
        TransportObjectKind::name,
        TransportObjectKind::wire_code,
        TransportObjectKind::try_from_name,
        TransportObjectKind::try_from_wire_code,
    );
    assert_closed_identifier_surface(
        &TransportOperationKind::ALL,
        TransportDomain::OperationKind,
        &[
            "translate_root_to_locator",
            "acquire_verified_pieces",
            "stage_verified_object_for_seeding",
        ],
        TransportOperationKind::name,
        TransportOperationKind::wire_code,
        TransportOperationKind::try_from_name,
        TransportOperationKind::try_from_wire_code,
    );
    assert_closed_identifier_surface(
        &TransportInputSlot::ALL,
        TransportDomain::InputSlot,
        &[
            "object_target",
            "outboard",
            "verified_pieces",
            "swarm_locators",
            "candidate_peers",
        ],
        TransportInputSlot::name,
        TransportInputSlot::wire_code,
        TransportInputSlot::try_from_name,
        TransportInputSlot::try_from_wire_code,
    );
    assert_closed_identifier_surface(
        &TransportSlotRelation::ALL,
        TransportDomain::SlotRelation,
        &[
            "target_and_outboard_share_scheme_and_root",
            "target_and_verified_slices_share_role_scheme_root_and_extent",
            "target_and_locators_share_scope_identities_and_root",
            "target_and_candidate_peers_share_scheme_and_root",
            "verified_pieces_cover_requested_geometry_spans",
        ],
        TransportSlotRelation::name,
        TransportSlotRelation::wire_code,
        TransportSlotRelation::try_from_name,
        TransportSlotRelation::try_from_wire_code,
    );
    assert_closed_identifier_surface(
        &TransportPieceVerificationAuthority::ALL,
        TransportDomain::VerificationAuthority,
        &["streaming_merkle_root_only"],
        TransportPieceVerificationAuthority::name,
        TransportPieceVerificationAuthority::wire_code,
        TransportPieceVerificationAuthority::try_from_name,
        TransportPieceVerificationAuthority::try_from_wire_code,
    );
    assert_closed_identifier_surface(
        &TransportFinalityProfile::ALL,
        TransportDomain::FinalityProfile,
        &["non_irreversible"],
        TransportFinalityProfile::name,
        TransportFinalityProfile::wire_code,
        TransportFinalityProfile::try_from_name,
        TransportFinalityProfile::try_from_wire_code,
    );
    assert_closed_identifier_surface(
        &TransportCrashRepetitionPolicy::ALL,
        TransportDomain::CrashRepetitionPolicy,
        &["idempotent_retryable_by_piece_window"],
        TransportCrashRepetitionPolicy::name,
        TransportCrashRepetitionPolicy::wire_code,
        TransportCrashRepetitionPolicy::try_from_name,
        TransportCrashRepetitionPolicy::try_from_wire_code,
    );
    assert_closed_identifier_surface(
        &TransportPostAdmissionRefusalCapability::ALL,
        TransportDomain::PostAdmissionRefusalCapability,
        &["can_raise_value_or_pre_effect_failure"],
        TransportPostAdmissionRefusalCapability::name,
        TransportPostAdmissionRefusalCapability::wire_code,
        TransportPostAdmissionRefusalCapability::try_from_name,
        TransportPostAdmissionRefusalCapability::try_from_wire_code,
    );
    assert_closed_identifier_surface(
        &TransportCapabilityField::ALL,
        TransportDomain::CapabilityField,
        &capability_field_names,
        TransportCapabilityField::name,
        TransportCapabilityField::wire_code,
        TransportCapabilityField::try_from_name,
        TransportCapabilityField::try_from_wire_code,
    );
    assert_closed_identifier_surface(
        &TransportPeerDialPolicy::ALL,
        TransportDomain::PeerDialPolicy,
        &["local_network_admitted", "global_unicast_admitted"],
        TransportPeerDialPolicy::name,
        TransportPeerDialPolicy::wire_code,
        TransportPeerDialPolicy::try_from_name,
        TransportPeerDialPolicy::try_from_wire_code,
    );
    assert_closed_identifier_surface(
        &TransportDialingOperationKind::ALL,
        TransportDomain::DialingOperationKind,
        &[
            "acquire_verified_pieces",
            "stage_verified_object_for_seeding",
        ],
        TransportDialingOperationKind::name,
        TransportDialingOperationKind::wire_code,
        TransportDialingOperationKind::try_from_name,
        TransportDialingOperationKind::try_from_wire_code,
    );

    // Assert
    assert_eq!(MAX_TRANSPORT_LOCATOR_SET_COUNT, 8);
    assert_eq!(MAX_TRANSPORT_CANDIDATE_PEERS, 256);
    assert_eq!(MAX_TRANSPORT_PIECE_BATCH_COUNT, 1_024);
    assert_eq!(MAX_VERIFIED_SLICES_PER_PIECE, 16);
    assert_eq!(MAX_TRANSPORT_PIECE_PAYLOAD_BYTES, 16_777_216);
    assert_eq!(
        TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION,
        b"chaintorrent.transport-port.envelope.v1"
    );
    assert_eq!(TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION.len(), 39);
} // closed_identifiers_project_distinct_spellings_and_nonzero_wire_codes_and_round_trip_admissions

/// Covers: SW-01@v3, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE@v2
/// Contract: every closed identifier enum refuses unrecognized spellings with UnknownIdentifierName and refuses 0_u8 and out-of-range wire codes with UnknownWireCode.
/// Arrange: unrecognized text "unknown_variant" and wire codes 0_u8 and out-of-range codes across all thirteen closed identifier domains.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across all thirteen enums.
/// Assert: every call returns Err(UnknownIdentifierName) or Err(UnknownWireCode) naming the exact owning TransportDomain.
#[test]
fn closed_identifiers_refuse_unknown_spellings_and_zero_or_unmapped_wire_codes() {
    // Arrange
    let bad_name = "unknown_variant";
    let expected_name_err =
        |domain: TransportDomain| TransportDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: String::from(bad_name),
        };
    let expected_code_err = |domain: TransportDomain, wire_code: u8| {
        TransportDeclarationError::UnknownWireCode { domain, wire_code }
    };

    // Act
    let domain_name_res = TransportDomain::try_from_name(bad_name);
    let id_name_res = TransportIdentifier::try_from(bad_name);
    let obj_name_res = TransportObjectKind::try_from_name(bad_name);
    let op_name_res = TransportOperationKind::try_from_name(bad_name);
    let slot_name_res = TransportInputSlot::try_from_name(bad_name);
    let rel_name_res = TransportSlotRelation::try_from_name(bad_name);
    let auth_name_res = TransportPieceVerificationAuthority::try_from_name(bad_name);
    let fin_name_res = TransportFinalityProfile::try_from_name(bad_name);
    let crash_name_res = TransportCrashRepetitionPolicy::try_from_name(bad_name);
    let ref_name_res = TransportPostAdmissionRefusalCapability::try_from_name(bad_name);
    let cap_name_res = TransportCapabilityField::try_from_name(bad_name);
    let dial_policy_name_res = TransportPeerDialPolicy::try_from(bad_name);
    let dialing_op_name_res = TransportDialingOperationKind::try_from_name(bad_name);

    let domain_zero_res = TransportDomain::try_from_wire_code(0_u8);
    let domain_high_res = TransportDomain::try_from_wire_code(14_u8);
    let id_high_res = TransportIdentifier::try_from(2_u8);
    let obj_zero_res = TransportObjectKind::try_from_wire_code(0_u8);
    let op_high_res = TransportOperationKind::try_from_wire_code(4_u8);
    let slot_high_res = TransportInputSlot::try_from_wire_code(6_u8);
    let rel_zero_res = TransportSlotRelation::try_from_wire_code(0_u8);
    let auth_high_res = TransportPieceVerificationAuthority::try_from_wire_code(u8::MAX);
    let fin_zero_res = TransportFinalityProfile::try_from_wire_code(0_u8);
    let crash_high_res = TransportCrashRepetitionPolicy::try_from_wire_code(99_u8);
    let ref_zero_res = TransportPostAdmissionRefusalCapability::try_from_wire_code(0_u8);
    let cap_high_res = TransportCapabilityField::try_from_wire_code(14_u8);
    let dial_policy_zero_res = TransportPeerDialPolicy::try_from_wire_code(0_u8);
    let dial_policy_high_res = TransportPeerDialPolicy::try_from(3_u8);
    let dialing_op_zero_res = TransportDialingOperationKind::try_from_wire_code(0_u8);
    let dialing_op_high_res = TransportDialingOperationKind::try_from(3_u8);

    // Assert
    assert_eq!(
        domain_name_res,
        Err(expected_name_err(TransportDomain::Domain))
    );
    assert_eq!(
        id_name_res,
        Err(expected_name_err(TransportDomain::MemberIdentifier))
    );
    assert_eq!(
        obj_name_res,
        Err(expected_name_err(TransportDomain::ObjectKind))
    );
    assert_eq!(
        op_name_res,
        Err(expected_name_err(TransportDomain::OperationKind))
    );
    assert_eq!(
        slot_name_res,
        Err(expected_name_err(TransportDomain::InputSlot))
    );
    assert_eq!(
        rel_name_res,
        Err(expected_name_err(TransportDomain::SlotRelation))
    );
    assert_eq!(
        auth_name_res,
        Err(expected_name_err(TransportDomain::VerificationAuthority))
    );
    assert_eq!(
        fin_name_res,
        Err(expected_name_err(TransportDomain::FinalityProfile))
    );
    assert_eq!(
        crash_name_res,
        Err(expected_name_err(TransportDomain::CrashRepetitionPolicy))
    );
    assert_eq!(
        ref_name_res,
        Err(expected_name_err(
            TransportDomain::PostAdmissionRefusalCapability
        ))
    );
    assert_eq!(
        cap_name_res,
        Err(expected_name_err(TransportDomain::CapabilityField))
    );

    assert_eq!(
        domain_zero_res,
        Err(expected_code_err(TransportDomain::Domain, 0_u8))
    );
    assert_eq!(
        id_high_res,
        Err(expected_code_err(TransportDomain::MemberIdentifier, 2_u8))
    );
    assert_eq!(
        obj_zero_res,
        Err(expected_code_err(TransportDomain::ObjectKind, 0_u8))
    );
    assert_eq!(
        op_high_res,
        Err(expected_code_err(TransportDomain::OperationKind, 4_u8))
    );
    assert_eq!(
        slot_high_res,
        Err(expected_code_err(TransportDomain::InputSlot, 6_u8))
    );
    assert_eq!(
        rel_zero_res,
        Err(expected_code_err(TransportDomain::SlotRelation, 0_u8))
    );
    assert_eq!(
        auth_high_res,
        Err(expected_code_err(
            TransportDomain::VerificationAuthority,
            u8::MAX
        ))
    );
    assert_eq!(
        fin_zero_res,
        Err(expected_code_err(TransportDomain::FinalityProfile, 0_u8))
    );
    assert_eq!(
        crash_high_res,
        Err(expected_code_err(
            TransportDomain::CrashRepetitionPolicy,
            99_u8
        ))
    );
    assert_eq!(
        ref_zero_res,
        Err(expected_code_err(
            TransportDomain::PostAdmissionRefusalCapability,
            0_u8
        ))
    );
    assert_eq!(
        cap_high_res,
        Err(expected_code_err(TransportDomain::CapabilityField, 14_u8))
    );
    assert_eq!(
        dial_policy_name_res,
        Err(expected_name_err(TransportDomain::PeerDialPolicy))
    );
    assert_eq!(
        dialing_op_name_res,
        Err(expected_name_err(TransportDomain::DialingOperationKind))
    );
    assert_eq!(
        domain_high_res,
        Err(expected_code_err(TransportDomain::Domain, 14_u8))
    );
    assert_eq!(
        dial_policy_zero_res,
        Err(expected_code_err(TransportDomain::PeerDialPolicy, 0_u8))
    );
    assert_eq!(
        dial_policy_high_res,
        Err(expected_code_err(TransportDomain::PeerDialPolicy, 3_u8))
    );
    assert_eq!(
        dialing_op_zero_res,
        Err(expected_code_err(
            TransportDomain::DialingOperationKind,
            0_u8
        ))
    );
    assert_eq!(
        dialing_op_high_res,
        Err(expected_code_err(
            TransportDomain::DialingOperationKind,
            3_u8
        ))
    );
} // closed_identifiers_refuse_unknown_spellings_and_zero_or_unmapped_wire_codes

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-IDENTIFIER-DOMAIN-PROJECTION@v2
/// Contract: closed identifier domain projections map TransportObjectKind onto MerkleObjectRole and SwarmLocatorScope, TransportOperationKind onto uses_network_peers, TransportFinalityProfile onto performs_irreversible_side_effect, TransportPostAdmissionRefusalCapability onto can_raise_post_admission_refusal, TransportPeerDialPolicy onto bogon-filtered CandidatePeerPolicy, and TransportDialingOperationKind onto network TransportOperationKind.
/// Arrange: all variants of TransportObjectKind, TransportOperationKind, TransportFinalityProfile, TransportPostAdmissionRefusalCapability, TransportPeerDialPolicy, and TransportDialingOperationKind.
/// Act: invoke merkle_object_role, locator_scope, uses_network_peers, performs_irreversible_side_effect, can_raise_post_admission_refusal, into_candidate_peer_policy, and into_operation_kind.
/// Assert: each variant returns its exact declared domain projection.
#[test]
fn closed_identifier_domain_projections_map_object_roles_scopes_network_usage_finality_and_refusal()
{
    // Arrange
    let kinds = TransportObjectKind::ALL;
    let ops = TransportOperationKind::ALL;
    let finality = TransportFinalityProfile::NonIrreversible;
    let refusal = TransportPostAdmissionRefusalCapability::CanRaiseValueOrPreEffectFailure;
    let dial_policies = TransportPeerDialPolicy::ALL;
    let dialing_ops = TransportDialingOperationKind::ALL;

    // Act
    let roles: Vec<MerkleObjectRole> = kinds.iter().map(|k| k.merkle_object_role()).collect();
    let scopes: Vec<SwarmLocatorScope> = kinds.iter().map(|k| k.locator_scope()).collect();
    let peer_usage: Vec<bool> = ops.iter().map(|o| o.uses_network_peers()).collect();
    let irreversible = finality.performs_irreversible_side_effect();
    let can_refuse = refusal.can_raise_post_admission_refusal();
    let candidate_policies: Vec<CandidatePeerPolicy> = dial_policies
        .iter()
        .map(|p| p.into_candidate_peer_policy())
        .collect();
    let projected_ops: Vec<TransportOperationKind> = dialing_ops
        .iter()
        .map(|o| o.into_operation_kind())
        .collect();

    // Assert
    assert_eq!(
        roles,
        vec![
            MerkleObjectRole::Ciphertext,
            MerkleObjectRole::Sidecar,
            MerkleObjectRole::Ciphertext,
        ]
    );
    assert_eq!(
        scopes,
        vec![
            SwarmLocatorScope::DeploymentCiphertext,
            SwarmLocatorScope::DeploymentSidecar,
            SwarmLocatorScope::RootOnly,
        ]
    );
    assert_eq!(peer_usage, vec![false, true, true]);
    assert!(!irreversible);
    assert!(can_refuse);
    assert_eq!(
        candidate_policies,
        vec![
            CandidatePeerPolicy::LocalNetworkAdmitted,
            CandidatePeerPolicy::GlobalUnicastAdmitted,
        ]
    );
    assert_eq!(
        projected_ops,
        vec![
            TransportOperationKind::AcquireVerifiedPieces,
            TransportOperationKind::StageVerifiedObjectForSeeding,
        ]
    );
} // closed_identifier_domain_projections_map_object_roles_scopes_network_usage_finality_and_refusal

/// Covers: SW-01@v3, SW-06@v2, BRANCH-DIALING-OPERATION-NARROWING
/// Contract: TransportDialingOperationKind::narrow partitions TransportOperationKind::TranslateRootToLocator into TranslationOnly and AcquireVerifiedPieces / StageVerifiedObjectForSeeding into Dialing in a single exhaustive match.
/// Arrange: all three closed variants of TransportOperationKind::ALL.
/// Act: invoke TransportDialingOperationKind::narrow on each TransportOperationKind variant (including in const context).
/// Assert: TranslateRootToLocator yields TranslationOnly(TranslateRootToLocator) and both dialing operations yield Dialing with their corresponding TransportDialingOperationKind.
#[test]
fn dialing_operation_kind_narrow_partitions_translation_and_dialing_operations() {
    // Arrange
    const CONST_TRANSLATE: TransportDialingOperationNarrowing =
        TransportDialingOperationKind::narrow(TransportOperationKind::TranslateRootToLocator);
    let operations = TransportOperationKind::ALL;

    // Act
    let narrowed: Vec<TransportDialingOperationNarrowing> = operations
        .into_iter()
        .map(TransportDialingOperationKind::narrow)
        .collect();

    // Assert
    assert_eq!(
        CONST_TRANSLATE,
        TransportDialingOperationNarrowing::TranslationOnly(
            TransportOperationKind::TranslateRootToLocator
        )
    );
    assert_eq!(
        narrowed,
        vec![
            TransportDialingOperationNarrowing::TranslationOnly(
                TransportOperationKind::TranslateRootToLocator
            ),
            TransportDialingOperationNarrowing::Dialing(
                TransportDialingOperationKind::AcquireVerifiedPieces
            ),
            TransportDialingOperationNarrowing::Dialing(
                TransportDialingOperationKind::StageVerifiedObjectForSeeding
            ),
        ]
    );
} // dialing_operation_kind_narrow_partitions_translation_and_dialing_operations
