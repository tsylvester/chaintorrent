//! Unit tests for closed-set identifiers, canonical ordering, and `RqbitInnerHashingSelection`
//! in [`super`].

use std::collections::BTreeSet;

use hashing_port::declaration::{
    HashingByteInputRole, HashingCrossSlotRelation, HashingCustomizationMode, HashingIdentifier,
    HashingMemberDeclaration, HashingMemberDeclarationConstructorParams, HashingOperationKind,
    HashingSecurityTier, MAX_HASHING_DOMAIN_TAG_BYTES, MAX_HASHING_PUBLIC_INPUT_BYTES,
    MAX_HASHING_SECRET_INPUT_BYTES, MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
    MAX_HASHING_SINGLE_USE_INPUT_BYTES, MAX_HASHING_XOF_OUTPUT_BYTES,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES, MerkleCodecKind, MerkleObjectRole,
    PlaintextRootDisclosureMode,
};

use super::{
    RQBIT_INNER_HASHING_MEMBERS_COUNT, RQBIT_INNER_HASHING_OBJECT_ROLES_COUNT,
    RqbitDeclarationBoundField, RqbitInnerHashingSelection, RqbitTransportDeclarationDomain,
    RqbitTransportDeclarationError, RqbitTransportDeclarationScopeKind,
    RqbitTransportInnerFamilyKind,
};

fn build_hashing_member(
    identifier: HashingIdentifier,
    commitment_scheme_id: CommitmentSchemeId,
    accepted_object_roles: BTreeSet<MerkleObjectRole>,
    accepted_codec_kinds: BTreeSet<MerkleCodecKind>,
    max_verified_slice_bytes: usize,
) -> HashingMemberDeclaration {
    let security_tier = match identifier {
        HashingIdentifier::CtMerkle => HashingSecurityTier::PostQuantumCategory5,
        HashingIdentifier::Blake3Bao => HashingSecurityTier::Classical128,
    };
    let accepted_disclosure_modes = match commitment_scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => BTreeSet::from(PlaintextRootDisclosureMode::ALL),
        CommitmentSchemeId::Blake3Bao1k => BTreeSet::from([PlaintextRootDisclosureMode::Keyed]),
    };
    HashingMemberDeclaration::try_new(HashingMemberDeclarationConstructorParams {
        identifier,
        commitment_scheme_id,
        security_tier,
        accepted_object_roles,
        accepted_disclosure_modes,
        accepted_codec_kinds,
        accepted_byte_input_roles: BTreeSet::from(HashingByteInputRole::ALL),
        accepted_customization_modes: BTreeSet::from(HashingCustomizationMode::ALL),
        cross_slot_relations: BTreeSet::from(HashingCrossSlotRelation::ALL),
        max_public_input_bytes: MAX_HASHING_PUBLIC_INPUT_BYTES,
        max_secret_input_bytes: MAX_HASHING_SECRET_INPUT_BYTES,
        max_single_use_input_bytes: MAX_HASHING_SINGLE_USE_INPUT_BYTES,
        max_verified_slice_bytes,
        max_domain_tag_bytes: MAX_HASHING_DOMAIN_TAG_BYTES,
        max_xof_output_bytes: MAX_HASHING_XOF_OUTPUT_BYTES,
        max_secret_xof_output_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
    })
    .expect("test fixture HashingMemberDeclaration must be valid")
}

/// Covers: SW-01@v3, BRANCH-DECL-IDENTIFIER-SPELLING, BRANCH-DECL-IDENTIFIER-WIRE-CODE, BRANCH-DECL-IDENTIFIER-ADMIT-NAME, BRANCH-DECL-IDENTIFIER-ADMIT-WIRE-CODE, BRANCH-DECL-CLOSED-SET-ORDER
/// Contract: every closed identifier in declaration projects distinct canonical spellings and strictly ascending nonzero wire codes in ALL order and round-trips try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Arrange: ALL slices for RqbitTransportDeclarationDomain, RqbitTransportDeclarationScopeKind, RqbitTransportInnerFamilyKind, and RqbitDeclarationBoundField.
/// Act: project name/wire_code, admit back through try_from_* and TryFrom, and check strict Ord ordering across every ALL slice.
/// Assert: every variant matches its exact documented spelling and wire code, round-trips losslessly, and ALL slices ascend strictly.
#[test]
fn closed_identifiers_round_trip_and_ascend_strictly() {
    // Arrange
    let domain_expected = [
        (RqbitTransportDeclarationDomain::Domain, "domain", 1_u8),
        (
            RqbitTransportDeclarationDomain::ScopeKind,
            "scope_kind",
            2_u8,
        ),
        (
            RqbitTransportDeclarationDomain::InnerFamily,
            "inner_family",
            3_u8,
        ),
        (
            RqbitTransportDeclarationDomain::BoundField,
            "bound_field",
            4_u8,
        ),
    ];
    let scope_expected = [
        (
            RqbitTransportDeclarationScopeKind::StaticFullCapability,
            "static_full_capability",
            1_u8,
        ),
        (
            RqbitTransportDeclarationScopeKind::HolderScoped,
            "holder_scoped",
            2_u8,
        ),
    ];
    let family_expected = [(RqbitTransportInnerFamilyKind::Hashing, "hashing_port", 1_u8)];
    let bound_expected = [
        (
            RqbitDeclarationBoundField::PerObjectPeerLimit,
            "per_object_peer_limit",
            1_u8,
        ),
        (
            RqbitDeclarationBoundField::TotalPeerLimit,
            "total_peer_limit",
            2_u8,
        ),
        (
            RqbitDeclarationBoundField::CallDeadline,
            "call_deadline",
            3_u8,
        ),
        (
            RqbitDeclarationBoundField::RetryBackoffCeiling,
            "retry_backoff_ceiling",
            4_u8,
        ),
        (
            RqbitDeclarationBoundField::RetryAttempts,
            "retry_attempts",
            5_u8,
        ),
        (
            RqbitDeclarationBoundField::PeerLimitOrdering,
            "peer_limit_ordering",
            6_u8,
        ),
        (
            RqbitDeclarationBoundField::BackoffDeadlineOrdering,
            "backoff_deadline_ordering",
            7_u8,
        ),
    ];

    // Act
    let domain_results: Vec<_> = RqbitTransportDeclarationDomain::ALL
        .iter()
        .map(|&v| {
            (
                v,
                v.name(),
                v.wire_code(),
                RqbitTransportDeclarationDomain::try_from_name(v.name()),
                RqbitTransportDeclarationDomain::try_from(v.name()),
                RqbitTransportDeclarationDomain::try_from_wire_code(v.wire_code()),
                RqbitTransportDeclarationDomain::try_from(v.wire_code()),
            )
        })
        .collect();
    let scope_results: Vec<_> = RqbitTransportDeclarationScopeKind::ALL
        .iter()
        .map(|&v| {
            (
                v,
                v.name(),
                v.wire_code(),
                RqbitTransportDeclarationScopeKind::try_from_name(v.name()),
                RqbitTransportDeclarationScopeKind::try_from(v.name()),
                RqbitTransportDeclarationScopeKind::try_from_wire_code(v.wire_code()),
                RqbitTransportDeclarationScopeKind::try_from(v.wire_code()),
            )
        })
        .collect();
    let family_results: Vec<_> = RqbitTransportInnerFamilyKind::ALL
        .iter()
        .map(|&v| {
            (
                v,
                v.name(),
                v.wire_code(),
                RqbitTransportInnerFamilyKind::try_from_name(v.name()),
                RqbitTransportInnerFamilyKind::try_from(v.name()),
                RqbitTransportInnerFamilyKind::try_from_wire_code(v.wire_code()),
                RqbitTransportInnerFamilyKind::try_from(v.wire_code()),
            )
        })
        .collect();
    let bound_results: Vec<_> = RqbitDeclarationBoundField::ALL
        .iter()
        .map(|&v| {
            (
                v,
                v.name(),
                v.wire_code(),
                RqbitDeclarationBoundField::try_from_name(v.name()),
                RqbitDeclarationBoundField::try_from(v.name()),
                RqbitDeclarationBoundField::try_from_wire_code(v.wire_code()),
                RqbitDeclarationBoundField::try_from(v.wire_code()),
            )
        })
        .collect();

    // Assert
    assert_eq!(domain_results.len(), domain_expected.len());
    for ((v, name, code, r1, r2, r3, r4), (ev, en, ec)) in
        domain_results.into_iter().zip(domain_expected)
    {
        assert_eq!((v, name, code), (ev, en, ec));
        assert_eq!(r1, Ok(ev));
        assert_eq!(r2, Ok(ev));
        assert_eq!(r3, Ok(ev));
        assert_eq!(r4, Ok(ev));
    }
    assert!(
        RqbitTransportDeclarationDomain::ALL
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].wire_code() < w[1].wire_code())
    );

    assert_eq!(scope_results.len(), scope_expected.len());
    for ((v, name, code, r1, r2, r3, r4), (ev, en, ec)) in
        scope_results.into_iter().zip(scope_expected)
    {
        assert_eq!((v, name, code), (ev, en, ec));
        assert_eq!(r1, Ok(ev));
        assert_eq!(r2, Ok(ev));
        assert_eq!(r3, Ok(ev));
        assert_eq!(r4, Ok(ev));
    }
    assert!(
        RqbitTransportDeclarationScopeKind::ALL
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].wire_code() < w[1].wire_code())
    );

    assert_eq!(family_results.len(), family_expected.len());
    for ((v, name, code, r1, r2, r3, r4), (ev, en, ec)) in
        family_results.into_iter().zip(family_expected)
    {
        assert_eq!((v, name, code), (ev, en, ec));
        assert_eq!(r1, Ok(ev));
        assert_eq!(r2, Ok(ev));
        assert_eq!(r3, Ok(ev));
        assert_eq!(r4, Ok(ev));
    }

    assert_eq!(bound_results.len(), bound_expected.len());
    for ((v, name, code, r1, r2, r3, r4), (ev, en, ec)) in
        bound_results.into_iter().zip(bound_expected)
    {
        assert_eq!((v, name, code), (ev, en, ec));
        assert_eq!(r1, Ok(ev));
        assert_eq!(r2, Ok(ev));
        assert_eq!(r3, Ok(ev));
        assert_eq!(r4, Ok(ev));
    }
    assert!(
        RqbitDeclarationBoundField::ALL
            .windows(2)
            .all(|w| w[0] < w[1] && w[0].wire_code() < w[1].wire_code())
    );
}

/// Covers: SW-01@v3, BRANCH-DECL-IDENTIFIER-REFUSE-NAME, BRANCH-DECL-IDENTIFIER-REFUSE-WIRE-CODE
/// Contract: every closed identifier fails closed on unrecognized spellings, reserved wire code 0, and out-of-range wire codes with the exact domain-typed error.
/// Arrange: invalid spelling "unknown_variant", reserved code 0_u8, and out-of-range code 99_u8.
/// Act: invoke try_from_name and try_from_wire_code across all four closed identifier enums.
/// Assert: each returns the exact UnknownIdentifierName or UnknownWireCode error tagged with its owning RqbitTransportDeclarationDomain.
#[test]
fn closed_identifiers_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let bad_name = "unknown_variant";
    let zero_code = 0_u8;
    let high_code = 99_u8;

    // Act
    let domain_name = RqbitTransportDeclarationDomain::try_from_name(bad_name);
    let domain_zero = RqbitTransportDeclarationDomain::try_from_wire_code(zero_code);
    let domain_high = RqbitTransportDeclarationDomain::try_from_wire_code(high_code);

    let scope_name = RqbitTransportDeclarationScopeKind::try_from_name(bad_name);
    let scope_zero = RqbitTransportDeclarationScopeKind::try_from_wire_code(zero_code);
    let scope_high = RqbitTransportDeclarationScopeKind::try_from_wire_code(high_code);

    let family_name = RqbitTransportInnerFamilyKind::try_from_name(bad_name);
    let family_zero = RqbitTransportInnerFamilyKind::try_from_wire_code(zero_code);
    let family_high = RqbitTransportInnerFamilyKind::try_from_wire_code(high_code);

    let bound_name = RqbitDeclarationBoundField::try_from_name(bad_name);
    let bound_zero = RqbitDeclarationBoundField::try_from_wire_code(zero_code);
    let bound_high = RqbitDeclarationBoundField::try_from_wire_code(high_code);

    // Assert
    assert_eq!(
        domain_name,
        Err(RqbitTransportDeclarationError::UnknownIdentifierName {
            domain: RqbitTransportDeclarationDomain::Domain,
            unrecognized_name: String::from(bad_name),
        })
    );
    assert_eq!(
        domain_zero,
        Err(RqbitTransportDeclarationError::UnknownWireCode {
            domain: RqbitTransportDeclarationDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        domain_high,
        Err(RqbitTransportDeclarationError::UnknownWireCode {
            domain: RqbitTransportDeclarationDomain::Domain,
            wire_code: 99_u8,
        })
    );

    assert_eq!(
        scope_name,
        Err(RqbitTransportDeclarationError::UnknownIdentifierName {
            domain: RqbitTransportDeclarationDomain::ScopeKind,
            unrecognized_name: String::from(bad_name),
        })
    );
    assert_eq!(
        scope_zero,
        Err(RqbitTransportDeclarationError::UnknownWireCode {
            domain: RqbitTransportDeclarationDomain::ScopeKind,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        scope_high,
        Err(RqbitTransportDeclarationError::UnknownWireCode {
            domain: RqbitTransportDeclarationDomain::ScopeKind,
            wire_code: 99_u8,
        })
    );

    assert_eq!(
        family_name,
        Err(RqbitTransportDeclarationError::UnknownIdentifierName {
            domain: RqbitTransportDeclarationDomain::InnerFamily,
            unrecognized_name: String::from(bad_name),
        })
    );
    assert_eq!(
        family_zero,
        Err(RqbitTransportDeclarationError::UnknownWireCode {
            domain: RqbitTransportDeclarationDomain::InnerFamily,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        family_high,
        Err(RqbitTransportDeclarationError::UnknownWireCode {
            domain: RqbitTransportDeclarationDomain::InnerFamily,
            wire_code: 99_u8,
        })
    );

    assert_eq!(
        bound_name,
        Err(RqbitTransportDeclarationError::UnknownIdentifierName {
            domain: RqbitTransportDeclarationDomain::BoundField,
            unrecognized_name: String::from(bad_name),
        })
    );
    assert_eq!(
        bound_zero,
        Err(RqbitTransportDeclarationError::UnknownWireCode {
            domain: RqbitTransportDeclarationDomain::BoundField,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        bound_high,
        Err(RqbitTransportDeclarationError::UnknownWireCode {
            domain: RqbitTransportDeclarationDomain::BoundField,
            wire_code: 99_u8,
        })
    );
}

/// Covers: SW-01@v3, EC-02@v3, BRANCH-INNER-HASHING-FIXED-V1, BRANCH-INNER-HASHING-MEMBER-ACCEPTED
/// Contract: RqbitInnerHashingSelection::fixed_v1 binds exact fixed inner hashing requirements and accepts both valid CtMerkle and Blake3Bao HashingMemberDeclaration instances.
/// Arrange: fixed_v1 selection and valid CtMerkle (CtMerkle512_4kV1) and Blake3Bao (Blake3Bao1k) member declarations covering Ciphertext/Sidecar, FieldFrame/EvmAbi, and MAX_VERIFIED_SLICE_BYTES.
/// Act: inspect fixed_v1 accessors and invoke accepts_hashing_member on both valid members.
/// Assert: accessors match exact documented sets/constants and both members return Ok(()).
#[test]
fn inner_hashing_selection_fixed_v1_accepts_valid_members() {
    // Arrange
    let selection = RqbitInnerHashingSelection::fixed_v1();
    let roles = BTreeSet::from([MerkleObjectRole::Ciphertext, MerkleObjectRole::Sidecar]);
    let codecs = BTreeSet::from(MerkleCodecKind::ALL);
    let ct_member = build_hashing_member(
        HashingIdentifier::CtMerkle,
        CommitmentSchemeId::CtMerkle512_4kV1,
        roles.clone(),
        codecs.clone(),
        MAX_VERIFIED_SLICE_BYTES,
    );
    let bao_member = build_hashing_member(
        HashingIdentifier::Blake3Bao,
        CommitmentSchemeId::Blake3Bao1k,
        roles,
        codecs,
        MAX_VERIFIED_SLICE_BYTES,
    );

    // Act
    let ct_result = selection.accepts_hashing_member(&ct_member);
    let bao_result = selection.accepts_hashing_member(&bao_member);

    // Assert
    assert_eq!(
        selection.inner_family(),
        RqbitTransportInnerFamilyKind::Hashing
    );
    assert_eq!(
        selection.required_operations(),
        &BTreeSet::from([HashingOperationKind::VerifySliceProof])
    );
    assert_eq!(
        selection.supported_hashing_members().len(),
        RQBIT_INNER_HASHING_MEMBERS_COUNT
    );
    assert_eq!(
        selection.accepted_commitment_schemes(),
        &BTreeSet::from(CommitmentSchemeId::ALL)
    );
    assert_eq!(
        selection.accepted_object_roles().len(),
        RQBIT_INNER_HASHING_OBJECT_ROLES_COUNT
    );
    assert_eq!(
        selection.accepted_merkle_codecs(),
        &BTreeSet::from(MerkleCodecKind::ALL)
    );
    assert_eq!(
        selection.min_verified_slice_bytes(),
        MAX_VERIFIED_SLICE_BYTES
    );
    assert_eq!(ct_result, Ok(()));
    assert_eq!(bao_result, Ok(()));
}

/// Covers: SW-01@v3, EC-02@v3, BRANCH-INNER-HASHING-SCHEME-MISMATCH, BRANCH-INNER-HASHING-CAPABILITY-OR-CEILING-REFUSED
/// Contract: accepts_hashing_member refuses mismatched (HashingIdentifier, CommitmentSchemeId) pairs, missing Ciphertext or Sidecar roles, missing FieldFrame or EvmAbi codecs, and undersized verified slice ceilings.
/// Arrange: fixed_v1 selection and invalid HashingMemberDeclaration fixtures for each refusal class.
/// Act: invoke accepts_hashing_member on each invalid fixture.
/// Assert: each returns the exact expected RqbitTransportDeclarationError variant.
#[test]
fn inner_hashing_selection_refuses_mismatch_missing_capabilities_and_small_ceiling() {
    // Arrange
    let selection = RqbitInnerHashingSelection::fixed_v1();
    let full_roles = BTreeSet::from([MerkleObjectRole::Ciphertext, MerkleObjectRole::Sidecar]);
    let full_codecs = BTreeSet::from(MerkleCodecKind::ALL);

    let ct_with_bao_scheme = build_hashing_member(
        HashingIdentifier::CtMerkle,
        CommitmentSchemeId::Blake3Bao1k,
        full_roles.clone(),
        full_codecs.clone(),
        MAX_VERIFIED_SLICE_BYTES,
    );
    let bao_with_ct_scheme = build_hashing_member(
        HashingIdentifier::Blake3Bao,
        CommitmentSchemeId::CtMerkle512_4kV1,
        full_roles.clone(),
        full_codecs.clone(),
        MAX_VERIFIED_SLICE_BYTES,
    );
    let missing_sidecar = build_hashing_member(
        HashingIdentifier::CtMerkle,
        CommitmentSchemeId::CtMerkle512_4kV1,
        BTreeSet::from([MerkleObjectRole::Ciphertext]),
        full_codecs.clone(),
        MAX_VERIFIED_SLICE_BYTES,
    );
    let missing_ciphertext = build_hashing_member(
        HashingIdentifier::Blake3Bao,
        CommitmentSchemeId::Blake3Bao1k,
        BTreeSet::from([MerkleObjectRole::Sidecar]),
        full_codecs,
        MAX_VERIFIED_SLICE_BYTES,
    );
    let missing_evm_abi = build_hashing_member(
        HashingIdentifier::CtMerkle,
        CommitmentSchemeId::CtMerkle512_4kV1,
        full_roles.clone(),
        BTreeSet::from([MerkleCodecKind::FieldFrame]),
        MAX_VERIFIED_SLICE_BYTES,
    );
    let missing_field_frame = build_hashing_member(
        HashingIdentifier::Blake3Bao,
        CommitmentSchemeId::Blake3Bao1k,
        full_roles.clone(),
        BTreeSet::from([MerkleCodecKind::EvmAbi]),
        MAX_VERIFIED_SLICE_BYTES,
    );
    let small_slice_ceiling = build_hashing_member(
        HashingIdentifier::CtMerkle,
        CommitmentSchemeId::CtMerkle512_4kV1,
        full_roles,
        BTreeSet::from(MerkleCodecKind::ALL),
        MAX_VERIFIED_SLICE_BYTES - 1,
    );

    // Act
    let r_ct_mismatch = selection.accepts_hashing_member(&ct_with_bao_scheme);
    let r_bao_mismatch = selection.accepts_hashing_member(&bao_with_ct_scheme);
    let r_missing_sidecar = selection.accepts_hashing_member(&missing_sidecar);
    let r_missing_ciphertext = selection.accepts_hashing_member(&missing_ciphertext);
    let r_missing_evm = selection.accepts_hashing_member(&missing_evm_abi);
    let r_missing_ff = selection.accepts_hashing_member(&missing_field_frame);
    let r_small_ceiling = selection.accepts_hashing_member(&small_slice_ceiling);

    // Assert
    assert_eq!(
        r_ct_mismatch,
        Err(RqbitTransportDeclarationError::HashingSchemeMismatch {
            identifier: HashingIdentifier::CtMerkle,
            commitment_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(
        r_bao_mismatch,
        Err(RqbitTransportDeclarationError::HashingSchemeMismatch {
            identifier: HashingIdentifier::Blake3Bao,
            commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        })
    );
    assert_eq!(
        r_missing_sidecar,
        Err(RqbitTransportDeclarationError::HashingRoleMissing {
            missing_role: MerkleObjectRole::Sidecar,
        })
    );
    assert_eq!(
        r_missing_ciphertext,
        Err(RqbitTransportDeclarationError::HashingRoleMissing {
            missing_role: MerkleObjectRole::Ciphertext,
        })
    );
    assert_eq!(
        r_missing_evm,
        Err(RqbitTransportDeclarationError::HashingCodecMissing {
            missing_codec: MerkleCodecKind::EvmAbi,
        })
    );
    assert_eq!(
        r_missing_ff,
        Err(RqbitTransportDeclarationError::HashingCodecMissing {
            missing_codec: MerkleCodecKind::FieldFrame,
        })
    );
    assert_eq!(
        r_small_ceiling,
        Err(
            RqbitTransportDeclarationError::HashingSliceCeilingTooSmall {
                required_min_bytes: MAX_VERIFIED_SLICE_BYTES,
                actual_max_bytes: MAX_VERIFIED_SLICE_BYTES - 1,
            }
        )
    );
}
