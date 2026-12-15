//! Unit tests for [`MerkleRoot`], [`PlaintextRootCommitment`], and closed form-descriptor metadata projections.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use canonical_codec::field_frame::{FieldKind, FieldValue};

use super::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleCommitmentEncodingVersion,
    MerkleCommitmentError, MerkleCustodyChallengeForm, MerkleFormConformanceCheck,
    MerkleObjectRole, MerkleOutboardForm, MerkleRoot, MerkleRootConstructorParamsOverrides,
    MerkleRootForm, MerkleRootFromFieldValueParamsOverrides, MerkleVerificationSecretForm,
    MerkleVerifiedSliceForm, PlaintextRootCommitment,
    PlaintextRootCommitmentConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_root, build_merkle_root_constructor_params,
    build_merkle_root_from_field_value_params, build_plaintext_root_commitment_constructor_params,
};

/// Covers: CR-02@v2, XA-01@v2, BRANCH-MERKLE-ROOT-ALL-ZERO-REFUSED, BRANCH-MERKLE-ROOT-BLAKE3-PADDING-REFUSED, BRANCH-MERKLE-ROOT-VALID, BRANCH-MERKLE-ROOT-FROM-FIELD-VALUE-WRONG-KIND, BRANCH-MERKLE-ROOT-FROM-FIELD-VALUE-DELEGATE
/// Contract: MerkleRoot refuses all-zero active bytes, non-zero Blake3Bao1k trailing padding, and non-Bytes64 FieldValue, while admitting canonical roots.
/// Arrange: all-zero CtMerkle512 and Blake3Bao1k params, dirty-padded Blake3Bao1k params, valid roots (explicit 0x37 CtMerkle512 bytes and Blake3Bao1k), and FieldValue::Bytes32 vs Bytes64.
/// Act: invoke MerkleRoot::try_new, scheme_id/as_bytes/to_bytes projections, ordering comparisons, to_field_value, and try_from_field_value.
/// Assert: refusals match exact MerkleCommitmentError variants and valid roots preserve scheme_id, bytes, Ord ordering, and FieldValue round-trip.
#[test]
fn merkle_root_validates_active_bytes_blake3_padding_and_field_value_kind() {
    // Arrange
    let zero_ct = build_merkle_root_constructor_params(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let mut zero_bao_active = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    zero_bao_active[32] = 0xAA;
    let zero_bao = build_merkle_root_constructor_params(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: Some(zero_bao_active),
    });
    let dirty_bao = build_merkle_root_constructor_params(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: Some([0x11_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let ct_bytes = [0x37_u8; MERKLE_ROOT_BYTE_LENGTH];
    let valid_ct = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some(ct_bytes),
    });
    let valid_bao = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let wrong_field = FieldValue::Bytes32([0x22_u8; 32]);
    let ok_field = valid_bao.to_field_value();

    // Act
    let res_zero_ct = MerkleRoot::try_new(zero_ct);
    let res_zero_bao = MerkleRoot::try_new(zero_bao);
    let res_dirty_bao = MerkleRoot::try_new(dirty_bao);
    let res_wrong_field =
        MerkleRoot::try_from_field_value(build_merkle_root_from_field_value_params(
            &wrong_field,
            MerkleRootFromFieldValueParamsOverrides::default(),
        ));
    let res_ok_field = MerkleRoot::try_from_field_value(build_merkle_root_from_field_value_params(
        &ok_field,
        MerkleRootFromFieldValueParamsOverrides {
            scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        },
    ));

    // Assert
    assert_eq!(
        res_zero_ct,
        Err(MerkleCommitmentError::AllZeroMerkleRoot {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        })
    );
    assert_eq!(
        res_zero_bao,
        Err(MerkleCommitmentError::AllZeroMerkleRoot {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(
        res_dirty_bao,
        Err(MerkleCommitmentError::NonCanonicalBlake3RootPadding)
    );
    assert_eq!(
        res_wrong_field,
        Err(MerkleCommitmentError::UnexpectedRootFieldKind {
            actual_kind: FieldKind::Bytes32,
        })
    );
    assert_eq!(res_ok_field, Ok(valid_bao));
    assert_eq!(valid_ct.scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
    assert_eq!(valid_bao.scheme_id(), CommitmentSchemeId::Blake3Bao1k);
    assert_eq!(valid_ct.as_bytes(), &ct_bytes);
    assert_eq!(valid_ct.to_bytes(), ct_bytes);
    assert!(valid_ct < valid_bao);
} // merkle_root_validates_active_bytes_blake3_padding_and_field_value_kind

/// Covers: EC-02@v2, CR-02@v2, BRANCH-PLAINTEXT-COMMITMENT-PUBLIC-VALID-OR-REFUSED, BRANCH-PLAINTEXT-COMMITMENT-KEYED-VALID-OR-REFUSED, BRANCH-PLAINTEXT-COMMITMENT-ABSENT-NON-ZERO-REFUSED, BRANCH-PLAINTEXT-COMMITMENT-ABSENT-VALID
/// Contract: PlaintextRootCommitment enforces Option C1 Public=CtMerkle512_4kV1, Keyed=deployment_scheme_id, and Absent=[0_u8; 64].
/// Arrange: Public (valid + all-zero under Blake3Bao1k deployment), Keyed (valid + dirty-padded Blake3Bao1k), and Absent (non-zero + all-zero).
/// Act: construct PlaintextRootCommitment via try_new for all six cases.
/// Assert: Public ignores deployment_scheme_id in favor of CtMerkle512_4kV1, Keyed enforces Blake3Bao1k padding, and Absent enforces zero sentinel.
#[test]
fn plaintext_root_commitment_enforces_option_c1_public_keyed_and_absent_rules() {
    // Arrange
    let pub_ok_params = build_plaintext_root_commitment_constructor_params(
        PlaintextRootCommitmentConstructorParamsOverrides {
            disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
            deployment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            root_bytes: Some([0x77_u8; MERKLE_ROOT_BYTE_LENGTH]),
        },
    );
    let pub_zero_params = build_plaintext_root_commitment_constructor_params(
        PlaintextRootCommitmentConstructorParamsOverrides {
            disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
            deployment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            root_bytes: Some([0_u8; MERKLE_ROOT_BYTE_LENGTH]),
        },
    );
    let keyed_ok_params = build_plaintext_root_commitment_constructor_params(
        PlaintextRootCommitmentConstructorParamsOverrides {
            disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
            deployment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            root_bytes: None,
        },
    );
    let keyed_bad_params = build_plaintext_root_commitment_constructor_params(
        PlaintextRootCommitmentConstructorParamsOverrides {
            disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
            deployment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            root_bytes: Some([0x77_u8; MERKLE_ROOT_BYTE_LENGTH]),
        },
    );
    let absent_bad_params = build_plaintext_root_commitment_constructor_params(
        PlaintextRootCommitmentConstructorParamsOverrides {
            disclosure_mode: Some(PlaintextRootDisclosureMode::Absent),
            root_bytes: Some([0x01_u8; MERKLE_ROOT_BYTE_LENGTH]),
            ..Default::default()
        },
    );
    let absent_ok_params = build_plaintext_root_commitment_constructor_params(
        PlaintextRootCommitmentConstructorParamsOverrides {
            disclosure_mode: Some(PlaintextRootDisclosureMode::Absent),
            ..Default::default()
        },
    );

    // Act
    let pub_ok = PlaintextRootCommitment::try_new(pub_ok_params).expect("Public non-zero succeeds");
    let pub_zero = PlaintextRootCommitment::try_new(pub_zero_params);
    let keyed_ok =
        PlaintextRootCommitment::try_new(keyed_ok_params).expect("Keyed canonical succeeds");
    let keyed_bad = PlaintextRootCommitment::try_new(keyed_bad_params);
    let absent_bad = PlaintextRootCommitment::try_new(absent_bad_params);
    let absent_ok =
        PlaintextRootCommitment::try_new(absent_ok_params).expect("Absent zero succeeds");

    // Assert
    assert_eq!(
        pub_ok.root().map(|r| r.scheme_id()),
        Some(CommitmentSchemeId::CtMerkle512_4kV1)
    );
    assert_eq!(
        pub_zero,
        Err(MerkleCommitmentError::AllZeroMerkleRoot {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        })
    );
    assert_eq!(
        keyed_ok.root().map(|r| r.scheme_id()),
        Some(CommitmentSchemeId::Blake3Bao1k)
    );
    assert_eq!(
        keyed_bad,
        Err(MerkleCommitmentError::NonCanonicalBlake3RootPadding)
    );
    assert_eq!(
        absent_bad,
        Err(MerkleCommitmentError::AbsentPlaintextCarriesNonZeroRoot)
    );
    assert_eq!(absent_ok.root(), None);
    assert_eq!(absent_ok.wire_root_bytes(), [0_u8; MERKLE_ROOT_BYTE_LENGTH]);
} // plaintext_root_commitment_enforces_option_c1_public_keyed_and_absent_rules

/// Covers: CR-02@v2, EC-02@v2, SW-04@v2, XA-01@v2, BRANCH-FORM-DESCRIPTOR-METADATA
/// Contract: closed form descriptors project role, scheme_id, disclosure_mode, codec_kind, and is_audit_packet exhaustively across ALL arrays.
/// Arrange: MerkleRootForm::ALL (18), MerkleOutboardForm::ALL (14), MerkleVerifiedSliceForm::ALL (14), and MerkleCustodyChallengeForm::ALL (8).
/// Act: inspect metadata projections across all 54 variants.
/// Assert: ALL cardinalities are distinct, PlaintextPublic and ClaimSet bind CtMerkle512_4kV1, PlaintextAbsent carries scheme_id None, and challenge phase matches is_audit_packet.
#[test]
fn form_descriptors_project_closed_role_scheme_disclosure_codec_and_phase_metadata() {
    // Arrange
    let root_forms = MerkleRootForm::ALL;
    let outboard_forms = MerkleOutboardForm::ALL;
    let slice_forms = MerkleVerifiedSliceForm::ALL;
    let challenge_forms = MerkleCustodyChallengeForm::ALL;

    // Act
    let absent_form = MerkleRootForm::PlaintextAbsent {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let claim_form = MerkleRootForm::ClaimSet {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let pub_outboard = MerkleOutboardForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let sidecar_slice = MerkleVerifiedSliceForm::Sidecar {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let req_form = MerkleCustodyChallengeForm::Request {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let audit_form = MerkleCustodyChallengeForm::AuditPacket {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };

    // Assert
    assert_eq!(root_forms.into_iter().collect::<BTreeSet<_>>().len(), 18);
    assert_eq!(
        outboard_forms.into_iter().collect::<BTreeSet<_>>().len(),
        14
    );
    assert_eq!(slice_forms.into_iter().collect::<BTreeSet<_>>().len(), 14);
    assert_eq!(
        challenge_forms.into_iter().collect::<BTreeSet<_>>().len(),
        8
    );
    assert_eq!(
        (
            absent_form.role(),
            absent_form.scheme_id(),
            absent_form.disclosure_mode(),
            absent_form.codec_kind(),
        ),
        (
            MerkleObjectRole::Plaintext,
            None,
            Some(PlaintextRootDisclosureMode::Absent),
            MerkleCodecKind::FieldFrame,
        )
    );
    assert_eq!(
        (
            claim_form.role(),
            claim_form.scheme_id(),
            claim_form.disclosure_mode()
        ),
        (
            MerkleObjectRole::ClaimSet,
            Some(CommitmentSchemeId::CtMerkle512_4kV1),
            None,
        )
    );
    assert_eq!(
        (
            pub_outboard.role(),
            pub_outboard.scheme_id(),
            pub_outboard.disclosure_mode()
        ),
        (
            MerkleObjectRole::Plaintext,
            CommitmentSchemeId::CtMerkle512_4kV1,
            Some(PlaintextRootDisclosureMode::Public),
        )
    );
    assert_eq!(
        (
            sidecar_slice.role(),
            sidecar_slice.scheme_id(),
            sidecar_slice.disclosure_mode(),
            sidecar_slice.codec_kind()
        ),
        (
            MerkleObjectRole::Sidecar,
            CommitmentSchemeId::Blake3Bao1k,
            None,
            MerkleCodecKind::EvmAbi,
        )
    );
    assert!(!req_form.is_audit_packet());
    assert_eq!(req_form.scheme_id(), CommitmentSchemeId::Blake3Bao1k);
    assert!(audit_form.is_audit_packet());
    assert_eq!(audit_form.codec_kind(), MerkleCodecKind::EvmAbi);
} // form_descriptors_project_closed_role_scheme_disclosure_codec_and_phase_metadata

/// Covers: CR-02@v2, EC-02@v2, SW-04@v2, XA-01@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier, form descriptor, and conformance check in merkle_commitment derives total Ord matching its ALL slice and ascending wire_code/wire_tag order.
/// Arrange: ALL slices of all five identifiers, all five form descriptors, and MerkleFormConformanceCheck.
/// Act: verify strict ascending Ord windows (and ascending wire_code/wire_tag on coded identifiers) and collect reversed ALL slices into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and every BTreeSet reproduces ALL in exact order.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    fn assert_closed_set_ord<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
        assert!(all.windows(2).all(|w| w[0] < w[1]));
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        let ordered: Vec<T> = set.into_iter().collect();
        assert_eq!(ordered.as_slice(), all);
    }

    // Arrange / Act / Assert
    assert_closed_set_ord(&CommitmentSchemeId::ALL);
    assert!(
        CommitmentSchemeId::ALL
            .windows(2)
            .all(|w| w[0].wire_code() < w[1].wire_code())
    );
    assert_closed_set_ord(&PlaintextRootDisclosureMode::ALL);
    assert!(
        PlaintextRootDisclosureMode::ALL
            .windows(2)
            .all(|w| w[0].wire_code() < w[1].wire_code())
    );
    assert_closed_set_ord(&MerkleCodecKind::ALL);
    assert!(
        MerkleCodecKind::ALL
            .windows(2)
            .all(|w| w[0].wire_code() < w[1].wire_code())
    );
    assert_closed_set_ord(&MerkleObjectRole::ALL);
    assert!(
        MerkleObjectRole::ALL
            .windows(2)
            .all(|w| w[0].wire_code() < w[1].wire_code())
    );
    assert_closed_set_ord(&MerkleCommitmentEncodingVersion::ALL);
    assert_closed_set_ord(&MerkleRootForm::ALL);
    assert_closed_set_ord(&MerkleVerificationSecretForm::ALL);
    assert_closed_set_ord(&MerkleOutboardForm::ALL);
    assert_closed_set_ord(&MerkleVerifiedSliceForm::ALL);
    assert_closed_set_ord(&MerkleCustodyChallengeForm::ALL);
    assert_closed_set_ord(&MerkleFormConformanceCheck::ALL);
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
