//! Unit tests for [`MerkleRoot`], [`CtMerkle512Root`], [`MerkleRootNarrowing`], [`PlaintextRootCommitment`], and
//! closed form-descriptor metadata projections.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use canonical_codec::field_frame::{FieldKind, FieldValue};

use super::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides,
    MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleCommitmentEncodingVersion,
    MerkleCommitmentError, MerkleCustodyChallengeForm, MerkleFormConformanceCheck,
    MerkleObjectRole, MerkleOutboardForm, MerkleRoot, MerkleRootConstructorParamsOverrides,
    MerkleRootForm, MerkleRootFromFieldValueParamsOverrides, MerkleRootNarrowing,
    MerkleVerificationSecretForm, MerkleVerifiedSliceForm, PlaintextRootCommitment,
    PlaintextRootCommitmentConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_ct_merkle_512_root, build_ct_merkle_512_root_constructor_params, build_merkle_root,
    build_merkle_root_constructor_params, build_merkle_root_from_field_value_params,
    build_plaintext_root_commitment_constructor_params,
};

/// Covers: CR-02@v4, XA-01@v4, BRANCH-MERKLE-ROOT-ALL-ZERO-REFUSED, BRANCH-MERKLE-ROOT-BLAKE3-PADDING-REFUSED, BRANCH-MERKLE-ROOT-VALID, BRANCH-MERKLE-ROOT-FROM-FIELD-VALUE-WRONG-KIND, BRANCH-MERKLE-ROOT-FROM-FIELD-VALUE-DELEGATE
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

/// Covers: CR-02@v4, XA-01@v4, BRANCH-CT-MERKLE-512-ROOT-ALL-ZERO-REFUSED
/// Contract: CtMerkle512Root::try_new refuses all-zero 64-byte root buffers with AllZeroMerkleRoot under CtMerkle512_4kV1.
/// Arrange: CtMerkle512RootConstructorParams carrying [0_u8; MERKLE_ROOT_BYTE_LENGTH].
/// Act: invoke CtMerkle512Root::try_new on the all-zero parameters.
/// Assert: returns Err(MerkleCommitmentError::AllZeroMerkleRoot { scheme_id: CommitmentSchemeId::CtMerkle512_4kV1 }).
#[test]
fn ct_merkle_512_root_try_new_refuses_all_zero_root_bytes() {
    // Arrange
    let zero_params =
        build_ct_merkle_512_root_constructor_params(CtMerkle512RootConstructorParamsOverrides {
            bytes: Some([0_u8; MERKLE_ROOT_BYTE_LENGTH]),
        });

    // Act
    let outcome = CtMerkle512Root::try_new(zero_params);

    // Assert
    assert_eq!(
        outcome,
        Err(MerkleCommitmentError::AllZeroMerkleRoot {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        })
    );
} // ct_merkle_512_root_try_new_refuses_all_zero_root_bytes

/// Covers: CR-02@v4, XA-01@v4, BRANCH-CT-MERKLE-512-ROOT-VALID-AND-WIDENING
/// Contract: CtMerkle512Root::try_new seals non-zero 64-byte commitments, projects CtMerkle512_4kV1 and root bytes, and widens infallibly to MerkleRoot.
/// Arrange: trailing-nonzero 64-byte buffer ([0_u8; 32] prefix with non-zero byte 63), full non-zero [0x5A_u8; 64] built CtMerkle512Root, and expected MerkleRoot.
/// Act: construct via CtMerkle512Root::try_new, query scheme_id, as_bytes, and to_bytes, compare Ord, and widen via into_merkle_root.
/// Assert: scheme_id equals CtMerkle512_4kV1, as_bytes and to_bytes preserve all 64 bytes, Ord orders trailing_only < built_default, and into_merkle_root equals expected MerkleRoot.
#[test]
fn ct_merkle_512_root_admits_nonzero_bytes_projects_metadata_and_widens_infallibly() {
    // Arrange
    let mut trailing_nonzero_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    trailing_nonzero_bytes[MERKLE_ROOT_BYTE_LENGTH - 1] = 0x01_u8;
    let params =
        build_ct_merkle_512_root_constructor_params(CtMerkle512RootConstructorParamsOverrides {
            bytes: Some(trailing_nonzero_bytes),
        });
    let built_default =
        build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides { bytes: None });
    let expected_merkle_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some(trailing_nonzero_bytes),
    });

    // Act
    let ct_root = CtMerkle512Root::try_new(params).expect("non-zero 64-byte CtMerkle512Root valid");
    let widened = ct_root.into_merkle_root();

    // Assert
    assert_eq!(ct_root.scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
    assert_eq!(ct_root.as_bytes(), &trailing_nonzero_bytes);
    assert_eq!(ct_root.to_bytes(), trailing_nonzero_bytes);
    assert!(ct_root < built_default);
    assert_eq!(widened, expected_merkle_root);
} // ct_merkle_512_root_admits_nonzero_bytes_projects_metadata_and_widens_infallibly

/// Covers: CR-02@v4, XA-01@v4, BRANCH-MERKLE-ROOT-NARROW-CT-MERKLE-512
/// Contract: MerkleRoot::into_narrowing returns MerkleRootNarrowing::CtMerkle512_4kV1(CtMerkle512Root) preserving bytes when scheme_id is CtMerkle512_4kV1.
/// Arrange: validated CtMerkle512_4kV1 MerkleRoot with pattern [0xC9_u8; MERKLE_ROOT_BYTE_LENGTH].
/// Act: consume the MerkleRoot via MerkleRoot::into_narrowing.
/// Assert: returns MerkleRootNarrowing::CtMerkle512_4kV1 carrying CtMerkle512Root whose bytes equal [0xC9_u8; 64] and whose into_merkle_root equals the original MerkleRoot.
#[test]
fn merkle_root_into_narrowing_constructs_ct_merkle_512_root_preserving_bytes() {
    // Arrange
    let ct_bytes = [0xC9_u8; MERKLE_ROOT_BYTE_LENGTH];
    let root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some(ct_bytes),
    });

    // Act
    let narrowed = root.into_narrowing();

    // Assert
    match narrowed {
        MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => {
            assert_eq!(ct_root.scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
            assert_eq!(ct_root.to_bytes(), ct_bytes);
            assert_eq!(ct_root.into_merkle_root(), root);
        }
        MerkleRootNarrowing::Blake3Bao1k(other) => {
            panic!("expected MerkleRootNarrowing::CtMerkle512_4kV1, got {other:?}");
        }
    }
} // merkle_root_into_narrowing_constructs_ct_merkle_512_root_preserving_bytes

/// Covers: CR-02@v4, XA-01@v4, BRANCH-MERKLE-ROOT-NARROW-BLAKE3-BAO
/// Contract: MerkleRoot::into_narrowing returns MerkleRootNarrowing::Blake3Bao1k(self) unchanged when scheme_id is Blake3Bao1k, ordering after CtMerkle512_4kV1 under Ord.
/// Arrange: validated Blake3Bao1k MerkleRoot and narrowed CtMerkle512_4kV1 MerkleRootNarrowing.
/// Act: consume the Blake3Bao1k MerkleRoot via MerkleRoot::into_narrowing and compare Ord across arms.
/// Assert: returns MerkleRootNarrowing::Blake3Bao1k(bao_root) unchanged and CtMerkle512_4kV1 orders strictly before Blake3Bao1k.
#[test]
fn merkle_root_into_narrowing_preserves_blake3_bao_merkle_root_unchanged() {
    // Arrange
    let mut bao_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    bao_bytes[..32].copy_from_slice(&[0x82_u8; 32]);
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: Some(bao_bytes),
    });
    let ct_narrowed = MerkleRootNarrowing::CtMerkle512_4kV1(build_ct_merkle_512_root(
        CtMerkle512RootConstructorParamsOverrides::default(),
    ));

    // Act
    let narrowed = bao_root.into_narrowing();

    // Assert
    assert_eq!(narrowed, MerkleRootNarrowing::Blake3Bao1k(bao_root));
    assert!(ct_narrowed < narrowed);
} // merkle_root_into_narrowing_preserves_blake3_bao_merkle_root_unchanged

/// Covers: EC-02@v3, CR-02@v4, BRANCH-PLAINTEXT-COMMITMENT-PUBLIC-VALID-OR-REFUSED, BRANCH-PLAINTEXT-COMMITMENT-KEYED-VALID-OR-REFUSED, BRANCH-PLAINTEXT-COMMITMENT-ABSENT-NON-ZERO-REFUSED, BRANCH-PLAINTEXT-COMMITMENT-ABSENT-VALID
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

/// Covers: CR-02@v4, EC-02@v3, SW-04@v3, XA-01@v4, BRANCH-FORM-DESCRIPTOR-METADATA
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

/// Covers: CR-02@v4, EC-02@v3, SW-04@v3, XA-01@v4, BRANCH-CLOSED-SET-ORDER@v2
/// Contract: every closed identifier, form descriptor, and conformance check in merkle_commitment derives total Ord matching its ALL slice and ascending wire_code/wire_tag order.
/// Arrange: ALL slices of all five identifiers (including MerkleCommitmentEncodingVersion::ALL = [V1, V2]), all five form descriptors, and MerkleFormConformanceCheck.
/// Act: verify strict ascending Ord windows (and ascending wire_code/wire_tag on coded identifiers) and collect reversed ALL slices into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and every BTreeSet reproduces ALL in exact order.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    // Arrange
    fn is_strictly_ascending_with_btreeset<T: Copy + Ord + std::fmt::Debug>(all: &[T]) -> bool {
        let windows_strict = all.windows(2).all(|w| w[0] < w[1]);
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        let ordered: Vec<T> = set.into_iter().collect();
        windows_strict && ordered.as_slice() == all
    }
    let schemes = CommitmentSchemeId::ALL;
    let modes = PlaintextRootDisclosureMode::ALL;
    let codecs = MerkleCodecKind::ALL;
    let roles = MerkleObjectRole::ALL;
    let versions = MerkleCommitmentEncodingVersion::ALL;
    let root_forms = MerkleRootForm::ALL;
    let secret_forms = MerkleVerificationSecretForm::ALL;
    let outboard_forms = MerkleOutboardForm::ALL;
    let slice_forms = MerkleVerifiedSliceForm::ALL;
    let challenge_forms = MerkleCustodyChallengeForm::ALL;
    let conformance_checks = MerkleFormConformanceCheck::ALL;

    // Act
    let schemes_ok = is_strictly_ascending_with_btreeset(&schemes)
        && schemes
            .windows(2)
            .all(|w| w[0].wire_code() < w[1].wire_code());
    let modes_ok = is_strictly_ascending_with_btreeset(&modes)
        && modes
            .windows(2)
            .all(|w| w[0].wire_code() < w[1].wire_code());
    let codecs_ok = is_strictly_ascending_with_btreeset(&codecs)
        && codecs
            .windows(2)
            .all(|w| w[0].wire_code() < w[1].wire_code());
    let roles_ok = is_strictly_ascending_with_btreeset(&roles)
        && roles
            .windows(2)
            .all(|w| w[0].wire_code() < w[1].wire_code());
    let versions_ok = is_strictly_ascending_with_btreeset(&versions)
        && versions
            .windows(2)
            .all(|w| w[0].wire_tag() < w[1].wire_tag());
    let root_forms_ok = is_strictly_ascending_with_btreeset(&root_forms);
    let secret_forms_ok = is_strictly_ascending_with_btreeset(&secret_forms);
    let outboard_forms_ok = is_strictly_ascending_with_btreeset(&outboard_forms);
    let slice_forms_ok = is_strictly_ascending_with_btreeset(&slice_forms);
    let challenge_forms_ok = is_strictly_ascending_with_btreeset(&challenge_forms);
    let checks_ok = is_strictly_ascending_with_btreeset(&conformance_checks);

    // Assert
    assert!(schemes_ok);
    assert!(modes_ok);
    assert!(codecs_ok);
    assert!(roles_ok);
    assert!(versions_ok);
    assert!(root_forms_ok);
    assert!(secret_forms_ok);
    assert!(outboard_forms_ok);
    assert!(slice_forms_ok);
    assert!(challenge_forms_ok);
    assert!(checks_ok);
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
