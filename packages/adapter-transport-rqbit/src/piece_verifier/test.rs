//! Unit tests for closed identifiers, role/scheme projections, target/span/output projections,
//! standalone mock conformance, and [`PieceVerifierError`] inspection and formatting in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use hashing_port::declaration::{
    HashingIdentifier, HashingOperationKind, HashingVerifiedBytesForm,
    HashingVerifiedBytesProductConstructorParamsOverrides, build_hashing_verified_bytes_product,
};
use hashing_port::error::{HashingErrorConstructorParamsOverrides, build_hashing_error};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleObjectRole, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::piece_geometry::{PieceIndexConstructorParamsOverrides, build_piece_index};

use crate::declaration::RqbitTransportDeclarationError;
use crate::error::RqbitVerificationDefectKind;

use super::{
    PieceVerificationTarget, PieceVerificationTargetKind, PieceVerifierError,
    PieceVerifierIdentifierDomain, RqbitVerifiedObjectRole, VerifiedPieceOutputOverrides,
    VerifiedPieceSpan, VerifyPieceDepsOverrides, VerifyPieceFn, VerifyPieceParamsOverrides,
    VerifyPiecePayloadOverrides, build_verified_piece_output, build_verify_piece_deps,
    build_verify_piece_params, build_verify_piece_payload, hashing_identifier_for_scheme,
    mock_verify_transport_piece,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SW-01@v3, EC-02@v3, BRANCH-PV-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-PV-IDENTIFIER-ADMIT-NAME, BRANCH-PV-IDENTIFIER-REFUSE-NAME, BRANCH-PV-IDENTIFIER-ADMIT-WIRE-CODE, BRANCH-PV-IDENTIFIER-REFUSE-WIRE-CODE, BRANCH-PV-CLOSED-SET-ORDER-AND-PROJECTIONS
/// Contract: all three closed piece-verifier identifiers project distinct canonical spellings and strictly ascending nonzero wire codes 1..=N matching ALL and BTreeSet order, round-trip boundary admissions, and fail closed on unknown spellings and zero/out-of-range wire codes.
/// Arrange: ALL slices for PieceVerifierIdentifierDomain, RqbitVerifiedObjectRole, and PieceVerificationTargetKind plus invalid name and wire-code probes.
/// Act: project (variant, name, wire_code), collect into BTreeSet, and invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid and invalid inputs.
/// Assert: every valid variant round-trips in strictly ascending Ord/wire_code order and every invalid probe returns the exact UnrecognizedName or InvalidWireCode error.
#[test]
fn closed_identifiers_spellings_wire_codes_ordering_and_admissions() {
    // Arrange
    let domain_expected = [
        (PieceVerifierIdentifierDomain::Domain, "domain", 1_u8),
        (
            PieceVerifierIdentifierDomain::ObjectRole,
            "object_role",
            2_u8,
        ),
        (
            PieceVerifierIdentifierDomain::TargetKind,
            "target_kind",
            3_u8,
        ),
    ];
    let role_expected = [
        (RqbitVerifiedObjectRole::Ciphertext, "ciphertext", 1_u8),
        (RqbitVerifiedObjectRole::Sidecar, "sidecar", 2_u8),
    ];
    let target_expected = [
        (PieceVerificationTargetKind::EmptyLeaf, "empty_leaf", 1_u8),
        (
            PieceVerificationTargetKind::IndexedPiece,
            "indexed_piece",
            2_u8,
        ),
    ];

    // Act
    let domain_projected: Vec<_> = PieceVerifierIdentifierDomain::ALL
        .iter()
        .map(|&v| (v, v.name(), v.wire_code()))
        .collect();
    let role_projected: Vec<_> = RqbitVerifiedObjectRole::ALL
        .iter()
        .map(|&v| (v, v.name(), v.wire_code()))
        .collect();
    let target_projected: Vec<_> = PieceVerificationTargetKind::ALL
        .iter()
        .map(|&v| (v, v.name(), v.wire_code()))
        .collect();
    let domain_set: Vec<_> = PieceVerifierIdentifierDomain::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let role_set: Vec<_> = RqbitVerifiedObjectRole::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let target_set: Vec<_> = PieceVerificationTargetKind::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(domain_projected, domain_expected);
    assert_eq!(role_projected, role_expected);
    assert_eq!(target_projected, target_expected);
    assert_eq!(domain_set, PieceVerifierIdentifierDomain::ALL);
    assert_eq!(role_set, RqbitVerifiedObjectRole::ALL);
    assert_eq!(target_set, PieceVerificationTargetKind::ALL);

    for &(variant, name, code) in &domain_expected {
        assert_eq!(
            PieceVerifierIdentifierDomain::try_from_name(name),
            Ok(variant)
        );
        assert_eq!(PieceVerifierIdentifierDomain::try_from(name), Ok(variant));
        assert_eq!(
            PieceVerifierIdentifierDomain::try_from_wire_code(code),
            Ok(variant)
        );
        assert_eq!(PieceVerifierIdentifierDomain::try_from(code), Ok(variant));
    }
    for &(variant, name, code) in &role_expected {
        assert_eq!(RqbitVerifiedObjectRole::try_from_name(name), Ok(variant));
        assert_eq!(RqbitVerifiedObjectRole::try_from(name), Ok(variant));
        assert_eq!(
            RqbitVerifiedObjectRole::try_from_wire_code(code),
            Ok(variant)
        );
        assert_eq!(RqbitVerifiedObjectRole::try_from(code), Ok(variant));
    }
    for &(variant, name, code) in &target_expected {
        assert_eq!(
            PieceVerificationTargetKind::try_from_name(name),
            Ok(variant)
        );
        assert_eq!(PieceVerificationTargetKind::try_from(name), Ok(variant));
        assert_eq!(
            PieceVerificationTargetKind::try_from_wire_code(code),
            Ok(variant)
        );
        assert_eq!(PieceVerificationTargetKind::try_from(code), Ok(variant));
    }

    assert_eq!(
        PieceVerifierIdentifierDomain::try_from_name("unknown_domain"),
        Err(PieceVerifierError::UnrecognizedName {
            domain: PieceVerifierIdentifierDomain::Domain,
            unrecognized_name: String::from("unknown_domain"),
        })
    );
    assert_eq!(
        PieceVerifierIdentifierDomain::try_from_wire_code(0_u8),
        Err(PieceVerifierError::InvalidWireCode {
            domain: PieceVerifierIdentifierDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        RqbitVerifiedObjectRole::try_from("plaintext"),
        Err(PieceVerifierError::UnrecognizedName {
            domain: PieceVerifierIdentifierDomain::ObjectRole,
            unrecognized_name: String::from("plaintext"),
        })
    );
    assert_eq!(
        RqbitVerifiedObjectRole::try_from(3_u8),
        Err(PieceVerifierError::InvalidWireCode {
            domain: PieceVerifierIdentifierDomain::ObjectRole,
            wire_code: 3_u8,
        })
    );
    assert_eq!(
        PieceVerificationTargetKind::try_from_name("claim_set"),
        Err(PieceVerifierError::UnrecognizedName {
            domain: PieceVerifierIdentifierDomain::TargetKind,
            unrecognized_name: String::from("claim_set"),
        })
    );
    assert_eq!(
        PieceVerificationTargetKind::try_from_wire_code(0_u8),
        Err(PieceVerifierError::InvalidWireCode {
            domain: PieceVerifierIdentifierDomain::TargetKind,
            wire_code: 0_u8,
        })
    );
}

/// Covers: SW-01@v3, EC-02@v3, BRANCH-PV-ROLE-AND-SCHEME-PROJECTION
/// Contract: RqbitVerifiedObjectRole::into_merkle_object_role projects Ciphertext and Sidecar onto MerkleObjectRole, and hashing_identifier_for_scheme projects CtMerkle512_4kV1 and Blake3Bao1k onto HashingIdentifier.
/// Arrange: all RqbitVerifiedObjectRole and CommitmentSchemeId variants.
/// Act: invoke into_merkle_object_role and hashing_identifier_for_scheme across all variants.
/// Assert: projections match exact upstream enum variants.
#[test]
fn role_and_scheme_projections_match_upstream_types() {
    // Arrange
    let roles = RqbitVerifiedObjectRole::ALL;
    let schemes = CommitmentSchemeId::ALL;

    // Act
    let projected_roles: Vec<_> = roles
        .iter()
        .map(|&r| (r, r.into_merkle_object_role()))
        .collect();
    let projected_schemes: Vec<_> = schemes
        .iter()
        .map(|&s| (s, hashing_identifier_for_scheme(s)))
        .collect();

    // Assert
    assert_eq!(
        projected_roles,
        vec![
            (
                RqbitVerifiedObjectRole::Ciphertext,
                MerkleObjectRole::Ciphertext
            ),
            (RqbitVerifiedObjectRole::Sidecar, MerkleObjectRole::Sidecar),
        ]
    );
    assert_eq!(
        projected_schemes,
        vec![
            (
                CommitmentSchemeId::CtMerkle512_4kV1,
                HashingIdentifier::CtMerkle
            ),
            (
                CommitmentSchemeId::Blake3Bao1k,
                HashingIdentifier::Blake3Bao
            ),
        ]
    );
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-PV-CLOSED-SET-ORDER-AND-PROJECTIONS
/// Contract: PieceVerificationTarget, VerifiedPieceSpan, and VerifiedPieceOutput expose deterministic ordering and read-only/consuming accessors, and mock_verify_transport_piece conforms to VerifyPieceFn.
/// Arrange: EmptyObjectRootLeaf and IndexedPiece targets/spans, a custom VerifiedPieceOutput, and default mock verify inputs.
/// Act: compare targets/spans via Ord, query every accessor including into_verified_bytes, and invoke mock_verify_transport_piece through VerifyPieceFn.
/// Assert: ordering places EmptyObjectRootLeaf before IndexedPiece, all accessors return exact fields, and mock_verify_transport_piece returns Ok matching build_verified_piece_output defaults.
#[test]
fn target_span_output_projections_ordering_and_mock_conformance() {
    // Arrange
    let piece_two = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(2) });
    let empty_target = PieceVerificationTarget::EmptyObjectRootLeaf;
    let indexed_target = PieceVerificationTarget::IndexedPiece {
        piece_index: piece_two,
    };
    let empty_span = VerifiedPieceSpan::EmptyObjectRootLeaf;
    let indexed_span = VerifiedPieceSpan::IndexedPiece {
        piece_index: piece_two,
        byte_offset: 32_768_u64,
        byte_length: 16_384_u32,
    };
    let root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let verified_bytes = build_hashing_verified_bytes_product(
        HashingVerifiedBytesProductConstructorParamsOverrides {
            form: Some(HashingVerifiedBytesForm::Sidecar {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                max_slice_bytes: 16_384,
            }),
            view: None,
        },
    );
    let output = build_verified_piece_output(VerifiedPieceOutputOverrides {
        verified_bytes: Some(verified_bytes.clone()),
        verified_root: Some(root),
        object_role: Some(RqbitVerifiedObjectRole::Sidecar),
        commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        verified_span: Some(indexed_span),
    });
    let mock_fn: VerifyPieceFn = mock_verify_transport_piece;
    let deps = build_verify_piece_deps(VerifyPieceDepsOverrides::default());
    let params = build_verify_piece_params(VerifyPieceParamsOverrides::default());
    let payload = build_verify_piece_payload(VerifyPiecePayloadOverrides::default());

    // Act
    let mock_res = mock_fn(&deps, params, payload);

    // Assert
    assert!(empty_target < indexed_target);
    assert_eq!(empty_target.kind(), PieceVerificationTargetKind::EmptyLeaf);
    assert_eq!(empty_target.offending_piece_index(), None);
    assert_eq!(
        indexed_target.kind(),
        PieceVerificationTargetKind::IndexedPiece
    );
    assert_eq!(indexed_target.offending_piece_index(), Some(2_u64));

    assert!(empty_span < indexed_span);
    assert_eq!(empty_span.kind(), PieceVerificationTargetKind::EmptyLeaf);
    assert_eq!(empty_span.byte_offset(), 0_u64);
    assert_eq!(empty_span.byte_length(), 0_u32);
    assert_eq!(
        indexed_span.kind(),
        PieceVerificationTargetKind::IndexedPiece
    );
    assert_eq!(indexed_span.byte_offset(), 32_768_u64);
    assert_eq!(indexed_span.byte_length(), 16_384_u32);

    assert_eq!(output.verified_bytes(), &verified_bytes);
    assert_eq!(output.verified_root(), root);
    assert_eq!(output.object_role(), RqbitVerifiedObjectRole::Sidecar);
    assert_eq!(
        output.commitment_scheme_id(),
        CommitmentSchemeId::Blake3Bao1k
    );
    assert_eq!(output.verified_span(), indexed_span);
    assert_eq!(output.into_verified_bytes(), verified_bytes);

    assert_eq!(
        mock_res,
        Ok(build_verified_piece_output(
            VerifiedPieceOutputOverrides::default()
        ))
    );
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-PV-ERROR-INSPECT-AND-SOURCE, BRANCH-PV-ERROR-DISPLAY-SECRET-FREE
/// Contract: PieceVerifierError is Send + Sync + 'static, exposes exact typed inspection accessors and std::error::Error::source across all five variants, and formats secret-free Display text containing canonical identifier spellings.
/// Arrange: one instance of each of the five PieceVerifierError variants.
/// Act: query declaration_error, verification_defect, offending_piece_index, hashing_error, source, and Display on every variant.
/// Assert: typed accessors and Error::source match each variant's wrapped payload or None, and Display strings include canonical spellings without secret leakage.
#[test]
fn error_inspection_source_and_secret_free_display() {
    // Arrange
    assert_send_sync_static::<PieceVerifierError>();
    let unrecognized = PieceVerifierError::UnrecognizedName {
        domain: PieceVerifierIdentifierDomain::ObjectRole,
        unrecognized_name: String::from("plaintext"),
    };
    let invalid_code = PieceVerifierError::InvalidWireCode {
        domain: PieceVerifierIdentifierDomain::TargetKind,
        wire_code: 0_u8,
    };
    let decl_inner = RqbitTransportDeclarationError::HolderScopeWidening;
    let decl_err = PieceVerifierError::Declaration(decl_inner.clone());
    let defect_indexed = PieceVerifierError::VerificationDefect {
        defect: RqbitVerificationDefectKind::PieceSpanDivergence,
        offending_piece_index: Some(7_u64),
    };
    let defect_empty = PieceVerifierError::VerificationDefect {
        defect: RqbitVerificationDefectKind::EmptyLeafLengthInvalid,
        offending_piece_index: None,
    };
    let hashing_inner = build_hashing_error(HashingErrorConstructorParamsOverrides::default());
    let hashing_err = PieceVerifierError::Hashing {
        operation: HashingOperationKind::VerifySliceProof,
        source: Box::new(build_hashing_error(
            HashingErrorConstructorParamsOverrides::default(),
        )),
    };

    // Act
    let unrecognized_text = format!("{unrecognized}");
    let invalid_code_text = format!("{invalid_code}");
    let decl_text = format!("{decl_err}");
    let defect_indexed_text = format!("{defect_indexed}");
    let defect_empty_text = format!("{defect_empty}");
    let hashing_text = format!("{hashing_err}");

    // Assert
    assert_eq!(unrecognized.declaration_error(), None);
    assert_eq!(unrecognized.verification_defect(), None);
    assert_eq!(unrecognized.offending_piece_index(), None);
    assert_eq!(unrecognized.hashing_error(), None);
    assert!(unrecognized.source().is_none());
    assert!(unrecognized_text.contains("object_role"));
    assert!(unrecognized_text.contains("plaintext"));

    assert_eq!(invalid_code.declaration_error(), None);
    assert_eq!(invalid_code.verification_defect(), None);
    assert_eq!(invalid_code.offending_piece_index(), None);
    assert_eq!(invalid_code.hashing_error(), None);
    assert!(invalid_code.source().is_none());
    assert!(invalid_code_text.contains("target_kind"));
    assert!(invalid_code_text.contains('0'));

    assert_eq!(decl_err.declaration_error(), Some(&decl_inner));
    assert_eq!(decl_err.verification_defect(), None);
    assert_eq!(decl_err.offending_piece_index(), None);
    assert_eq!(decl_err.hashing_error(), None);
    assert!(decl_err.source().is_some());
    assert!(decl_text.contains(&format!("{decl_inner}")));

    assert_eq!(defect_indexed.declaration_error(), None);
    assert_eq!(
        defect_indexed.verification_defect(),
        Some(RqbitVerificationDefectKind::PieceSpanDivergence)
    );
    assert_eq!(defect_indexed.offending_piece_index(), Some(7_u64));
    assert_eq!(defect_indexed.hashing_error(), None);
    assert!(defect_indexed.source().is_none());
    assert!(defect_indexed_text.contains("piece_span_divergence"));
    assert!(defect_indexed_text.contains('7'));

    assert_eq!(
        defect_empty.verification_defect(),
        Some(RqbitVerificationDefectKind::EmptyLeafLengthInvalid)
    );
    assert_eq!(defect_empty.offending_piece_index(), None);
    assert!(defect_empty_text.contains("empty_leaf_length_invalid"));

    assert_eq!(hashing_err.declaration_error(), None);
    assert_eq!(hashing_err.verification_defect(), None);
    assert_eq!(hashing_err.offending_piece_index(), None);
    assert_eq!(hashing_err.hashing_error(), Some(&hashing_inner));
    assert!(hashing_err.source().is_some());
    assert!(hashing_text.contains("verify_slice_proof"));
}
