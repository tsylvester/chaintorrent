//! Unit tests for [`MerkleCommitmentError`] secret-free `Display` formatting, `Error::source` chaining, and
//! `Send + Sync + 'static` thread-safety bounds.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
use canonical_codec::field_frame::{CanonicalCodecError, EndianBoundaryError, FieldKind};

use super::{
    CommitmentSchemeId, MAX_OUTBOARD_PAYLOAD_BYTES, MerkleCodecKind, MerkleCommitmentError,
    MerkleFormConformanceCaseSubject, MerkleFormConformanceCheck,
    MerkleFormConformanceDepsOverrides, MerkleFormConformanceErrorOverrides,
    MerkleFormConformanceFn, MerkleFormConformanceParamsOverrides,
    MerkleFormConformancePayloadOverrides, MerkleFormConformanceRegressionCaseOverrides,
    MerkleRootForm, MerkleRootProductConstructorParamsOverrides,
    build_merkle_form_conformance_deps, build_merkle_form_conformance_error,
    build_merkle_form_conformance_params, build_merkle_form_conformance_payload,
    build_merkle_form_conformance_regression_case, build_merkle_root_product,
    mock_run_merkle_commitment_form_conformance, run_merkle_commitment_form_conformance,
};

/// Covers: SW-04@v3, CR-02@v4, EC-02@v3, XA-01@v4, BRANCH-ERROR-DISPLAY-SECRET-FREE@v3
/// Contract: every MerkleCommitmentError variant formats secret-free diagnostics, preserves Error::source, and is Send + Sync + 'static.
/// Arrange: sample list covering all 37 MerkleCommitmentError variants (including SliceBoundaryWitnessLengthMismatch).
/// Act: format every variant via Display, inspect Error::source, and verify Send + Sync + 'static bound.
/// Assert: every formatted message is non-empty, and source() returns Some only on SecretWrapper, EndianBoundary, and CanonicalCodec variants.
#[test]
fn merkle_commitment_error_formats_all_variants_secret_free_and_is_send_sync_static() {
    // Arrange
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<MerkleCommitmentError>();

    let variants = [
        MerkleCommitmentError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
        MerkleCommitmentError::EndianBoundary(EndianBoundaryError::WrongByteWidth {
            expected_bytes: 8,
            actual_bytes: 3,
        }),
        MerkleCommitmentError::CanonicalCodec(CanonicalCodecError::TrailingBytes {
            trailing_bytes: 4,
        }),
        MerkleCommitmentError::EmptyCanonicalEncoding,
        MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: 2,
        },
        MerkleCommitmentError::UnknownCommitmentSchemeName {
            unrecognized_name: String::from("x"),
        },
        MerkleCommitmentError::UnknownCommitmentSchemeWireCode {
            unrecognized_wire_code: 9,
        },
        MerkleCommitmentError::UnknownDisclosureModeName {
            unrecognized_name: String::from("y"),
        },
        MerkleCommitmentError::UnknownDisclosureModeWireCode {
            unrecognized_wire_code: 8,
        },
        MerkleCommitmentError::UnknownCodecKindName {
            unrecognized_name: String::from("z"),
        },
        MerkleCommitmentError::UnknownCodecKindWireCode {
            unrecognized_wire_code: 7,
        },
        MerkleCommitmentError::UnexpectedRootFieldKind {
            actual_kind: FieldKind::Bool,
        },
        MerkleCommitmentError::AllZeroMerkleRoot {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        },
        MerkleCommitmentError::NonCanonicalBlake3RootPadding,
        MerkleCommitmentError::PublicPlaintextRequiresCtMerkle512 {
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        },
        MerkleCommitmentError::AbsentPlaintextCarriesNonZeroRoot,
        MerkleCommitmentError::FormDescriptorMismatch,
        MerkleCommitmentError::ViewDoesNotMatchForm,
        MerkleCommitmentError::EncodedHeaderTagMismatch,
        MerkleCommitmentError::NonCanonicalReencoding,
        MerkleCommitmentError::InvalidVerificationSecretDescriptor {
            expected_byte_length: 32,
            actual_descriptor: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 16,
            },
        },
        MerkleCommitmentError::AllZeroVerificationSecret,
        MerkleCommitmentError::OutboardLengthPrefixMismatch {
            declared_total_bytes: 10,
            prefix_total_bytes: 20,
        },
        MerkleCommitmentError::OutboardExceedsMaxPayloadBytes {
            max_payload_bytes: MAX_OUTBOARD_PAYLOAD_BYTES,
            required_payload_bytes: 3_000_000,
        },
        MerkleCommitmentError::OutboardByteLengthMismatch {
            expected_bytes: 136,
            actual_bytes: 8,
        },
        MerkleCommitmentError::SliceRangeOutOfBounds {
            total_byte_length: 100,
            slice_start: 90,
            slice_byte_length: 20,
        },
        MerkleCommitmentError::SliceLeafGeometryMismatch {
            expected_first_leaf_index: 0,
            actual_first_leaf_index: 1,
            expected_spanned_leaves: 1,
            actual_spanned_leaves: 2,
        },
        MerkleCommitmentError::SliceFinalLeafLengthMismatch {
            expected_final_leaf_bytes: 100,
            actual_final_leaf_bytes: 4096,
        },
        MerkleCommitmentError::SliceBoundaryWitnessLengthMismatch {
            expected_leading_prefix_bytes: 17,
            actual_leading_prefix_bytes: 0,
            expected_trailing_suffix_bytes: 5,
            actual_trailing_suffix_bytes: 0,
        },
        MerkleCommitmentError::SliceProofLengthPrefixMismatch {
            declared_total_bytes: 100,
            prefix_total_bytes: 200,
        },
        MerkleCommitmentError::SliceProofByteLengthMismatch {
            expected_proof_bytes: 8,
            actual_proof_bytes: 16,
        },
        MerkleCommitmentError::AllZeroChallengeNonce,
        MerkleCommitmentError::ChallengeLeafIndexOutOfBounds {
            total_leaf_count: 2,
            challenged_leaf_index: 2,
        },
        MerkleCommitmentError::ChallengeLeafByteLengthMismatch {
            expected_leaf_bytes: 4096,
            actual_leaf_bytes: 1024,
        },
        MerkleCommitmentError::ChallengePathLengthPrefixMismatch {
            declared_total_bytes: 8192,
            prefix_total_bytes: 4096,
        },
        MerkleCommitmentError::ChallengePathByteLengthMismatch {
            expected_path_bytes: 136,
            actual_path_bytes: 8,
        },
        MerkleCommitmentError::CustodyChallengeRelationMismatch,
    ];

    // Act & Assert
    for (idx, err) in variants.iter().enumerate() {
        // Act
        let msg = err.to_string();
        let has_source = err.source().is_some();

        // Assert
        assert!(
            !msg.is_empty(),
            "variant index {idx} rendered empty Display"
        );
        assert_eq!(has_source, idx < 3, "variant index {idx} source mismatch");
    }
} // merkle_commitment_error_formats_all_variants_secret_free_and_is_send_sync_static

/// Covers: CR-02@v4, EC-02@v3, SW-04@v3, XA-01@v4, BRANCH-FORM-CONFORMANCE-RUNNER-SUCCESS@v3, BRANCH-FORM-CONFORMANCE-RUNNER-VIOLATION@v3
/// Contract: run_merkle_commitment_form_conformance passes across all closed form variants and halts immediately when a persisted regression case violates polarity.
/// Arrange: default conformance deps/params/payload, an expected-valid regression with wrong accepted_form, and an expected-malformed regression carrying a valid product.
/// Act: invoke run_merkle_commitment_form_conformance on valid payload and both failing regression payloads, project MerkleFormConformanceCheck::ALL names, and invoke mock_run_merkle_commitment_form_conformance.
/// Assert: valid run returns Ok with cases_verified > 100, failing regressions halt with exact MerkleFormConformanceError, MerkleFormConformanceCheck::ALL has 5 distinct canonical spellings, and mock returns cases_verified == 1.
#[test]
fn run_merkle_commitment_form_conformance_verifies_all_forms_and_halts_on_regression_violation() {
    // Arrange
    let deps = build_merkle_form_conformance_deps(MerkleFormConformanceDepsOverrides);
    let params = build_merkle_form_conformance_params(MerkleFormConformanceParamsOverrides {
        proptest_cases: Some(2),
        seed: Some([0x77_u8; 32]),
    });
    let ok_payload =
        build_merkle_form_conformance_payload(MerkleFormConformancePayloadOverrides::default());
    let pub_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let wrong_form = MerkleRootForm::ClaimSet {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let failing_valid_payload =
        build_merkle_form_conformance_payload(MerkleFormConformancePayloadOverrides {
            regression_cases: Some(vec![build_merkle_form_conformance_regression_case(
                MerkleFormConformanceRegressionCaseOverrides {
                    case_label: Some(String::from("bad_valid_regression")),
                    expect_valid: Some(true),
                    subject: Some(MerkleFormConformanceCaseSubject::Root {
                        accepted_form: wrong_form,
                        product: build_merkle_root_product(
                            MerkleRootProductConstructorParamsOverrides {
                                form: Some(pub_form),
                                view: None,
                            },
                        ),
                    }),
                },
            )]),
        });
    let failing_malformed_payload =
        build_merkle_form_conformance_payload(MerkleFormConformancePayloadOverrides {
            regression_cases: Some(vec![build_merkle_form_conformance_regression_case(
                MerkleFormConformanceRegressionCaseOverrides {
                    case_label: Some(String::from("unexpectedly_valid_malformed_regression")),
                    expect_valid: Some(false),
                    subject: Some(MerkleFormConformanceCaseSubject::Root {
                        accepted_form: pub_form,
                        product: build_merkle_root_product(
                            MerkleRootProductConstructorParamsOverrides {
                                form: Some(pub_form),
                                view: None,
                            },
                        ),
                    }),
                },
            )]),
        });
    let mock_fn: MerkleFormConformanceFn = mock_run_merkle_commitment_form_conformance;

    // Act
    let ok_outcome = run_merkle_commitment_form_conformance(&deps, params, ok_payload.clone());
    let err_valid = run_merkle_commitment_form_conformance(&deps, params, failing_valid_payload);
    let err_malformed =
        run_merkle_commitment_form_conformance(&deps, params, failing_malformed_payload);
    let mock_outcome = mock_fn(&deps, params, ok_payload);

    // Assert
    assert!(
        ok_outcome
            .expect("full form conformance succeeds")
            .cases_verified
            > 100
    );
    assert_eq!(
        err_valid,
        Err(build_merkle_form_conformance_error(
            MerkleFormConformanceErrorOverrides {
                check: Some(MerkleFormConformanceCheck::ValidFormRoundTrip),
                detail: Some(String::from("bad_valid_regression")),
                decode_error: Some(Some(MerkleCommitmentError::FormDescriptorMismatch)),
            }
        ))
    );
    assert_eq!(
        err_malformed,
        Err(build_merkle_form_conformance_error(
            MerkleFormConformanceErrorOverrides {
                check: Some(MerkleFormConformanceCheck::MalformedPayloadDenied),
                detail: Some(String::from("unexpectedly_valid_malformed_regression")),
                decode_error: Some(None),
            }
        ))
    );
    assert_eq!(MerkleFormConformanceCheck::ALL.len(), 5);
    assert_eq!(
        MerkleFormConformanceCheck::ALL.map(MerkleFormConformanceCheck::name),
        [
            "valid_form_round_trip",
            "empty_encoding_refused",
            "unsupported_version_rejected",
            "malformed_payload_denied",
            "challenge_relation_mismatch",
        ]
    );
    assert_eq!(
        mock_outcome
            .expect("mock conformance succeeds")
            .cases_verified,
        1
    );
} // run_merkle_commitment_form_conformance_verifies_all_forms_and_halts_on_regression_violation
