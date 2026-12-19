//! Per-subject round-trip verification and encoding-version bound checks backing
//! [`super::run_merkle_commitment_form_conformance`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use canonical_codec::field_frame::FieldValue;

use super::interface::{
    MerkleCommitmentEncodingVersion, MerkleCommitmentError, PlaintextRootDisclosureMode,
};
use super::interface_products::{
    DecodeMerkleCustodyChallengeParams, DecodeMerkleOutboardParams, DecodeMerkleRootParams,
    DecodeMerkleVerificationSecretParams, DecodeMerkleVerifiedSliceParams,
    MerkleCustodyChallengeProduct, MerkleCustodyChallengeProductConstructorParams,
    MerkleOutboardProduct, MerkleOutboardProductConstructorParams, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleVerificationSecretForm,
    MerkleVerificationSecretProduct, MerkleVerificationSecretProductConstructorParams,
    MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParams,
};
use super::mock::canonical_root_bytes_for_scheme;
use super::mock_conformance::{
    MerkleFormConformanceCaseSubject, MerkleFormConformanceCheck, MerkleFormConformanceError,
    classify_refusal_check, verify_expected_refusal, verify_product_round_trip,
};
use super::mock_malformed::{encode_for_codec_version, slice_v1_schema};
use super::mock_streaming::synthesize_slice_proof_bytes;

pub(super) fn verify_subject(
    subject: &MerkleFormConformanceCaseSubject,
    expect_valid: bool,
    label: &str,
) -> Result<(), MerkleFormConformanceError> {
    match subject {
        MerkleFormConformanceCaseSubject::Root {
            accepted_form,
            product,
        } => verify_product_round_trip(
            product,
            expect_valid,
            classify_refusal_check(&product.canonical_bytes, false),
            label,
            || {
                product
                    .decode_receipt(DecodeMerkleRootParams {
                        accepted_form: *accepted_form,
                    })
                    .map(|ok| ok.view)
            },
            |view| {
                MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
                    form: *accepted_form,
                    view,
                })
            },
        ),
        MerkleFormConformanceCaseSubject::VerificationSecret {
            accepted_form,
            product,
        } => verify_product_round_trip(
            product,
            expect_valid,
            classify_refusal_check(product.encoded_secret.expose_secret_bytes(), false),
            label,
            || {
                product
                    .decode_receipt(DecodeMerkleVerificationSecretParams {
                        accepted_form: *accepted_form,
                    })
                    .map(|ok| ok.view)
            },
            |view| {
                MerkleVerificationSecretProduct::try_new(
                    MerkleVerificationSecretProductConstructorParams {
                        form: *accepted_form,
                        view,
                    },
                )
            },
        ),
        MerkleFormConformanceCaseSubject::Outboard {
            accepted_form,
            product,
        } => verify_product_round_trip(
            product,
            expect_valid,
            classify_refusal_check(&product.canonical_bytes, false),
            label,
            || {
                product
                    .decode_receipt(DecodeMerkleOutboardParams {
                        accepted_form: *accepted_form,
                    })
                    .map(|ok| ok.view)
            },
            |view| {
                MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
                    form: *accepted_form,
                    view,
                })
            },
        ),
        MerkleFormConformanceCaseSubject::VerifiedSlice {
            accepted_form,
            product,
        } => {
            if expect_valid
                && product.canonical_bytes.first().copied()
                    == Some(MerkleCommitmentEncodingVersion::V1.wire_tag())
            {
                let view = product
                    .decode_receipt(DecodeMerkleVerifiedSliceParams {
                        accepted_form: *accepted_form,
                    })
                    .map_err(|err| MerkleFormConformanceError {
                        check: MerkleFormConformanceCheck::ValidFormRoundTrip,
                        detail: label.to_owned(),
                        decode_error: Some(err),
                    })?
                    .view;
                let reencoded = MerkleVerifiedSliceProduct::try_new(
                    MerkleVerifiedSliceProductConstructorParams {
                        form: *accepted_form,
                        view: view.clone(),
                    },
                )
                .map_err(|err| MerkleFormConformanceError {
                    check: MerkleFormConformanceCheck::ValidFormRoundTrip,
                    detail: label.to_owned(),
                    decode_error: Some(err),
                })?;
                let redecoded = reencoded
                    .decode_receipt(DecodeMerkleVerifiedSliceParams {
                        accepted_form: *accepted_form,
                    })
                    .map_err(|err| MerkleFormConformanceError {
                        check: MerkleFormConformanceCheck::ValidFormRoundTrip,
                        detail: label.to_owned(),
                        decode_error: Some(err),
                    })?;
                if redecoded.view == view {
                    Ok(())
                } else {
                    Err(MerkleFormConformanceError {
                        check: MerkleFormConformanceCheck::ValidFormRoundTrip,
                        detail: format!("{label}: V1 slice re-decoded view mismatch"),
                        decode_error: None,
                    })
                }
            } else {
                verify_product_round_trip(
                    product,
                    expect_valid,
                    classify_refusal_check(&product.canonical_bytes, true),
                    label,
                    || {
                        product
                            .decode_receipt(DecodeMerkleVerifiedSliceParams {
                                accepted_form: *accepted_form,
                            })
                            .map(|ok| ok.view)
                    },
                    |view| {
                        MerkleVerifiedSliceProduct::try_new(
                            MerkleVerifiedSliceProductConstructorParams {
                                form: *accepted_form,
                                view,
                            },
                        )
                    },
                )
            }
        }
        MerkleFormConformanceCaseSubject::CustodyChallenge {
            accepted_form,
            product,
        } => verify_product_round_trip(
            product,
            expect_valid,
            classify_refusal_check(&product.canonical_bytes, false),
            label,
            || {
                product
                    .decode_receipt(DecodeMerkleCustodyChallengeParams {
                        accepted_form: *accepted_form,
                        expected_request: None,
                    })
                    .map(|ok| ok.view)
            },
            |view| {
                MerkleCustodyChallengeProduct::try_new(
                    MerkleCustodyChallengeProductConstructorParams {
                        form: *accepted_form,
                        view,
                    },
                )
            },
        ),
        MerkleFormConformanceCaseSubject::CustodyChallengePair {
            accepted_audit_form,
            pair,
        } => match (
            expect_valid,
            pair.audit_packet
                .decode_receipt(DecodeMerkleCustodyChallengeParams {
                    accepted_form: *accepted_audit_form,
                    expected_request: Some(&pair.request),
                }),
        ) {
            (true, Ok(_)) => Ok(()),
            (true, Err(err)) => Err(MerkleFormConformanceError {
                check: MerkleFormConformanceCheck::ValidFormRoundTrip,
                detail: label.to_owned(),
                decode_error: Some(err),
            }),
            (false, Err(_)) => Ok(()),
            (false, Ok(_)) => Err(MerkleFormConformanceError {
                check: MerkleFormConformanceCheck::ChallengeRelationMismatch,
                detail: label.to_owned(),
                decode_error: None,
            }),
        },
    }
}

pub(super) fn verify_vec_version_bounds<P, V>(
    build_with_bytes: impl Fn(Vec<u8>) -> P,
    decode: impl Fn(&P) -> Result<V, MerkleCommitmentError>,
    label: &str,
) -> Result<usize, MerkleFormConformanceError> {
    let empty_product = build_with_bytes(Vec::new());
    verify_expected_refusal(
        MerkleFormConformanceCheck::EmptyEncodingRefused,
        MerkleCommitmentError::EmptyCanonicalEncoding,
        label,
        decode(&empty_product),
    )?;
    for bad_tag in [0_u8, 2_u8] {
        let bad_ver = build_with_bytes(vec![bad_tag, 0xAA_u8]);
        verify_expected_refusal(
            MerkleFormConformanceCheck::UnsupportedVersionRejected,
            MerkleCommitmentError::UnsupportedEncodingVersion {
                unsupported_wire_tag: bad_tag,
            },
            label,
            decode(&bad_ver),
        )?;
    }
    Ok(3)
}

pub(super) fn verify_secret_version_bounds(
    form: MerkleVerificationSecretForm,
) -> Result<usize, MerkleFormConformanceError> {
    for bad_tag in [0_u8, 2_u8] {
        let encoded_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 2,
            }),
            secret_bytes: Some(vec![bad_tag, 0xAA_u8]),
        });
        let bad = MerkleVerificationSecretProduct {
            form,
            encoded_secret,
        };
        verify_expected_refusal(
            MerkleFormConformanceCheck::UnsupportedVersionRejected,
            MerkleCommitmentError::UnsupportedEncodingVersion {
                unsupported_wire_tag: bad_tag,
            },
            "merkle_secret_version_bounds",
            bad.decode_receipt(DecodeMerkleVerificationSecretParams {
                accepted_form: form,
            }),
        )?;
    }
    Ok(2)
}

pub(super) fn verify_slice_version_bounds(
    form: MerkleVerifiedSliceForm,
) -> Result<usize, MerkleFormConformanceError> {
    let empty_product = MerkleVerifiedSliceProduct {
        form,
        canonical_bytes: Vec::new(),
    };
    verify_expected_refusal(
        MerkleFormConformanceCheck::EmptyEncodingRefused,
        MerkleCommitmentError::EmptyCanonicalEncoding,
        "merkle_slice_version_bounds",
        empty_product.decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: form,
        }),
    )?;
    for bad_tag in [0_u8, 3_u8] {
        let bad_ver = MerkleVerifiedSliceProduct {
            form,
            canonical_bytes: vec![bad_tag, 0xAA_u8],
        };
        verify_expected_refusal(
            MerkleFormConformanceCheck::UnsupportedVersionRejected,
            MerkleCommitmentError::UnsupportedEncodingVersion {
                unsupported_wire_tag: bad_tag,
            },
            "merkle_slice_version_bounds",
            bad_ver.decode_receipt(DecodeMerkleVerifiedSliceParams {
                accepted_form: form,
            }),
        )?;
    }

    // Legacy V1 11-field leaf-aligned compatibility check.
    let v1_schema = slice_v1_schema();
    let scheme_id = form.scheme_id();
    let leaf_bytes = scheme_id.leaf_byte_length();
    let leaf_u32 = u32::try_from(leaf_bytes).expect("leaf bytes fit in u32");
    let total = u64::try_from(leaf_bytes * 2).expect("total fits in u64");
    let proof = synthesize_slice_proof_bytes(scheme_id, total, 0, 0, 0x33);
    let root_bytes = canonical_root_bytes_for_scheme(scheme_id, 0x62);
    let disc_code = form
        .disclosure_mode()
        .map_or(0_u8, PlaintextRootDisclosureMode::wire_code);
    let v1_aligned = MerkleVerifiedSliceProduct {
        form,
        canonical_bytes: encode_for_codec_version(
            MerkleCommitmentEncodingVersion::V1,
            form.codec_kind(),
            &v1_schema,
            vec![
                FieldValue::Uint8(form.role().wire_code()),
                FieldValue::Uint8(scheme_id.wire_code()),
                FieldValue::Uint8(disc_code),
                FieldValue::Bytes64(root_bytes),
                FieldValue::Uint64(total),
                FieldValue::Uint64(0),
                FieldValue::Uint64(0),
                FieldValue::Uint32(1),
                FieldValue::Uint32(leaf_u32),
                FieldValue::Bytes(proof),
                FieldValue::Bytes(vec![0x44_u8; leaf_bytes]),
            ],
        ),
    };
    let decoded = v1_aligned
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: form,
        })
        .map_err(|err| MerkleFormConformanceError {
            check: MerkleFormConformanceCheck::ValidFormRoundTrip,
            detail: String::from("merkle_slice_v1_legacy_compat"),
            decode_error: Some(err),
        })?;
    if !decoded.view.leading_leaf_prefix_bytes.is_empty()
        || !decoded.view.trailing_leaf_suffix_bytes.is_empty()
    {
        return Err(MerkleFormConformanceError {
            check: MerkleFormConformanceCheck::ValidFormRoundTrip,
            detail: String::from("merkle_slice_v1_legacy_compat: expected empty witnesses"),
            decode_error: None,
        });
    }
    Ok(4)
}
