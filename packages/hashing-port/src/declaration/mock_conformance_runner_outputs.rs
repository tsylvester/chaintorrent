//! Output-family conformance sweeps (`VerifiedBytes`, `CustodyAuditOutcome`, `Bytes64Digest`, `XofOutput`, and
//! `SecretXofOutput`) invoked by [`super::run_hashing_declaration_form_conformance`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingBytes64DigestParams,
    DecodeHashingCustodyAuditOutcomeParams, DecodeHashingSecretXofOutputParams,
    DecodeHashingSingleUseInputParams, DecodeHashingSliceRangeParams,
    DecodeHashingVerifiedBytesParams, DecodeHashingXofOutputParams, HashingBytes64DigestForm,
    HashingBytes64DigestProduct, HashingCustodyAuditOutcomeForm, HashingCustodyAuditOutcomeProduct,
    HashingCustomizationMode, HashingDeclarationError, HashingSecretXofOutputForm,
    HashingSecretXofOutputProduct, HashingSecurityTier, HashingSingleUseInputForm,
    HashingSingleUseInputProduct, HashingSingleUseInputProductConstructorParams,
    HashingSingleUseInputView, HashingSliceRangeForm, HashingSliceRangeProduct,
    HashingVerifiedBytesForm, HashingVerifiedBytesProduct, HashingXofOutputForm,
    HashingXofOutputProduct, MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
    MAX_HASHING_SINGLE_USE_INPUT_BYTES, MAX_HASHING_XOF_OUTPUT_BYTES,
};
use super::mock::build_single_use_wrapper_for_form;
use super::mock_conformance::{
    HashingFormConformanceCaseSubject, HashingFormConformanceCheck, HashingFormConformanceError,
    HashingFormConformanceParams, verify_expected_refusal,
};
use super::mock_conformance_runner::{
    FormFamilyRunnerSpec, checked_tally, verify_form_family, verify_vec_empty_and_versions,
};
use super::mock_malformed::{
    arb_malformed_hashing_single_use_input_product, arb_malformed_hashing_slice_range_product,
    secret_form_with_declared_len,
};
use super::mock_malformed_outputs::{
    arb_malformed_hashing_bytes64_digest_product,
    arb_malformed_hashing_custody_audit_outcome_product,
    arb_malformed_hashing_secret_xof_output_product, arb_malformed_hashing_verified_bytes_product,
    arb_malformed_hashing_xof_output_product,
};
use super::mock_proptest::{
    HashingFormSampleParams, arb_hashing_single_use_input_product, arb_hashing_slice_range_product,
    build_hashing_single_use_input_form_samples, build_hashing_slice_range_form_samples,
};
use super::mock_proptest_outputs::{
    arb_hashing_bytes64_digest_product, arb_hashing_custody_audit_outcome_product,
    arb_hashing_secret_xof_output_product, arb_hashing_verified_bytes_product,
    arb_hashing_xof_output_product, build_hashing_bytes64_digest_form_samples,
    build_hashing_custody_audit_outcome_form_samples, build_hashing_secret_xof_output_form_samples,
    build_hashing_verified_bytes_form_samples, build_hashing_xof_output_form_samples,
};

fn verify_single_use_encode_recovery() -> Result<usize, HashingFormConformanceError> {
    let over_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: MAX_HASHING_SINGLE_USE_INPUT_BYTES + 1,
    };
    let valid_wrapper =
        build_single_use_wrapper_for_form(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 32,
        });
    let expected_wrapper_form = valid_wrapper.form_descriptor();
    let refusal =
        HashingSingleUseInputProduct::try_new(HashingSingleUseInputProductConstructorParams {
            form: HashingSingleUseInputForm {
                single_use_form: over_form,
            },
            view: HashingSingleUseInputView {
                single_use_input: valid_wrapper,
            },
        });
    match refusal {
        Err(encode_err) => {
            let recovered = encode_err.into_unconsumed_input();
            if recovered.form_descriptor() != expected_wrapper_form {
                return Err(HashingFormConformanceError {
                    failed_check: HashingFormConformanceCheck::SingleUseRecoveryPreserved,
                    detail: String::from("into_unconsumed_input altered SingleUseWrapper form"),
                });
            }
            recovered
                .commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                })
                .map(|_| 1_usize)
                .map_err(|err| HashingFormConformanceError {
                    failed_check: HashingFormConformanceCheck::SingleUseRecoveryPreserved,
                    detail: format!(
                        "recovered SingleUseWrapper failed OutputEmission commit: {}",
                        err.reason
                    ),
                })
        }
        Ok(_) => Err(HashingFormConformanceError {
            failed_check: HashingFormConformanceCheck::MalformedPayloadDenied,
            detail: String::from("out-of-range SingleUseDeclaredBytes unexpectedly admitted"),
        }),
    }
}

pub(super) fn verify_output_product_families(
    params: HashingFormConformanceParams,
    sample_params: HashingFormSampleParams,
) -> Result<usize, HashingFormConformanceError> {
    let mut total = 0_usize;

    let single_use_forms = [
        HashingSingleUseInputForm {
            single_use_form: SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: 1,
                },
            },
        },
        HashingSingleUseInputForm {
            single_use_form: SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: 32,
                },
            },
        },
        HashingSingleUseInputForm {
            single_use_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 64,
            },
        },
    ];
    let c3 = verify_form_family(
        FormFamilyRunnerSpec {
            forms: &single_use_forms,
            build_samples: build_hashing_single_use_input_form_samples,
            arb_valid: arb_hashing_single_use_input_product,
            arb_malformed: arb_malformed_hashing_single_use_input_product,
            to_subject: |accepted_form, product| {
                HashingFormConformanceCaseSubject::SingleUseInput {
                    accepted_form,
                    product,
                }
            },
            verify_empty_and_version_bounds: |form| {
                let empty_prod = HashingSingleUseInputProduct {
                    form,
                    header_bytes: Vec::new(),
                    custodied_wrapper: build_single_use_wrapper_for_form(form.single_use_form),
                };
                verify_expected_refusal(
                    HashingFormConformanceCheck::EmptyEncodingRefused,
                    HashingDeclarationError::EmptyCanonicalEncoding,
                    "single_use_empty_header",
                    empty_prod.decode_receipt(DecodeHashingSingleUseInputParams {
                        accepted_form: form,
                    }),
                )?;
                let _ = empty_prod
                    .into_unconsumed_single_use_wrapper()
                    .commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::OutputEmission,
                    })
                    .map_err(|e| HashingFormConformanceError {
                        failed_check: HashingFormConformanceCheck::SingleUseRecoveryPreserved,
                        detail: format!(
                            "single-use empty header recovery commit failed: {}",
                            e.reason
                        ),
                    })?;

                for bad_tag in [0_u8, 2_u8] {
                    let bad_prod = HashingSingleUseInputProduct {
                        form,
                        header_bytes: vec![bad_tag, 1, 1, 1, 1, 0, 0, 0],
                        custodied_wrapper: build_single_use_wrapper_for_form(form.single_use_form),
                    };
                    verify_expected_refusal(
                        HashingFormConformanceCheck::UnsupportedVersionRejected,
                        HashingDeclarationError::UnsupportedEncodingVersion {
                            unsupported_wire_tag: bad_tag,
                        },
                        "single_use_version",
                        bad_prod.decode_receipt(DecodeHashingSingleUseInputParams {
                            accepted_form: form,
                        }),
                    )?;
                    let _ = bad_prod
                        .into_unconsumed_single_use_wrapper()
                        .commit(SingleUseCommitParams {
                            mode: SingleUseCommitMode::OutputEmission,
                        })
                        .map_err(|e| HashingFormConformanceError {
                            failed_check: HashingFormConformanceCheck::SingleUseRecoveryPreserved,
                            detail: format!(
                                "single-use version recovery commit failed: {}",
                                e.reason
                            ),
                        })?;
                }
                Ok(3)
            },
        },
        params,
        sample_params,
    )?;
    checked_tally(&mut total, c3)?;
    checked_tally(&mut total, verify_single_use_encode_recovery()?)?;

    let slice_range_forms = [
        HashingSliceRangeForm { max_slice_bytes: 0 },
        HashingSliceRangeForm {
            max_slice_bytes: 4_096,
        },
    ];
    let c4 = verify_form_family(
        FormFamilyRunnerSpec {
            forms: &slice_range_forms,
            build_samples: build_hashing_slice_range_form_samples,
            arb_valid: arb_hashing_slice_range_product,
            arb_malformed: arb_malformed_hashing_slice_range_product,
            to_subject: |accepted_form, product| HashingFormConformanceCaseSubject::SliceRange {
                accepted_form,
                product,
            },
            verify_empty_and_version_bounds: |form| {
                verify_vec_empty_and_versions("slice_range", |canonical_bytes| {
                    (HashingSliceRangeProduct {
                        form,
                        canonical_bytes,
                    })
                    .decode_receipt(DecodeHashingSliceRangeParams {
                        accepted_form: form,
                    })
                })
            },
        },
        params,
        sample_params,
    )?;
    checked_tally(&mut total, c4)?;

    let verified_forms = [
        HashingVerifiedBytesForm::PlaintextPublic {
            max_slice_bytes: 4_096,
        },
        HashingVerifiedBytesForm::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            max_slice_bytes: 4_096,
        },
        HashingVerifiedBytesForm::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            max_slice_bytes: 1_024,
        },
        HashingVerifiedBytesForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            max_slice_bytes: 4_096,
        },
        HashingVerifiedBytesForm::Sidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            max_slice_bytes: 1_024,
        },
    ];
    let c5 = verify_form_family(
        FormFamilyRunnerSpec {
            forms: &verified_forms,
            build_samples: build_hashing_verified_bytes_form_samples,
            arb_valid: arb_hashing_verified_bytes_product,
            arb_malformed: arb_malformed_hashing_verified_bytes_product,
            to_subject: |accepted_form, product| HashingFormConformanceCaseSubject::VerifiedBytes {
                accepted_form,
                product,
            },
            verify_empty_and_version_bounds: |form| {
                verify_vec_empty_and_versions("verified_bytes", |canonical_bytes| {
                    (HashingVerifiedBytesProduct {
                        form,
                        canonical_bytes,
                    })
                    .decode_receipt(DecodeHashingVerifiedBytesParams {
                        accepted_form: form,
                    })
                })
            },
        },
        params,
        sample_params,
    )?;
    checked_tally(&mut total, c5)?;

    let custody_forms =
        CommitmentSchemeId::ALL.map(|scheme_id| HashingCustodyAuditOutcomeForm { scheme_id });
    let c6 = verify_form_family(
        FormFamilyRunnerSpec {
            forms: &custody_forms,
            build_samples: build_hashing_custody_audit_outcome_form_samples,
            arb_valid: arb_hashing_custody_audit_outcome_product,
            arb_malformed: arb_malformed_hashing_custody_audit_outcome_product,
            to_subject: |accepted_form, product| {
                HashingFormConformanceCaseSubject::CustodyAuditOutcome {
                    accepted_form,
                    product,
                }
            },
            verify_empty_and_version_bounds: |form| {
                verify_vec_empty_and_versions("custody_outcome", |canonical_bytes| {
                    (HashingCustodyAuditOutcomeProduct {
                        form,
                        canonical_bytes,
                    })
                    .decode_receipt(DecodeHashingCustodyAuditOutcomeParams {
                        accepted_form: form,
                    })
                })
            },
        },
        params,
        sample_params,
    )?;
    checked_tally(&mut total, c6)?;

    let mut digest_forms = Vec::new();
    for security_tier in HashingSecurityTier::ALL {
        for customization_mode in HashingCustomizationMode::ALL {
            digest_forms.push(HashingBytes64DigestForm {
                security_tier,
                customization_mode,
            });
        }
    }
    let c7 = verify_form_family(
        FormFamilyRunnerSpec {
            forms: &digest_forms,
            build_samples: build_hashing_bytes64_digest_form_samples,
            arb_valid: arb_hashing_bytes64_digest_product,
            arb_malformed: arb_malformed_hashing_bytes64_digest_product,
            to_subject: |accepted_form, product| HashingFormConformanceCaseSubject::Bytes64Digest {
                accepted_form,
                product,
            },
            verify_empty_and_version_bounds: |form| {
                verify_vec_empty_and_versions("bytes64_digest", |canonical_bytes| {
                    (HashingBytes64DigestProduct {
                        form,
                        canonical_bytes,
                    })
                    .decode_receipt(DecodeHashingBytes64DigestParams {
                        accepted_form: form,
                    })
                })
            },
        },
        params,
        sample_params,
    )?;
    checked_tally(&mut total, c7)?;

    let xof_forms = [
        HashingXofOutputForm {
            security_tier: HashingSecurityTier::PostQuantumCategory5,
            customization_mode: HashingCustomizationMode::Uncustomized,
            output_byte_length: 1,
        },
        HashingXofOutputForm {
            security_tier: HashingSecurityTier::PostQuantumCategory5,
            customization_mode: HashingCustomizationMode::DomainSeparated,
            output_byte_length: 4_096,
        },
        HashingXofOutputForm {
            security_tier: HashingSecurityTier::Classical128,
            customization_mode: HashingCustomizationMode::DomainSeparated,
            output_byte_length: u32::try_from(MAX_HASHING_XOF_OUTPUT_BYTES).unwrap_or(262_144),
        },
    ];
    let c8 = verify_form_family(
        FormFamilyRunnerSpec {
            forms: &xof_forms,
            build_samples: build_hashing_xof_output_form_samples,
            arb_valid: arb_hashing_xof_output_product,
            arb_malformed: arb_malformed_hashing_xof_output_product,
            to_subject: |accepted_form, product| HashingFormConformanceCaseSubject::XofOutput {
                accepted_form,
                product,
            },
            verify_empty_and_version_bounds: |form| {
                verify_vec_empty_and_versions("xof_output", |canonical_bytes| {
                    (HashingXofOutputProduct {
                        form,
                        canonical_bytes,
                    })
                    .decode_receipt(DecodeHashingXofOutputParams {
                        accepted_form: form,
                    })
                })
            },
        },
        params,
        sample_params,
    )?;
    checked_tally(&mut total, c8)?;

    let secret_xof_forms = [
        HashingSecretXofOutputForm {
            security_tier: HashingSecurityTier::PostQuantumCategory5,
            customization_mode: HashingCustomizationMode::DomainSeparated,
            output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: BYTES64_DIGEST_BYTE_LENGTH,
            },
        },
        HashingSecretXofOutputForm {
            security_tier: HashingSecurityTier::Classical128,
            customization_mode: HashingCustomizationMode::Uncustomized,
            output_secret_form: SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
            },
        },
    ];
    let c9 = verify_form_family(
        FormFamilyRunnerSpec {
            forms: &secret_xof_forms,
            build_samples: build_hashing_secret_xof_output_form_samples,
            arb_valid: arb_hashing_secret_xof_output_product,
            arb_malformed: arb_malformed_hashing_secret_xof_output_product,
            to_subject: |accepted_form, product| {
                HashingFormConformanceCaseSubject::SecretXofOutput {
                    accepted_form,
                    product,
                }
            },
            verify_empty_and_version_bounds: |form| {
                for bad_tag in [0_u8, 2_u8] {
                    let raw_form = secret_form_with_declared_len(form.output_secret_form, 2);
                    let encoded_secret =
                        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(raw_form),
                            secret_bytes: Some(vec![bad_tag, 0xCC_u8]),
                        });
                    verify_expected_refusal(
                        HashingFormConformanceCheck::UnsupportedVersionRejected,
                        HashingDeclarationError::UnsupportedEncodingVersion {
                            unsupported_wire_tag: bad_tag,
                        },
                        "secret_xof_version",
                        (HashingSecretXofOutputProduct {
                            form,
                            encoded_secret,
                        })
                        .decode_receipt(
                            DecodeHashingSecretXofOutputParams {
                                accepted_form: form,
                            },
                        ),
                    )?;
                }
                Ok(2)
            },
        },
        params,
        sample_params,
    )?;
    checked_tally(&mut total, c9)?;

    Ok(total)
}
