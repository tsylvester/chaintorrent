//! Single-sample invariant verifiers, regression replay helpers, and persisted regression fixtures for [`super::run_at_rest_cipher_declaration_conformance`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};

use super::interface::{
    AT_REST_AAD_DOMAIN_TAG, AT_REST_PLAINTEXT_FORM_WIRE_BYTES, AtRestAssociatedDataContext,
    AtRestCipherDeclaration, AtRestCipherDomain, AtRestCipherEncodingVersion,
    AtRestCipherFinalityMode, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherSuiteIdentifier, AtRestCiphertextConstructorParams, AtRestCiphertextFormKind,
    AtRestCiphertextProduct, AtRestCiphertextReceiptParams, AtRestContextConstructorParams,
    AtRestContextFormDescriptor, AtRestContextReceiptParams, AtRestCrashRepetitionPolicy,
    AtRestCustodyPurpose, AtRestCustodySubject, AtRestDeclarationConformanceCheck,
    AtRestDeclarationConformanceError, AtRestDeclarationProductSample,
    AtRestDeclarationRegressionCase, AtRestErasureReason, AtRestErasureReceiptConstructorParams,
    AtRestErasureReceiptFormKind, AtRestErasureReceiptProduct, AtRestErasureReceiptReceiptParams,
    AtRestInnerDependencyKind, AtRestKeyBindingMode, AtRestPlaintextFormDescriptor,
    AtRestPlaintextTargetKind, AtRestSlotRelationRule, DeviceCustodyRole,
    InternalConformanceUnitReturn, ReconstructCustodySubjectParams, StageCustodyPlaintextParams,
};
use super::mock_custody_and_decl::build_subject_for_plaintext_form;
use super::mock_plan_and_decl::{
    AtRestCipherDeclarationConstructorParamsOverrides,
    build_at_rest_cipher_declaration_constructor_params,
};
use super::mock_products::{default_ciphertext_form, default_erasure_receipt_form};

fn rejected_err(
    check: AtRestDeclarationConformanceCheck,
    reg: AtRestDeclarationRegressionCase,
    error: super::interface::AtRestCipherDeclarationError,
) -> AtRestDeclarationConformanceError {
    AtRestDeclarationConformanceError::ValidSampleRejected {
        check,
        minimized_regression: Box::new(reg),
        error: Box::new(error),
    }
}

fn non_det_err(
    check: AtRestDeclarationConformanceCheck,
    reg: AtRestDeclarationRegressionCase,
    first_byte_length: usize,
    second_byte_length: usize,
) -> AtRestDeclarationConformanceError {
    AtRestDeclarationConformanceError::NonDeterministicEncoding {
        check,
        minimized_regression: Box::new(reg),
        first_byte_length,
        second_byte_length,
    }
}

fn accepted_err(
    check: AtRestDeclarationConformanceCheck,
    reg: AtRestDeclarationRegressionCase,
) -> AtRestDeclarationConformanceError {
    AtRestDeclarationConformanceError::InvalidSampleAccepted {
        check,
        minimized_regression: Box::new(reg),
    }
}

pub(super) fn increment_verified(count: &mut usize) -> InternalConformanceUnitReturn {
    let next =
        count
            .checked_add(1)
            .ok_or(AtRestDeclarationConformanceError::CaseCounterOverflow {
                verified_before_overflow: *count,
            })?;
    *count = next;
    Ok(())
}

pub(super) fn verify_context_round_trip(
    product: &AtRestAssociatedDataContext,
) -> InternalConformanceUnitReturn {
    let check = AtRestDeclarationConformanceCheck::ContextValidRoundTrip;
    let reg = || AtRestDeclarationRegressionCase {
        check,
        sample: AtRestDeclarationProductSample::Context(product.clone()),
    };
    let view = product
        .decode_receipt(AtRestContextReceiptParams {
            accepted_form: product.form_descriptor(),
        })
        .map_err(|error| rejected_err(check, reg(), error))?;
    let reencoded = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: product.form_descriptor(),
        view,
    })
    .map_err(|error| rejected_err(check, reg(), error))?;
    if reencoded.encoding != product.encoding {
        return Err(non_det_err(
            check,
            reg(),
            product.encoding.len(),
            reencoded.encoding.len(),
        ));
    }
    Ok(())
}

pub(super) fn verify_context_aad(
    product: &AtRestAssociatedDataContext,
) -> InternalConformanceUnitReturn {
    let check = AtRestDeclarationConformanceCheck::ContextAadTranscriptDeterminism;
    let reg = || AtRestDeclarationRegressionCase {
        check,
        sample: AtRestDeclarationProductSample::Context(product.clone()),
    };
    let first = product
        .encode_aad_transcript()
        .map_err(|error| rejected_err(check, reg(), error))?;
    let second = product
        .encode_aad_transcript()
        .map_err(|error| rejected_err(check, reg(), error))?;
    if first != second || !first.starts_with(AT_REST_AAD_DOMAIN_TAG) {
        return Err(non_det_err(check, reg(), first.len(), second.len()));
    }
    Ok(())
}

pub(super) fn verify_context_malformed(
    product: &AtRestAssociatedDataContext,
) -> InternalConformanceUnitReturn {
    let check = AtRestDeclarationConformanceCheck::ContextMalformedRefusal;
    if product
        .decode_receipt(AtRestContextReceiptParams {
            accepted_form: product.form_descriptor(),
        })
        .is_ok()
    {
        return Err(accepted_err(
            check,
            AtRestDeclarationRegressionCase {
                check,
                sample: AtRestDeclarationProductSample::Context(product.clone()),
            },
        ));
    }
    Ok(())
}

pub(super) fn verify_ciphertext_round_trip(
    product: &AtRestCiphertextProduct,
) -> InternalConformanceUnitReturn {
    let check = AtRestDeclarationConformanceCheck::CiphertextValidRoundTrip;
    let reg = || AtRestDeclarationRegressionCase {
        check,
        sample: AtRestDeclarationProductSample::Ciphertext(product.clone()),
    };
    let view = product
        .decode_receipt(AtRestCiphertextReceiptParams {
            accepted_form: product.form_descriptor(),
        })
        .map_err(|error| rejected_err(check, reg(), error))?;
    let _payload = view
        .ciphertext_payload_bytes()
        .map_err(|error| rejected_err(check, reg(), error))?;
    let _tag = view
        .authentication_tag_bytes()
        .map_err(|error| rejected_err(check, reg(), error))?;
    let reencoded = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
        form_descriptor: product.form_descriptor(),
        view,
    })
    .map_err(|error| rejected_err(check, reg(), error))?;
    if reencoded.encoding != product.encoding {
        return Err(non_det_err(
            check,
            reg(),
            product.encoding.len(),
            reencoded.encoding.len(),
        ));
    }
    Ok(())
}

pub(super) fn verify_ciphertext_malformed(
    product: &AtRestCiphertextProduct,
) -> InternalConformanceUnitReturn {
    let check = AtRestDeclarationConformanceCheck::CiphertextMalformedRefusal;
    if product
        .decode_receipt(AtRestCiphertextReceiptParams {
            accepted_form: product.form_descriptor(),
        })
        .is_ok()
    {
        return Err(accepted_err(
            check,
            AtRestDeclarationRegressionCase {
                check,
                sample: AtRestDeclarationProductSample::Ciphertext(product.clone()),
            },
        ));
    }
    Ok(())
}

pub(super) fn verify_erasure_round_trip(
    product: &AtRestErasureReceiptProduct,
) -> InternalConformanceUnitReturn {
    let check = AtRestDeclarationConformanceCheck::ErasureReceiptValidRoundTrip;
    let reg = || AtRestDeclarationRegressionCase {
        check,
        sample: AtRestDeclarationProductSample::ErasureReceipt(product.clone()),
    };
    let view = product
        .decode_receipt(AtRestErasureReceiptReceiptParams {
            accepted_form: product.form_descriptor(),
        })
        .map_err(|error| rejected_err(check, reg(), error))?;
    let reencoded = AtRestErasureReceiptProduct::try_new(AtRestErasureReceiptConstructorParams {
        form_descriptor: product.form_descriptor(),
        view,
    })
    .map_err(|error| rejected_err(check, reg(), error))?;
    if reencoded.encoding != product.encoding {
        return Err(non_det_err(
            check,
            reg(),
            product.encoding.len(),
            reencoded.encoding.len(),
        ));
    }
    Ok(())
}

pub(super) fn verify_erasure_malformed(
    product: &AtRestErasureReceiptProduct,
) -> InternalConformanceUnitReturn {
    let check = AtRestDeclarationConformanceCheck::ErasureReceiptMalformedRefusal;
    if product
        .decode_receipt(AtRestErasureReceiptReceiptParams {
            accepted_form: product.form_descriptor(),
        })
        .is_ok()
    {
        return Err(accepted_err(
            check,
            AtRestDeclarationRegressionCase {
                check,
                sample: AtRestDeclarationProductSample::ErasureReceipt(product.clone()),
            },
        ));
    }
    Ok(())
}

pub(super) fn verify_custody_subject_round_trip(
    context_form: AtRestContextFormDescriptor,
    subject: AtRestCustodySubject,
) -> InternalConformanceUnitReturn {
    let check = AtRestDeclarationConformanceCheck::CustodySubjectStagingRoundTrip;
    let plaintext_form = subject.form_descriptor();
    let staged = subject
        .stage_custody_plaintext(StageCustodyPlaintextParams {
            expected_plaintext_form: plaintext_form,
            context_form,
        })
        .map_err(|error| {
            rejected_err(
                check,
                AtRestDeclarationRegressionCase {
                    check,
                    sample: AtRestDeclarationProductSample::CustodyPlaintext {
                        context_form,
                        plaintext_form,
                        staged_bytes: Vec::new(),
                    },
                },
                error,
            )
        })?;
    let staged_copy = staged.expose_secret_bytes().to_vec();
    let reg_with_bytes = || AtRestDeclarationRegressionCase {
        check,
        sample: AtRestDeclarationProductSample::CustodyPlaintext {
            context_form,
            plaintext_form,
            staged_bytes: staged_copy.clone(),
        },
    };
    let reconstructed =
        AtRestCustodySubject::reconstruct_from_decrypted(ReconstructCustodySubjectParams {
            plaintext_form,
            context_form,
            decrypted_plaintext: staged,
        })
        .map_err(|error| rejected_err(check, reg_with_bytes(), error))?;
    if reconstructed != subject {
        return Err(non_det_err(check, reg_with_bytes(), staged_copy.len(), 0));
    }
    let commit_result = subject.commit_after_seal(SingleUseCommitParams {
        mode: SingleUseCommitMode::DurableStoreCustody,
    });
    if let Err(commit_err) = commit_result {
        return Err(rejected_err(
            check,
            reg_with_bytes(),
            commit_err.reason().clone(),
        ));
    }
    Ok(())
}

pub(super) fn verify_policy_pair_refusal(
    context_form: AtRestContextFormDescriptor,
    plaintext_form: AtRestPlaintextFormDescriptor,
) -> InternalConformanceUnitReturn {
    let check = AtRestDeclarationConformanceCheck::MemoryOnlyAndRolePolicyRefusal;
    let reg = || AtRestDeclarationRegressionCase {
        check,
        sample: AtRestDeclarationProductSample::PolicyPair {
            context_form,
            plaintext_form,
        },
    };
    if plaintext_form
        .validate_for_context_form(context_form)
        .is_ok()
    {
        return Err(accepted_err(check, reg()));
    }
    let subject = build_subject_for_plaintext_form(plaintext_form);
    if subject
        .stage_custody_plaintext(StageCustodyPlaintextParams {
            expected_plaintext_form: plaintext_form,
            context_form,
        })
        .is_ok()
    {
        return Err(accepted_err(check, reg()));
    }
    Ok(())
}

fn replay_raw_fuzz_bytes(raw: &[u8]) {
    let b0 = raw.first().copied().unwrap_or(0);
    let _ = AtRestCipherDomain::try_from_wire_code(b0);
    let _ = AtRestCipherEncodingVersion::try_from_wire_code(b0);
    let _ = AtRestCipherIdentifier::try_from_wire_code(b0);
    let _ = AtRestCipherSuiteIdentifier::try_from_wire_code(b0);
    let _ = AtRestCipherOperation::try_from_wire_code(b0);
    let _ = DeviceCustodyRole::try_from_wire_code(b0);
    let _ = AtRestCustodyPurpose::try_from_wire_code(b0);
    let _ = AtRestKeyBindingMode::try_from_wire_code(b0);
    let _ = AtRestPlaintextTargetKind::try_from_wire_code(b0);
    let _ = AtRestErasureReason::try_from_wire_code(b0);
    let _ = AtRestCipherFinalityMode::try_from_wire_code(b0);
    let _ = AtRestCrashRepetitionPolicy::try_from_wire_code(b0);
    let _ = AtRestSlotRelationRule::try_from_wire_code(b0);
    let _ = AtRestInnerDependencyKind::try_from_wire_code(b0);
    let _ = AtRestCiphertextFormKind::try_from_wire_code(b0);
    let _ = AtRestErasureReceiptFormKind::try_from_wire_code(b0);
    let _ = AtRestContextFormDescriptor::try_from_wire_code(b0);
    if let Ok(text) = std::str::from_utf8(raw) {
        let _ = AtRestCipherDomain::try_from_name(text);
        let _ = AtRestContextFormDescriptor::try_from_name(text);
    }
    let mut wire = [0_u8; AT_REST_PLAINTEXT_FORM_WIRE_BYTES];
    let copy_len = raw.len().min(AT_REST_PLAINTEXT_FORM_WIRE_BYTES);
    wire[..copy_len].copy_from_slice(&raw[..copy_len]);
    let _ = AtRestPlaintextFormDescriptor::decode_wire_bytes(wire);
}

fn mismatched_regression_error(
    reg: &AtRestDeclarationRegressionCase,
) -> InternalConformanceUnitReturn {
    Err(accepted_err(reg.check, reg.clone()))
}

pub(super) fn replay_regression_case(
    reg: &AtRestDeclarationRegressionCase,
) -> InternalConformanceUnitReturn {
    match &reg.sample {
        AtRestDeclarationProductSample::Context(ctx) => match reg.check {
            AtRestDeclarationConformanceCheck::ContextValidRoundTrip => {
                verify_context_round_trip(ctx)
            }
            AtRestDeclarationConformanceCheck::ContextAadTranscriptDeterminism => {
                verify_context_aad(ctx)
            }
            AtRestDeclarationConformanceCheck::ContextMalformedRefusal => {
                verify_context_malformed(ctx)
            }
            AtRestDeclarationConformanceCheck::CiphertextValidRoundTrip
            | AtRestDeclarationConformanceCheck::CiphertextMalformedRefusal
            | AtRestDeclarationConformanceCheck::ErasureReceiptValidRoundTrip
            | AtRestDeclarationConformanceCheck::ErasureReceiptMalformedRefusal
            | AtRestDeclarationConformanceCheck::CustodySubjectStagingRoundTrip
            | AtRestDeclarationConformanceCheck::MemoryOnlyAndRolePolicyRefusal
            | AtRestDeclarationConformanceCheck::MemberDeclarationValidation => {
                mismatched_regression_error(reg)
            }
        },
        AtRestDeclarationProductSample::Ciphertext(ct) => match reg.check {
            AtRestDeclarationConformanceCheck::CiphertextValidRoundTrip => {
                verify_ciphertext_round_trip(ct)
            }
            AtRestDeclarationConformanceCheck::CiphertextMalformedRefusal => {
                verify_ciphertext_malformed(ct)
            }
            AtRestDeclarationConformanceCheck::ContextValidRoundTrip
            | AtRestDeclarationConformanceCheck::ContextAadTranscriptDeterminism
            | AtRestDeclarationConformanceCheck::ContextMalformedRefusal
            | AtRestDeclarationConformanceCheck::ErasureReceiptValidRoundTrip
            | AtRestDeclarationConformanceCheck::ErasureReceiptMalformedRefusal
            | AtRestDeclarationConformanceCheck::CustodySubjectStagingRoundTrip
            | AtRestDeclarationConformanceCheck::MemoryOnlyAndRolePolicyRefusal
            | AtRestDeclarationConformanceCheck::MemberDeclarationValidation => {
                mismatched_regression_error(reg)
            }
        },
        AtRestDeclarationProductSample::ErasureReceipt(er) => match reg.check {
            AtRestDeclarationConformanceCheck::ErasureReceiptValidRoundTrip => {
                verify_erasure_round_trip(er)
            }
            AtRestDeclarationConformanceCheck::ErasureReceiptMalformedRefusal => {
                verify_erasure_malformed(er)
            }
            AtRestDeclarationConformanceCheck::ContextValidRoundTrip
            | AtRestDeclarationConformanceCheck::ContextAadTranscriptDeterminism
            | AtRestDeclarationConformanceCheck::ContextMalformedRefusal
            | AtRestDeclarationConformanceCheck::CiphertextValidRoundTrip
            | AtRestDeclarationConformanceCheck::CiphertextMalformedRefusal
            | AtRestDeclarationConformanceCheck::CustodySubjectStagingRoundTrip
            | AtRestDeclarationConformanceCheck::MemoryOnlyAndRolePolicyRefusal
            | AtRestDeclarationConformanceCheck::MemberDeclarationValidation => {
                mismatched_regression_error(reg)
            }
        },
        AtRestDeclarationProductSample::CustodyPlaintext {
            context_form,
            plaintext_form,
            staged_bytes,
        } => {
            if reg.check != AtRestDeclarationConformanceCheck::CustodySubjectStagingRoundTrip {
                return mismatched_regression_error(reg);
            }
            if staged_bytes.is_empty() {
                let subj = build_subject_for_plaintext_form(*plaintext_form);
                return verify_custody_subject_round_trip(*context_form, subj);
            }
            let wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: staged_bytes.len(),
                }),
                secret_bytes: Some(staged_bytes.clone()),
            });
            let reconstructed =
                AtRestCustodySubject::reconstruct_from_decrypted(ReconstructCustodySubjectParams {
                    plaintext_form: *plaintext_form,
                    context_form: *context_form,
                    decrypted_plaintext: wrapper,
                })
                .map_err(|error| rejected_err(reg.check, reg.clone(), error))?;
            verify_custody_subject_round_trip(*context_form, reconstructed)
        }
        AtRestDeclarationProductSample::PolicyPair {
            context_form,
            plaintext_form,
        } => {
            if reg.check != AtRestDeclarationConformanceCheck::MemoryOnlyAndRolePolicyRefusal {
                return mismatched_regression_error(reg);
            }
            verify_policy_pair_refusal(*context_form, *plaintext_form)
        }
        AtRestDeclarationProductSample::MemberDeclaration {
            params,
            expect_valid,
        } => {
            if reg.check != AtRestDeclarationConformanceCheck::MemberDeclarationValidation {
                return mismatched_regression_error(reg);
            }
            match (
                AtRestCipherDeclaration::try_new(params.clone()),
                *expect_valid,
            ) {
                (Ok(_), true) | (Err(_), false) => Ok(()),
                (Err(error), true) => Err(rejected_err(reg.check, reg.clone(), error)),
                (Ok(_), false) => mismatched_regression_error(reg),
            }
        }
        AtRestDeclarationProductSample::RawFuzzInput { raw_bytes } => {
            replay_raw_fuzz_bytes(raw_bytes);
            Ok(())
        }
    }
}

pub(super) fn persisted_regression_fixtures() -> Vec<AtRestDeclarationRegressionCase> {
    vec![
        AtRestDeclarationRegressionCase {
            check: AtRestDeclarationConformanceCheck::ContextMalformedRefusal,
            sample: AtRestDeclarationProductSample::Context(AtRestAssociatedDataContext {
                form_descriptor: AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm,
                encoding: Vec::new(),
            }),
        },
        AtRestDeclarationRegressionCase {
            check: AtRestDeclarationConformanceCheck::CiphertextMalformedRefusal,
            sample: AtRestDeclarationProductSample::Ciphertext(AtRestCiphertextProduct {
                form_descriptor: default_ciphertext_form(),
                encoding: Vec::new(),
            }),
        },
        AtRestDeclarationRegressionCase {
            check: AtRestDeclarationConformanceCheck::ErasureReceiptMalformedRefusal,
            sample: AtRestDeclarationProductSample::ErasureReceipt(AtRestErasureReceiptProduct {
                form_descriptor: default_erasure_receipt_form(),
                encoding: Vec::new(),
            }),
        },
        AtRestDeclarationRegressionCase {
            check: AtRestDeclarationConformanceCheck::MemoryOnlyAndRolePolicyRefusal,
            sample: AtRestDeclarationProductSample::PolicyPair {
                context_form: AtRestContextFormDescriptor::HolderKeyringReaderEvm,
                plaintext_form: AtRestPlaintextFormDescriptor::SecretBuffer {
                    secret_form: SecretFormDescriptor::HolderSeed {
                        declared_byte_length: 32,
                    },
                },
            },
        },
        AtRestDeclarationRegressionCase {
            check: AtRestDeclarationConformanceCheck::MemberDeclarationValidation,
            sample: AtRestDeclarationProductSample::MemberDeclaration {
                params: build_at_rest_cipher_declaration_constructor_params(
                    AtRestCipherDeclarationConstructorParamsOverrides {
                        accepted_operations: Some(BTreeSet::new()),
                        ..Default::default()
                    },
                ),
                expect_valid: false,
            },
        },
    ]
}
