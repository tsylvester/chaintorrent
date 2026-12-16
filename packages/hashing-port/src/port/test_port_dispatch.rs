//! Unit tests proving dynamic [`super::IHashingPort`] trait-object dispatch across [`super::BorrowedHashingPort`],
//! [`super::BoxedHashingPort`], and [`super::SharedHashingPort`], `ResumeByKey` pre-effect refusal, and move-only
//! single-use boundary custody preservation and output-emission commitment.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingSingleUseInputParams, HashingBytes64DigestForm,
    HashingBytes64DigestProduct, HashingBytes64DigestProductConstructorParams,
    HashingBytes64DigestProductConstructorParamsOverrides, HashingBytes64DigestView,
    HashingCustomizationMode, HashingDigestOutput, HashingDigestSourceInput,
    HashingDomainTagConstructorParamsOverrides, HashingIdentifier, HashingInput,
    HashingOperationKind, HashingOutput, HashingOutputOverrides, HashingSecurityTier,
    HashingSingleUseInputForm, HashingSingleUseInputProductConstructorParamsOverrides,
    HashingSingleUseInputView, HashingStagePlanParams, build_hashing_bytes64_digest_product,
    build_hashing_domain_tag, build_hashing_output, build_hashing_single_use_input_product,
};
use crate::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorConstructorParamsOverrides,
    HashingErrorOrigin, HashingRecoverableDisposition, HashingSyntheticMemberError,
    HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};

use super::{
    BorrowedHashingPort, BoxedHashingPort, HashingInvocationEnvelope, HashingPortParams,
    HashingPortParamsOverrides, HashingPortPayload, HashingPortPayloadOverrides, HashingPortReturn,
    IHashingPort, SharedHashingPort, build_hashing_port_params, build_hashing_port_payload,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

struct BoundaryContractProbePort;

impl IHashingPort for BoundaryContractProbePort {
    fn invoke(&self, params: HashingPortParams, payload: HashingPortPayload) -> HashingPortReturn {
        if !payload.kind().admits_in_process_hashing() {
            return Err(HashingError::new(HashingErrorConstructorParams {
                origin: HashingErrorOrigin::PreEffectMember {
                    disposition: HashingRecoverableDisposition::ValueRefusal,
                    member_identifier: HashingIdentifier::CtMerkle,
                    source: Box::new(build_hashing_synthetic_member_error(
                        HashingSyntheticMemberErrorOverrides {
                            operation: Some(params.operation_kind()),
                            detail_code: Some(401),
                        },
                    )),
                    unconsumed_single_use_inputs: payload.into_unconsumed_single_use_wrappers(),
                },
            }));
        }
        if payload.operation_kind() != Some(params.operation_kind()) {
            return Err(HashingError::new(HashingErrorConstructorParams {
                origin: HashingErrorOrigin::PreEffectMember {
                    disposition: HashingRecoverableDisposition::ValueRefusal,
                    member_identifier: HashingIdentifier::CtMerkle,
                    source: Box::new(build_hashing_synthetic_member_error(
                        HashingSyntheticMemberErrorOverrides {
                            operation: Some(params.operation_kind()),
                            detail_code: Some(402),
                        },
                    )),
                    unconsumed_single_use_inputs: payload.into_unconsumed_single_use_wrappers(),
                },
            }));
        }
        let (expected_security_tier, customization_mode) = match params.plan_params {
            HashingStagePlanParams::DigestBytes64 {
                expected_security_tier,
                domain_tag,
                secret_output_form: None,
            } => (expected_security_tier, domain_tag.customization_mode()),
            HashingStagePlanParams::CommitMerkle { .. }
            | HashingStagePlanParams::ExtractVerifiedSlice { .. }
            | HashingStagePlanParams::VerifySliceProof { .. }
            | HashingStagePlanParams::AnswerCustodyChallenge { .. }
            | HashingStagePlanParams::AuditCustodyResponse
            | HashingStagePlanParams::DigestBytes64 {
                secret_output_form: Some(_),
                ..
            }
            | HashingStagePlanParams::ExpandXof { .. } => {
                panic!("probe port expects public-output DigestBytes64 plan on accepted fresh call")
            }
        };
        match payload.envelope {
            HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                source: HashingDigestSourceInput::SingleUseMaterial(product),
                ..
            }) => {
                let accepted_form = product.form();
                let digest_bytes = {
                    let borrowed = product
                        .decode_receipt(DecodeHashingSingleUseInputParams { accepted_form })
                        .expect("valid test single-use product decodes by borrow");
                    let exposed = borrowed.view.single_use_input.expose_secret_bytes();
                    let mut expanded = [0_u8; BYTES64_DIGEST_BYTE_LENGTH];
                    for (slot, byte) in expanded.iter_mut().zip(exposed.iter().copied().cycle()) {
                        *slot = byte;
                    }
                    expanded
                };
                let digest_product = HashingBytes64DigestProduct::try_new(
                    HashingBytes64DigestProductConstructorParams {
                        form: HashingBytes64DigestForm {
                            security_tier: expected_security_tier,
                            customization_mode,
                        },
                        view: HashingBytes64DigestView {
                            security_tier: expected_security_tier,
                            customization_mode,
                            digest_bytes,
                        },
                    },
                )
                .expect("valid test bytes64 digest product encodes");
                let _receipt = product
                    .commit_for_output_emission()
                    .expect("unconsumed single-use input commits once upon output emission");
                Ok(HashingOutput::DigestBytes64 {
                    digest: HashingDigestOutput::PublicDigest(digest_product),
                })
            }
            HashingInvocationEnvelope::Fresh(
                HashingInput::CommitMerkle { .. }
                | HashingInput::ExtractVerifiedSlice { .. }
                | HashingInput::VerifySliceProof { .. }
                | HashingInput::AnswerCustodyChallenge { .. }
                | HashingInput::AuditCustodyResponse { .. }
                | HashingInput::DigestBytes64 {
                    source:
                        HashingDigestSourceInput::PublicBytes(_)
                        | HashingDigestSourceInput::SecretMaterial(_),
                    ..
                }
                | HashingInput::ExpandXof { .. },
            )
            | HashingInvocationEnvelope::ResumeByKey => {
                panic!("probe port expects DigestBytes64 single-use input on accepted fresh call")
            }
        }
    }
}

/// Covers: CR-02, SW-04, BRANCH-INVOCATION-KIND-REFUSES-RESUME-BY-KEY, BRANCH-RECOVER-SINGLE-USE-RESUME-EMPTY
/// Contract: BorrowedHashingPort dispatches dynamically over a Send + Sync + 'static port surface and refuses ResumeByKey as a pre-effect ValueRefusal carrying zero single-use inputs.
/// Arrange: Send + Sync + 'static compile-time assertions, BoundaryContractProbePort borrowed as BorrowedHashingPort, AuditCustodyResponse HashingPortParams, a ResumeByKey HashingPortPayload, and the expected outer HashingError and HashingSyntheticMemberError.
/// Act: invoke BorrowedHashingPort with the ResumeByKey payload.
/// Assert: invoke returns Err(HashingError) equal to expected_resume_error, downcasts its opaque member source to expected_resume_member, and extracts zero unconsumed single-use inputs by value.
#[test]
fn borrowed_hashing_port_refuses_resume_by_key_with_value_refusal_and_empty_single_use_recovery() {
    // Arrange
    assert_send_sync_static::<HashingInvocationEnvelope>();
    assert_send_sync_static::<HashingPortPayload>();
    assert_send_sync_static::<SharedHashingPort>();
    assert_send_sync_static::<BoxedHashingPort>();

    let shared_port: SharedHashingPort = Arc::new(BoundaryContractProbePort);
    let borrowed_port: BorrowedHashingPort<'_> = &*shared_port;
    let audit_params = build_hashing_port_params(HashingPortParamsOverrides {
        plan_params: Some(HashingStagePlanParams::AuditCustodyResponse),
    });
    let resume_payload = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(HashingInvocationEnvelope::ResumeByKey),
    });
    let expected_resume_member =
        build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides {
            operation: Some(HashingOperationKind::AuditCustodyResponse),
            detail_code: Some(401),
        });
    let expected_resume_error = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(expected_resume_member),
            unconsumed_single_use_inputs: Vec::new(),
        }),
    });

    // Act
    let resume_err = borrowed_port
        .invoke(audit_params, resume_payload)
        .expect_err("ResumeByKey must be refused");

    // Assert
    assert_eq!(resume_err, expected_resume_error);
    assert_eq!(
        resume_err.downcast_member_source::<HashingSyntheticMemberError>(),
        Some(&expected_resume_member)
    );
    assert!(resume_err.into_unconsumed_single_use_inputs().is_empty());
} // borrowed_hashing_port_refuses_resume_by_key_with_value_refusal_and_empty_single_use_recovery

/// Covers: CR-02, EC-02, BRANCH-INVOCATION-KIND-ADMITS-IN-PROCESS-FRESH, BRANCH-RECOVER-SINGLE-USE-FRESH
/// Contract: BoxedHashingPort dispatches dynamically on a Fresh single-use invocation and recovers unconsumed SingleUseWrapper custody unchanged by move inside HashingError on pre-effect ValueRefusal.
/// Arrange: BoundaryContractProbePort behind BoxedHashingPort, VerifySliceProof HashingPortParams mismatched against a Fresh DigestBytes64 SingleUseMaterial payload, and independently built expected HashingError, HashingSyntheticMemberError, and SingleUseWrapper fixtures.
/// Act: invoke BoxedHashingPort with the mismatched Fresh single-use payload.
/// Assert: invoke returns Err(HashingError) equal to expected_mismatch_error, downcasts its opaque member source to expected_mismatch_member, and extracts one unconsumed SingleUseWrapper equal to expected_recovered_wrapper that commits cleanly for OutputEmission.
#[test]
fn boxed_hashing_port_recovers_unconsumed_single_use_custody_by_move_on_pre_effect_refusal() {
    // Arrange
    let boxed_port: BoxedHashingPort = Box::new(BoundaryContractProbePort);
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 16,
    };
    let su_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let su_bytes = b"DISPATCH_SU_16B!".to_vec();
    let slice_params = build_hashing_port_params(HashingPortParamsOverrides {
        plan_params: Some(HashingStagePlanParams::VerifySliceProof {
            max_slice_bytes: 4_096,
        }),
    });
    let mismatched_payload = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(HashingInvocationEnvelope::Fresh(
            HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::SingleUseMaterial(
                    build_hashing_single_use_input_product(
                        HashingSingleUseInputProductConstructorParamsOverrides {
                            form: Some(HashingSingleUseInputForm {
                                single_use_form: su_form,
                            }),
                            view: Some(HashingSingleUseInputView {
                                single_use_input: build_single_use_wrapper(
                                    SingleUseWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(su_form),
                                        material: Some(SingleUseMaterial::Secret(
                                            build_secret_wrapper(
                                                SecretWrapperConstructorParamsOverrides {
                                                    form_descriptor: Some(secret_form),
                                                    secret_bytes: Some(su_bytes.clone()),
                                                },
                                            ),
                                        )),
                                    },
                                ),
                            }),
                        },
                    ),
                ),
            },
        )),
    });
    let expected_recovered_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(su_bytes.clone()),
                },
            ))),
        });
    let expected_mismatch_member =
        build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides {
            operation: Some(HashingOperationKind::VerifySliceProof),
            detail_code: Some(402),
        });
    let expected_mismatch_error = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(expected_mismatch_member),
            unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(su_bytes),
                        },
                    ))),
                },
            )],
        }),
    });

    // Act
    let mismatch_err = boxed_port
        .invoke(slice_params, mismatched_payload)
        .expect_err("operation mismatch must be refused before single-use commit");

    // Assert
    assert_eq!(mismatch_err, expected_mismatch_error);
    assert_eq!(
        mismatch_err.downcast_member_source::<HashingSyntheticMemberError>(),
        Some(&expected_mismatch_member)
    );
    let mut recovered = mismatch_err.into_unconsumed_single_use_inputs();
    assert_eq!(recovered.len(), 1);
    let recovered_wrapper = recovered.pop().expect("one single-use wrapper recovered");
    assert_eq!(recovered_wrapper, expected_recovered_wrapper);
    let commit_receipt = recovered_wrapper
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered SingleUseWrapper remains unconsumed and committable");
    assert_eq!(commit_receipt.form_descriptor, su_form);
} // boxed_hashing_port_recovers_unconsumed_single_use_custody_by_move_on_pre_effect_refusal

/// Covers: CR-02, BRANCH-INVOCATION-KIND-ADMITS-IN-PROCESS-FRESH
/// Contract: SharedHashingPort dispatches dynamically on a matching Fresh single-use DigestBytes64 call, borrowing the single-use input to derive the 64-byte digest before committing single-use custody upon output emission.
/// Arrange: BoundaryContractProbePort behind SharedHashingPort, PostQuantumCategory5 DomainSeparated DigestBytes64 HashingPortParams, a Fresh SingleUseMaterial payload carrying b"DISPATCH_SU_16B!", and an independently constructed expected HashingOutput carrying the 64-byte repeated digest literal.
/// Act: invoke SharedHashingPort with the matching Fresh DigestBytes64 payload.
/// Assert: invoke returns Ok(HashingOutput::DigestBytes64) equal to expected_output derived from the borrowed single-use bytes.
#[test]
fn shared_hashing_port_borrows_and_commits_single_use_custody_upon_fresh_output_emission() {
    // Arrange
    let shared_port: SharedHashingPort = Arc::new(BoundaryContractProbePort);
    let domain_tag = build_hashing_domain_tag(HashingDomainTagConstructorParamsOverrides {
        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
        tag_bytes: Some(b"ct.port.dispatch.v1".to_vec()),
    });
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 16,
    };
    let su_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let digest_params = build_hashing_port_params(HashingPortParamsOverrides {
        plan_params: Some(HashingStagePlanParams::DigestBytes64 {
            expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
            domain_tag,
            secret_output_form: None,
        }),
    });
    let valid_payload = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(HashingInvocationEnvelope::Fresh(
            HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::SingleUseMaterial(
                    build_hashing_single_use_input_product(
                        HashingSingleUseInputProductConstructorParamsOverrides {
                            form: Some(HashingSingleUseInputForm {
                                single_use_form: su_form,
                            }),
                            view: Some(HashingSingleUseInputView {
                                single_use_input: build_single_use_wrapper(
                                    SingleUseWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(su_form),
                                        material: Some(SingleUseMaterial::Secret(
                                            build_secret_wrapper(
                                                SecretWrapperConstructorParamsOverrides {
                                                    form_descriptor: Some(secret_form),
                                                    secret_bytes: Some(
                                                        b"DISPATCH_SU_16B!".to_vec(),
                                                    ),
                                                },
                                            ),
                                        )),
                                    },
                                ),
                            }),
                        },
                    ),
                ),
            },
        )),
    });
    let expected_digest_form = HashingBytes64DigestForm {
        security_tier: HashingSecurityTier::PostQuantumCategory5,
        customization_mode: HashingCustomizationMode::DomainSeparated,
    };
    let expected_digest_product = build_hashing_bytes64_digest_product(
        HashingBytes64DigestProductConstructorParamsOverrides {
            form: Some(expected_digest_form),
            view: Some(HashingBytes64DigestView {
                security_tier: HashingSecurityTier::PostQuantumCategory5,
                customization_mode: HashingCustomizationMode::DomainSeparated,
                digest_bytes: *b"DISPATCH_SU_16B!DISPATCH_SU_16B!DISPATCH_SU_16B!DISPATCH_SU_16B!",
            }),
        },
    );
    let expected_output = build_hashing_output(HashingOutputOverrides {
        value: Some(HashingOutput::DigestBytes64 {
            digest: HashingDigestOutput::PublicDigest(expected_digest_product),
        }),
    });

    // Act
    let valid_ok = shared_port
        .invoke(digest_params, valid_payload)
        .expect("matching fresh DigestBytes64 call succeeds");

    // Assert
    assert_eq!(valid_ok, expected_output);
} // shared_hashing_port_borrows_and_commits_single_use_custody_upon_fresh_output_emission
