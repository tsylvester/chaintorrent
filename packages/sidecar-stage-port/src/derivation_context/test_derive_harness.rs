//! Deterministic `TestHashingPort` test fixture and custody/secret-free diagnostics unit tests for [`super::derive_context_material`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use hashing_port::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingByteInputParamsOverrides,
    DecodeHashingBytes64DigestParamsOverrides, DecodeHashingSecretInputParamsOverrides,
    DecodeHashingSingleUseInputParamsOverrides, HashingBytes64DigestFormOverrides,
    HashingBytes64DigestProductConstructorParamsOverrides, HashingBytes64DigestViewOverrides,
    HashingCustomizationMode, HashingDeclarationError, HashingDigestOutput,
    HashingDigestSourceInput, HashingIdentifier, HashingInput, HashingOperationKind, HashingOutput,
    HashingSecretXofOutputFormOverrides, HashingSecretXofOutputProductConstructorParamsOverrides,
    HashingSecretXofOutputViewOverrides, HashingSecurityTier, HashingStagePlanParams,
    HashingXofOutputEnvelope, HashingXofOutputFormOverrides,
    HashingXofOutputProductConstructorParamsOverrides, HashingXofOutputTarget,
    HashingXofOutputViewOverrides, arb_malformed_hashing_bytes64_digest_product,
    build_decode_hashing_byte_input_params, build_decode_hashing_bytes64_digest_params,
    build_decode_hashing_secret_input_params, build_decode_hashing_single_use_input_params,
    build_hashing_bytes64_digest_form, build_hashing_bytes64_digest_product,
    build_hashing_bytes64_digest_view, build_hashing_secret_xof_output_form,
    build_hashing_secret_xof_output_product, build_hashing_secret_xof_output_view,
    build_hashing_xof_output_form, build_hashing_xof_output_product, build_hashing_xof_output_view,
};
use hashing_port::error::{
    HashingDisposition, HashingErrorConstructorParamsOverrides, HashingErrorOrigin,
    HashingRecoverableDisposition, HashingSyntheticMemberError,
    HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};
use hashing_port::port::{
    HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, HashingPortReturn,
    IHashingPort,
};

use super::{
    DerivationContextError, DerivationHashingSource, DeriveContextMaterialDeps,
    DeriveContextMaterialDepsOverrides, DeriveContextMaterialError,
    DeriveContextMaterialErrorOverrides, DeriveContextMaterialFailureReason,
    DeriveContextMaterialFn, DeriveContextMaterialParamsOverrides, DeriveContextMaterialPayload,
    DeriveContextMaterialPayloadOverrides, DeriveContextMaterialSuccessReturn,
    build_derive_context_material_deps, build_derive_context_material_error,
    build_derive_context_material_params, build_derive_context_material_payload,
    mock_derive_context_material,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

#[derive(Clone, Copy)]
pub(super) enum TestHashingMode {
    Normal,
    MemberFailure,
    MalformedDigestFrame,
}

pub(super) struct TestHashingPort {
    pub(super) security_tier: HashingSecurityTier,
    pub(super) mode: TestHashingMode,
}

impl IHashingPort for TestHashingPort {
    fn invoke(&self, params: HashingPortParams, payload: HashingPortPayload) -> HashingPortReturn {
        if let TestHashingMode::MemberFailure = self.mode {
            let unconsumed = payload.into_unconsumed_single_use_wrappers();
            return Err(build_hashing_error(
                HashingErrorConstructorParamsOverrides {
                    origin: Some(HashingErrorOrigin::PreEffectMember {
                        disposition: HashingRecoverableDisposition::ValueRefusal,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(build_hashing_synthetic_member_error(
                            HashingSyntheticMemberErrorOverrides {
                                operation: Some(params.operation_kind()),
                                detail_code: Some(503),
                            },
                        )),
                        unconsumed_single_use_inputs: unconsumed,
                    }),
                },
            ));
        }
        let HashingInvocationEnvelope::Fresh(input) = payload.envelope else {
            return Err(build_hashing_error(
                HashingErrorConstructorParamsOverrides {
                    origin: Some(HashingErrorOrigin::PreEffectMember {
                        disposition: HashingRecoverableDisposition::ValueRefusal,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(build_hashing_synthetic_member_error(
                            HashingSyntheticMemberErrorOverrides::default(),
                        )),
                        unconsumed_single_use_inputs: Vec::new(),
                    }),
                },
            ));
        };
        if let TestHashingMode::MalformedDigestFrame = self.mode {
            let form = build_hashing_bytes64_digest_form(HashingBytes64DigestFormOverrides {
                security_tier: Some(self.security_tier),
                customization_mode: Some(HashingCustomizationMode::DomainSeparated),
            });
            let strategy = arb_malformed_hashing_bytes64_digest_product(form);
            let mut runner = proptest::test_runner::TestRunner::deterministic();
            for _ in 0_u16..512_u16 {
                let tree = proptest::strategy::Strategy::new_tree(&strategy, &mut runner)
                    .expect("malformed digest strategy tree");
                let candidate = proptest::strategy::ValueTree::current(&tree);
                if candidate.decode_receipt(build_decode_hashing_bytes64_digest_params(
                    DecodeHashingBytes64DigestParamsOverrides {
                        accepted_form: Some(form),
                    },
                )) == Err(HashingDeclarationError::EmptyCanonicalEncoding)
                {
                    return Ok(HashingOutput::DigestBytes64 {
                        digest: HashingDigestOutput::PublicDigest(candidate),
                    });
                }
            }
            panic!(
                "arb_malformed_hashing_bytes64_digest_product failed to emit EmptyCanonicalEncoding sample"
            );
        }
        match (params.plan_params, input) {
            (
                HashingStagePlanParams::DigestBytes64 {
                    secret_output_form: None,
                    ..
                },
                HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::PublicBytes(byte_product),
                },
            ) => {
                let decoded = byte_product
                    .decode_receipt(build_decode_hashing_byte_input_params(
                        DecodeHashingByteInputParamsOverrides {
                            accepted_form: Some(byte_product.form()),
                        },
                    ))
                    .expect("valid public transcript byte product");
                let mut digest_bytes = [0_u8; BYTES64_DIGEST_BYTE_LENGTH];
                digest_bytes[0] = decoded.view.payload_bytes[0];
                digest_bytes[1] = u8::try_from(decoded.view.payload_bytes.len()).unwrap_or(0xFF);
                let form = build_hashing_bytes64_digest_form(HashingBytes64DigestFormOverrides {
                    security_tier: Some(self.security_tier),
                    customization_mode: Some(HashingCustomizationMode::DomainSeparated),
                });
                let product = build_hashing_bytes64_digest_product(
                    HashingBytes64DigestProductConstructorParamsOverrides {
                        form: Some(form),
                        view: Some(build_hashing_bytes64_digest_view(
                            HashingBytes64DigestViewOverrides {
                                security_tier: Some(self.security_tier),
                                customization_mode: Some(HashingCustomizationMode::DomainSeparated),
                                digest_bytes: Some(digest_bytes),
                            },
                        )),
                    },
                );
                Ok(HashingOutput::DigestBytes64 {
                    digest: HashingDigestOutput::PublicDigest(product),
                })
            }
            (
                HashingStagePlanParams::DigestBytes64 {
                    secret_output_form: Some(output_secret_form),
                    ..
                },
                HashingInput::DigestBytes64 {
                    public_prefix: Some(prefix),
                    source,
                },
            ) => {
                let prefix_view = prefix
                    .decode_receipt(build_decode_hashing_byte_input_params(
                        DecodeHashingByteInputParamsOverrides {
                            accepted_form: Some(prefix.form()),
                        },
                    ))
                    .expect("valid transcript prefix")
                    .view;
                let seed_first = match source {
                    HashingDigestSourceInput::SecretMaterial(sec_prod) => sec_prod
                        .decode_receipt(build_decode_hashing_secret_input_params(
                            DecodeHashingSecretInputParamsOverrides {
                                accepted_form: Some(sec_prod.form()),
                            },
                        ))
                        .expect("valid secret input")
                        .view
                        .secret_bytes
                        .expose_secret_bytes()[0],
                    HashingDigestSourceInput::SingleUseMaterial(su_prod) => {
                        let b = su_prod
                            .decode_receipt(build_decode_hashing_single_use_input_params(
                                DecodeHashingSingleUseInputParamsOverrides {
                                    accepted_form: Some(su_prod.form()),
                                },
                            ))
                            .expect("valid single-use input")
                            .view
                            .single_use_input
                            .expose_secret_bytes()[0];
                        let _ = su_prod
                            .commit_for_output_emission()
                            .expect("single-use commit succeeds");
                        b
                    }
                    HashingDigestSourceInput::PublicBytes(_) => 0_u8,
                };
                let mut raw = vec![seed_first ^ prefix_view.payload_bytes[0]; 64];
                raw[1] = prefix_view.payload_bytes[2];
                let out_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(output_secret_form),
                    secret_bytes: Some(raw),
                });
                let form =
                    build_hashing_secret_xof_output_form(HashingSecretXofOutputFormOverrides {
                        security_tier: Some(self.security_tier),
                        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
                        output_secret_form: Some(output_secret_form),
                    });
                let product = build_hashing_secret_xof_output_product(
                    HashingSecretXofOutputProductConstructorParamsOverrides {
                        form: Some(form),
                        view: Some(build_hashing_secret_xof_output_view(
                            HashingSecretXofOutputViewOverrides {
                                security_tier: Some(self.security_tier),
                                customization_mode: Some(HashingCustomizationMode::DomainSeparated),
                                output_secret: Some(out_secret),
                            },
                        )),
                    },
                );
                Ok(HashingOutput::DigestBytes64 {
                    digest: HashingDigestOutput::SecretDigest(product),
                })
            }
            (
                HashingStagePlanParams::ExpandXof {
                    output_target: HashingXofOutputTarget::PublicBytes { output_byte_length },
                    ..
                },
                HashingInput::ExpandXof {
                    public_prefix: None,
                    source: HashingDigestSourceInput::PublicBytes(byte_product),
                },
            ) => {
                let decoded = byte_product
                    .decode_receipt(build_decode_hashing_byte_input_params(
                        DecodeHashingByteInputParamsOverrides {
                            accepted_form: Some(byte_product.form()),
                        },
                    ))
                    .expect("valid public xof transcript");
                let out_len = usize::try_from(output_byte_length).expect("u32 fits in usize");
                let form = build_hashing_xof_output_form(HashingXofOutputFormOverrides {
                    security_tier: Some(self.security_tier),
                    customization_mode: Some(HashingCustomizationMode::DomainSeparated),
                    output_byte_length: Some(output_byte_length),
                });
                let product = build_hashing_xof_output_product(
                    HashingXofOutputProductConstructorParamsOverrides {
                        form: Some(form),
                        view: Some(build_hashing_xof_output_view(
                            HashingXofOutputViewOverrides {
                                security_tier: Some(self.security_tier),
                                customization_mode: Some(HashingCustomizationMode::DomainSeparated),
                                output_bytes: Some(vec![decoded.view.payload_bytes[2]; out_len]),
                            },
                        )),
                    },
                );
                Ok(HashingOutput::ExpandXof {
                    xof_output: HashingXofOutputEnvelope::PublicStream(product),
                })
            }
            (
                HashingStagePlanParams::ExpandXof {
                    output_target: HashingXofOutputTarget::SecretMaterial { output_secret_form },
                    ..
                },
                HashingInput::ExpandXof {
                    public_prefix: Some(prefix),
                    source,
                },
            ) => {
                let prefix_view = prefix
                    .decode_receipt(build_decode_hashing_byte_input_params(
                        DecodeHashingByteInputParamsOverrides {
                            accepted_form: Some(prefix.form()),
                        },
                    ))
                    .expect("valid prefix")
                    .view;
                let seed_first = match source {
                    HashingDigestSourceInput::SecretMaterial(sec_prod) => sec_prod
                        .decode_receipt(build_decode_hashing_secret_input_params(
                            DecodeHashingSecretInputParamsOverrides {
                                accepted_form: Some(sec_prod.form()),
                            },
                        ))
                        .expect("valid secret")
                        .view
                        .secret_bytes
                        .expose_secret_bytes()[0],
                    HashingDigestSourceInput::SingleUseMaterial(su_prod) => {
                        let b = su_prod
                            .decode_receipt(build_decode_hashing_single_use_input_params(
                                DecodeHashingSingleUseInputParamsOverrides {
                                    accepted_form: Some(su_prod.form()),
                                },
                            ))
                            .expect("valid single-use")
                            .view
                            .single_use_input
                            .expose_secret_bytes()[0];
                        let _ = su_prod
                            .commit_for_output_emission()
                            .expect("single-use commit");
                        b
                    }
                    HashingDigestSourceInput::PublicBytes(_) => 0_u8,
                };
                let out_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(output_secret_form),
                    secret_bytes: Some(vec![
                        seed_first ^ prefix_view.payload_bytes[2];
                        output_secret_form.declared_byte_length()
                    ]),
                });
                let form =
                    build_hashing_secret_xof_output_form(HashingSecretXofOutputFormOverrides {
                        security_tier: Some(self.security_tier),
                        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
                        output_secret_form: Some(output_secret_form),
                    });
                let product = build_hashing_secret_xof_output_product(
                    HashingSecretXofOutputProductConstructorParamsOverrides {
                        form: Some(form),
                        view: Some(build_hashing_secret_xof_output_view(
                            HashingSecretXofOutputViewOverrides {
                                security_tier: Some(self.security_tier),
                                customization_mode: Some(HashingCustomizationMode::DomainSeparated),
                                output_secret: Some(out_secret),
                            },
                        )),
                    },
                );
                Ok(HashingOutput::ExpandXof {
                    xof_output: HashingXofOutputEnvelope::SecretStream(product),
                })
            }
            (
                HashingStagePlanParams::CommitMerkle { .. }
                | HashingStagePlanParams::ExtractVerifiedSlice { .. }
                | HashingStagePlanParams::VerifySliceProof { .. }
                | HashingStagePlanParams::AnswerCustodyChallenge { .. }
                | HashingStagePlanParams::AuditCustodyResponse
                | HashingStagePlanParams::DigestBytes64 { .. }
                | HashingStagePlanParams::ExpandXof { .. },
                HashingInput::CommitMerkle { .. }
                | HashingInput::ExtractVerifiedSlice { .. }
                | HashingInput::VerifySliceProof { .. }
                | HashingInput::AnswerCustodyChallenge { .. }
                | HashingInput::AuditCustodyResponse { .. }
                | HashingInput::DigestBytes64 { .. }
                | HashingInput::ExpandXof { .. },
            ) => panic!("unexpected plan/input combination in TestHashingPort"),
        }
    }
}

/// Covers: CR-05, FF-04, BRANCH-REQUEST-AND-SOURCE-CUSTODY-PROJECTIONS, BRANCH-DERIVE-ERROR-NEW-INSPECTION-AND-RECOVERY
/// Contract: request/source/payload projections, DeriveContextMaterialError inspection/recovery, Error::source downcasting, and secret-free Debug/Display hold across all variants.
/// Arrange: confidential SecretWrapper and SingleUseWrapper fixtures carrying ASCII markers, HashingCall member-source error, and DeriveContextMaterialSuccessReturn flavors.
/// Act: evaluate projections, Error::source downcasting, unconsumed single-use extraction, and Debug/Display formatting across all owned move-only types.
/// Assert: thread-safety bounds hold, projections and single-use recovery match exact wrappers, opaque member errors downcast intact, and zero secret markers leak in Debug or Display.
#[test]
fn request_source_payload_success_and_error_surfaces_preserve_custody_and_secret_free_diagnostics()
{
    // Arrange
    assert_send_sync_static::<DerivationContextError>();
    assert_send_sync_static::<DeriveContextMaterialDeps>();
    assert_send_sync_static::<DerivationHashingSource>();
    assert_send_sync_static::<DeriveContextMaterialPayload>();
    assert_send_sync_static::<DeriveContextMaterialSuccessReturn>();
    assert_send_sync_static::<DeriveContextMaterialFailureReason>();
    assert_send_sync_static::<DeriveContextMaterialError>();

    let secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 16,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(b"TOP_SECRET_SEED!".to_vec()),
    });
    let su_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let expected_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(b"SINGLE_USE_SEED!".to_vec()),
            },
        ))),
    });
    let expected_err_recovered =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(b"SINGLE_USE_SEED!".to_vec()),
                },
            ))),
        });
    let member_err = build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides {
        operation: Some(HashingOperationKind::ExpandXof),
        detail_code: Some(77),
    });
    let hashing_err = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(member_err),
            unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(b"SINGLE_USE_SEED!".to_vec()),
                        },
                    ))),
                },
            )],
        }),
    });

    // Act
    let transcript_recovered =
        DerivationHashingSource::TranscriptOnly.into_unconsumed_single_use_wrappers();
    let secret_source = DerivationHashingSource::ConfidentialSeed(secret.clone());
    let secret_source_diag = format!("{secret_source:?} | {secret_source}");
    let secret_recovered = secret_source.into_unconsumed_single_use_wrappers();

    let su_payload = build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides {
        source: Some(DerivationHashingSource::SingleUseInput(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(b"SINGLE_USE_SEED!".to_vec()),
                    },
                ))),
            }),
        )),
        ..DeriveContextMaterialPayloadOverrides::default()
    });
    let su_payload_diag = format!("{su_payload:?} | {su_payload}");
    let payload_recovered = su_payload.into_unconsumed_single_use_wrappers();

    let confidential_return = DeriveContextMaterialSuccessReturn::ConfidentialMaterial(secret);
    let public_digest_return =
        DeriveContextMaterialSuccessReturn::PublicDigest([0xAB_u8; BYTES64_DIGEST_BYTE_LENGTH]);
    let public_stream_return = DeriveContextMaterialSuccessReturn::PublicStream(vec![0xCD_u8; 8]);
    let return_diag = format!(
        "{confidential_return:?} | {confidential_return} | {public_digest_return:?} | {public_digest_return} | {public_stream_return:?} | {public_stream_return}"
    );

    let derive_hashing_err =
        build_derive_context_material_error(DeriveContextMaterialErrorOverrides {
            reason: Some(DeriveContextMaterialFailureReason::HashingCall(hashing_err)),
            unconsumed_single_use_inputs: Some(Vec::new()),
        });
    let err_diag = format!("{derive_hashing_err:?} | {derive_hashing_err}");
    let disposition = derive_hashing_err.hashing_disposition();
    let refusal_detail = derive_hashing_err.hashing_refusal_detail().cloned();
    let borrowed_su_len = derive_hashing_err.unconsumed_single_use_inputs().len();
    let downcast_member = derive_hashing_err
        .source()
        .and_then(Error::source)
        .and_then(|src| src.downcast_ref::<HashingSyntheticMemberError>())
        .cloned();
    let err_recovered = derive_hashing_err.into_unconsumed_single_use_inputs();

    let mock_fn: DeriveContextMaterialFn = mock_derive_context_material;
    let mock_outcome = mock_fn(
        &build_derive_context_material_deps(DeriveContextMaterialDepsOverrides::default()),
        build_derive_context_material_params(DeriveContextMaterialParamsOverrides::default()),
        build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides::default()),
    );

    // Assert
    assert!(transcript_recovered.is_empty());
    assert!(secret_recovered.is_empty());
    assert_eq!(payload_recovered, vec![expected_su]);
    assert_eq!(disposition, Some(HashingDisposition::ValueRefusal));
    assert_eq!(refusal_detail, None);
    assert_eq!(borrowed_su_len, 1);
    assert_eq!(downcast_member, Some(member_err));
    assert_eq!(err_recovered, vec![expected_err_recovered]);
    assert!(mock_outcome.is_ok());
    for diag in [
        &secret_source_diag,
        &su_payload_diag,
        &return_diag,
        &err_diag,
    ] {
        assert!(!diag.contains("TOP_SECRET_SEED"));
        assert!(!diag.contains("SINGLE_USE_SEED"));
    }
} // request_source_payload_success_and_error_surfaces_preserve_custody_and_secret_free_diagnostics
