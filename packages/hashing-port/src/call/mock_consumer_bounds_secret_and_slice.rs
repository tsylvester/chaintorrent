//! Confidential secret-input, secret-`XOF` output, `BYTES64_DIGEST_BYTE_LENGTH`, and `max_verified_slice_bytes`
//! exact-bound acceptance and just-outside-bound refusal helpers for [`super::mock_consumer_bounds`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::merkle_commitment::MAX_VERIFIED_SLICE_BYTES;

use crate::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingByteInputForm, HashingByteInputProduct,
    HashingByteInputProductConstructorParams, HashingByteInputView, HashingCrossSlotRelation,
    HashingDigestSourceInput, HashingDomainTag, HashingInput, HashingOperationKind,
    HashingSecretInputForm, HashingSecretInputProduct, HashingSecretInputProductConstructorParams,
    HashingSecretInputView, HashingSliceRangeForm, HashingSliceRangeProduct,
    HashingSliceRangeProductConstructorParams, HashingSliceRangeView, HashingStagePlanParams,
    HashingXofOutputTarget, MAX_HASHING_SECRET_INPUT_BYTES, MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
    arb_malformed_hashing_secret_input_product, arb_malformed_hashing_slice_range_product,
};
use crate::port::{HashingInvocationEnvelope, HashingPortPayload};

use super::call_hashing;
use super::interface::{HashingCallDeps, HashingCallParams};
use super::mock_consumer_runner::{
    assert_call_accepted, assert_port_value_refusal, checked_consumer_tally,
};
use super::mock_contract_impls::enumerate_accepted_merkle_profiles;
use super::mock_contract_interface::{
    HashingConsumerContractCheck, HashingConsumerContractDeps, HashingConsumerContractError,
};

pub(super) fn verify_confidential_and_slice_bounds(
    call_deps: &HashingCallDeps,
    deps: &HashingConsumerContractDeps,
    domain_tag: &HashingDomainTag,
) -> Result<usize, HashingConsumerContractError> {
    let decl = &deps.declaration;
    let check = HashingConsumerContractCheck::DeclaredBoundaryAcceptanceAndRefusal;
    let key = build_stage_idempotency_key(Default::default());
    let tier = decl.security_tier();
    let mut runner = TestRunner::deterministic();
    let mut total = 0_usize;

    if decl
        .cross_slot_relations()
        .contains(&HashingCrossSlotRelation::ConfidentialSourceRequiresSecretOutput)
    {
        let max_sec = decl
            .max_secret_input_bytes()
            .min(MAX_HASHING_SECRET_INPUT_BYTES);
        let max_sec_xof = decl
            .max_secret_xof_output_bytes()
            .min(MAX_HASHING_SECRET_XOF_OUTPUT_BYTES);
        let valid_sec_out = SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 1,
        };
        for ok_sec_len in [1_usize, max_sec] {
            let sf = SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: ok_sec_len,
            };
            let sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(sf),
                secret_bytes: Some(vec![0x61_u8; ok_sec_len]),
            });
            let sp =
                HashingSecretInputProduct::try_new(HashingSecretInputProductConstructorParams {
                    form: HashingSecretInputForm { secret_form: sf },
                    view: HashingSecretInputView { secret_bytes: sw },
                })
                .expect("valid exact-bound secret input");
            checked_consumer_tally(
                &mut total,
                assert_call_accepted(
                    call_deps,
                    deps,
                    check,
                    HashingStagePlanParams::ExpandXof {
                        expected_security_tier: tier,
                        domain_tag: domain_tag.clone(),
                        output_target: HashingXofOutputTarget::SecretMaterial {
                            output_secret_form: valid_sec_out,
                        },
                    },
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                            public_prefix: None,
                            source: HashingDigestSourceInput::SecretMaterial(sp),
                        }),
                    },
                    "secret_input_exact_bound",
                )?,
                HashingOperationKind::ExpandXof,
            )?;
        }
        for bad_sec_len in [0_usize, max_sec + 1] {
            let bad_sf = SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: bad_sec_len,
            };
            let bad_sp = if (1..=MAX_HASHING_SECRET_INPUT_BYTES).contains(&bad_sec_len) {
                let sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(bad_sf),
                    secret_bytes: Some(vec![0x62_u8; bad_sec_len]),
                });
                HashingSecretInputProduct::try_new(HashingSecretInputProductConstructorParams {
                    form: HashingSecretInputForm {
                        secret_form: bad_sf,
                    },
                    view: HashingSecretInputView { secret_bytes: sw },
                })
                .expect("valid product above member secret input bound")
            } else {
                arb_malformed_hashing_secret_input_product(HashingSecretInputForm {
                    secret_form: bad_sf,
                })
                .new_tree(&mut runner)
                .expect("out-of-bounds secret input form product")
                .current()
            };
            checked_consumer_tally(
                &mut total,
                assert_port_value_refusal(
                    deps,
                    check,
                    HashingStagePlanParams::ExpandXof {
                        expected_security_tier: tier,
                        domain_tag: domain_tag.clone(),
                        output_target: HashingXofOutputTarget::SecretMaterial {
                            output_secret_form: valid_sec_out,
                        },
                    },
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                            public_prefix: None,
                            source: HashingDigestSourceInput::SecretMaterial(bad_sp),
                        }),
                    },
                    None,
                    "secret_input_outside_bound",
                )?,
                HashingOperationKind::ExpandXof,
            )?;
        }

        let make_1b_sec_src = || {
            let sf = SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 1,
            };
            let sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(sf),
                secret_bytes: Some(vec![0x63_u8]),
            });
            HashingSecretInputProduct::try_new(HashingSecretInputProductConstructorParams {
                form: HashingSecretInputForm { secret_form: sf },
                view: HashingSecretInputView { secret_bytes: sw },
            })
            .expect("valid 1B secret source")
        };
        for ok_out_len in [1_usize, max_sec_xof] {
            checked_consumer_tally(
                &mut total,
                assert_call_accepted(
                    call_deps,
                    deps,
                    check,
                    HashingStagePlanParams::ExpandXof {
                        expected_security_tier: tier,
                        domain_tag: domain_tag.clone(),
                        output_target: HashingXofOutputTarget::SecretMaterial {
                            output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: ok_out_len,
                            },
                        },
                    },
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                            public_prefix: None,
                            source: HashingDigestSourceInput::SecretMaterial(make_1b_sec_src()),
                        }),
                    },
                    "secret_xof_output_exact_bound",
                )?,
                HashingOperationKind::ExpandXof,
            )?;
        }
        for bad_out_len in [0_usize, max_sec_xof + 1] {
            checked_consumer_tally(
                &mut total,
                assert_port_value_refusal(
                    deps,
                    check,
                    HashingStagePlanParams::ExpandXof {
                        expected_security_tier: tier,
                        domain_tag: domain_tag.clone(),
                        output_target: HashingXofOutputTarget::SecretMaterial {
                            output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: bad_out_len,
                            },
                        },
                    },
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                            public_prefix: None,
                            source: HashingDigestSourceInput::SecretMaterial(make_1b_sec_src()),
                        }),
                    },
                    None,
                    "secret_xof_output_outside_bound",
                )?,
                HashingOperationKind::ExpandXof,
            )?;
        }

        if max_sec_xof >= BYTES64_DIGEST_BYTE_LENGTH {
            checked_consumer_tally(
                &mut total,
                assert_call_accepted(
                    call_deps,
                    deps,
                    check,
                    HashingStagePlanParams::DigestBytes64 {
                        expected_security_tier: tier,
                        domain_tag: domain_tag.clone(),
                        secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: BYTES64_DIGEST_BYTE_LENGTH,
                        }),
                    },
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                            public_prefix: None,
                            source: HashingDigestSourceInput::SecretMaterial(make_1b_sec_src()),
                        }),
                    },
                    "secret_digest_exact_64_bound",
                )?,
                HashingOperationKind::DigestBytes64,
            )?;
        }
        for bad_digest_len in [
            BYTES64_DIGEST_BYTE_LENGTH - 1,
            BYTES64_DIGEST_BYTE_LENGTH + 1,
        ] {
            checked_consumer_tally(
                &mut total,
                assert_port_value_refusal(
                    deps,
                    check,
                    HashingStagePlanParams::DigestBytes64 {
                        expected_security_tier: tier,
                        domain_tag: domain_tag.clone(),
                        secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: bad_digest_len,
                        }),
                    },
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                            public_prefix: None,
                            source: HashingDigestSourceInput::SecretMaterial(make_1b_sec_src()),
                        }),
                    },
                    None,
                    "secret_digest_outside_64_bound",
                )?,
                HashingOperationKind::DigestBytes64,
            )?;
        }
    }

    if let Some(stream_prof) = enumerate_accepted_merkle_profiles(decl)
        .into_iter()
        .find(|p| p.supports_streaming)
    {
        let max_slice = decl
            .max_verified_slice_bytes()
            .min(MAX_VERIFIED_SLICE_BYTES);
        let max_slice_u32 = u32::try_from(max_slice).expect("max_verified_slice_bytes fits u32");
        let empty_obj =
            HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
                form: HashingByteInputForm {
                    input_role: stream_prof.byte_input_role,
                    max_payload_bytes: 0,
                },
                view: HashingByteInputView {
                    input_role: stream_prof.byte_input_role,
                    payload_bytes: Vec::new(),
                },
            })
            .expect("0-byte object input");
        let sec_opt = if stream_prof.needs_verification_secret {
            Some(
                protocol_products::merkle_commitment::build_merkle_verification_secret_product(
                    protocol_products::merkle_commitment::MerkleVerificationSecretProductConstructorParamsOverrides {
                        form: Some(protocol_products::merkle_commitment::MerkleVerificationSecretForm {
                            scheme_id: decl.commitment_scheme_id(),
                            codec_kind: stream_prof.codec_kind,
                        }),
                        view: None,
                    },
                ),
            )
        } else {
            None
        };
        let commit_out = call_hashing(
            call_deps,
            HashingCallParams {
                identifier: decl.identifier(),
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: stream_prof.target_root_form,
                    emit_outboard: true,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: empty_obj.clone(),
                    verification_secret: sec_opt.clone(),
                }),
            },
        )
        .map_err(|e| HashingConsumerContractError {
            failed_check: check,
            operation: HashingOperationKind::CommitMerkle,
            detail: format!("0-byte CommitMerkle setup failed: {e}"),
        })?;
        let crate::declaration::HashingOutput::CommitMerkle {
            root,
            outboard: Some(outboard),
        } = commit_out
        else {
            return Err(HashingConsumerContractError {
                failed_check: check,
                operation: HashingOperationKind::CommitMerkle,
                detail: String::from("expected outboard on streaming profile"),
            });
        };

        for ok_slice_max in [0_u32, max_slice_u32] {
            let range_prod =
                HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
                    form: HashingSliceRangeForm {
                        max_slice_bytes: ok_slice_max,
                    },
                    view: HashingSliceRangeView {
                        slice_start: 0,
                        slice_byte_length: 0,
                    },
                })
                .expect("valid exact-bound slice range");
            let extract_out = call_hashing(
                call_deps,
                HashingCallParams {
                    identifier: decl.identifier(),
                    plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                        max_slice_bytes: ok_slice_max,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(
                        HashingInput::ExtractVerifiedSlice {
                            object_bytes: empty_obj.clone(),
                            outboard: outboard.clone(),
                            slice_range: range_prod,
                            verification_secret: sec_opt.clone(),
                        },
                    ),
                },
            )
            .map_err(|e| HashingConsumerContractError {
                failed_check: check,
                operation: HashingOperationKind::ExtractVerifiedSlice,
                detail: format!("exact-bound ExtractVerifiedSlice failed: {e}"),
            })?;
            checked_consumer_tally(&mut total, 1, HashingOperationKind::ExtractVerifiedSlice)?;
            let crate::declaration::HashingOutput::ExtractVerifiedSlice { verified_slice } =
                extract_out
            else {
                return Err(HashingConsumerContractError {
                    failed_check: check,
                    operation: HashingOperationKind::ExtractVerifiedSlice,
                    detail: String::from("unexpected output arm"),
                });
            };
            checked_consumer_tally(
                &mut total,
                assert_call_accepted(
                    call_deps,
                    deps,
                    check,
                    HashingStagePlanParams::VerifySliceProof {
                        max_slice_bytes: ok_slice_max,
                    },
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(
                            HashingInput::VerifySliceProof {
                                expected_root: root.clone(),
                                candidate_slice: verified_slice.clone(),
                                verification_secret: sec_opt.clone(),
                            },
                        ),
                    },
                    "verify_slice_exact_bound",
                )?,
                HashingOperationKind::VerifySliceProof,
            )?;

            if ok_slice_max == max_slice_u32 {
                checked_consumer_tally(
                    &mut total,
                    assert_port_value_refusal(
                        deps,
                        check,
                        HashingStagePlanParams::VerifySliceProof {
                            max_slice_bytes: max_slice_u32.saturating_add(1),
                        },
                        HashingPortPayload {
                            idempotency_key: key,
                            envelope: HashingInvocationEnvelope::Fresh(
                                HashingInput::VerifySliceProof {
                                    expected_root: root.clone(),
                                    candidate_slice: verified_slice,
                                    verification_secret: sec_opt.clone(),
                                },
                            ),
                        },
                        None,
                        "verify_slice_stage_over_bound",
                    )?,
                    HashingOperationKind::VerifySliceProof,
                )?;
            }
        }

        let over_range = if max_slice < MAX_VERIFIED_SLICE_BYTES {
            HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
                form: HashingSliceRangeForm {
                    max_slice_bytes: max_slice_u32 + 1,
                },
                view: HashingSliceRangeView {
                    slice_start: 0,
                    slice_byte_length: 0,
                },
            })
            .expect("valid slice range above member slice bound")
        } else {
            arb_malformed_hashing_slice_range_product(HashingSliceRangeForm {
                max_slice_bytes: max_slice_u32.saturating_add(1),
            })
            .new_tree(&mut runner)
            .expect("over-ceiling slice range form")
            .current()
        };
        checked_consumer_tally(
            &mut total,
            assert_port_value_refusal(
                deps,
                check,
                HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: max_slice_u32,
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(
                        HashingInput::ExtractVerifiedSlice {
                            object_bytes: empty_obj,
                            outboard,
                            slice_range: over_range,
                            verification_secret: sec_opt,
                        },
                    ),
                },
                None,
                "extract_slice_range_over_bound",
            )?,
            HashingOperationKind::ExtractVerifiedSlice,
        )?;
    }
    Ok(total)
}
