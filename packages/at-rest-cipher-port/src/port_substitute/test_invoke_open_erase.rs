//! Unit tests covering [`super::InMemoryAtRestCipherPort`] `Open` tamper/erasure refusals and `Erase` validation/idempotent isolation.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestAssociatedDataContext, AtRestCipherIdentifier,
    AtRestCipherOperation, AtRestCiphertextConstructorParams, AtRestCiphertextProduct,
    AtRestCiphertextReceiptParams, AtRestContextConstructorParams,
    AtRestContextConstructorParamsOverrides, AtRestContextFormDescriptor,
    AtRestContextReceiptParams, AtRestContextView, AtRestCustodySubject,
    AtRestEraseInputSlotsOverrides, AtRestErasureReason, AtRestErasureReceiptReceiptParams,
    AtRestInputSlotForms, AtRestOpenInputSlotsOverrides, AtRestRecoverableInput,
    AtRestSealInputSlotsOverrides, build_at_rest_associated_data_context,
    build_at_rest_erase_input_slots, build_at_rest_open_input_slots,
    build_at_rest_seal_input_slots,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestPreEffectDisposition,
};
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput,
    AtRestCipherPayloadOverrides, AtRestCipherPortParamsOverrides, AtRestEraseInputOverrides,
    AtRestOpenInputOverrides, AtRestSealInputOverrides, IAtRestCipherPort,
    build_at_rest_cipher_payload, build_at_rest_cipher_port_params, build_at_rest_erase_input,
    build_at_rest_open_input, build_at_rest_seal_input,
};

use super::interface::AtRestSubstituteMemberError;
use super::mock::build_in_memory_at_rest_cipher_port;
use super::test::poll_ready;

/// Covers: CR-07@v3, BRANCH-INVOKE-OPEN-AUTH-ERASURE-OR-DECODE-REFUSAL@v3
/// Contract: Open refuses AAD mismatch, tampered tag/ciphertext, wrong pairwise session key, untracked custody ID, and erased ciphertext with ValueRefusal carrying the exact AtRestSubstituteMemberError and recovering pairwise_session_key.
/// Arrange: an Operational substitute sealing a PairwiseReaderSync entry, plus mutated tag, mutated context, wrong pairwise key, untracked custody ID, and erased entry.
/// Act: invoke Open across all five tamper/erasure conditions.
/// Assert: each returns whole expected ValueRefusal with AssociatedDataMismatch, UntrackedOrTamperedCiphertext, or CiphertextAlreadyErased and recovers pairwise_session_key intact.
#[test]
fn open_refuses_aad_mismatch_tag_tamper_wrong_key_and_erased_ciphertext() {
    // Arrange
    let port = build_in_memory_at_rest_cipher_port(Default::default());
    let pw_ctx_form = AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm;
    let valid_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(pw_ctx_form),
            view: None,
        });
    let good_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0x88_u8; AT_REST_AES_256_KEY_BYTES]),
    });
    let wrong_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0x99_u8; AT_REST_AES_256_KEY_BYTES]),
    });
    let pw_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        context_form: Some(pw_ctx_form),
        ..Default::default()
    });
    let seal_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Seal(pw_slots)),
    });
    let seal_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                context: Some(valid_ctx.clone()),
                pairwise_session_key: Some(Some(good_key.clone())),
                ..Default::default()
            })),
        )),
        ..Default::default()
    });
    let AtRestCipherOutput::SealedCiphertext(sealed) =
        poll_ready(port.invoke(seal_params, seal_payload)).expect("seal succeeds")
    else {
        panic!("expected SealedCiphertext");
    };
    let ct_form = sealed.ciphertext.form_descriptor();
    let base_ct_view = sealed
        .ciphertext
        .decode_receipt(AtRestCiphertextReceiptParams {
            accepted_form: ct_form,
        })
        .expect("ciphertext decodes");
    let mut tag_view = base_ct_view.clone();
    if let Some(last) = tag_view.ciphertext_and_tag.last_mut() {
        *last ^= 0xFF;
    }
    let tampered_ct = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
        form_descriptor: ct_form,
        view: tag_view,
    })
    .expect("tampered ciphertext constructs");

    let mut untracked_view = base_ct_view;
    untracked_view.ciphertext_custody_id[0] ^= 0xFF;
    let untracked_ct = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
        form_descriptor: ct_form,
        view: untracked_view,
    })
    .expect("untracked ciphertext constructs");

    let mut alt_ctx_view = valid_ctx
        .decode_receipt(AtRestContextReceiptParams {
            accepted_form: pw_ctx_form,
        })
        .expect("context decodes");
    if let AtRestContextView::PairwiseReaderSync(ref mut view) = alt_ctx_view {
        view.pairing_transcript_digest[0] ^= 0xFF;
    }
    let alt_ctx = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: pw_ctx_form,
        view: alt_ctx_view,
    })
    .expect("alt context constructs");

    let open_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Open(build_at_rest_open_input_slots(
            AtRestOpenInputSlotsOverrides {
                ciphertext_form: Some(ct_form),
                context_form: Some(pw_ctx_form),
                pairwise_session_key_form: Some(Some(good_key.form_descriptor())),
            },
        ))),
    });

    // Act & Assert
    let expected_aad_member = AtRestSubstituteMemberError::AssociatedDataMismatch {
        operation: AtRestCipherOperation::Open,
    };
    let expected_tamper_member = AtRestSubstituteMemberError::UntrackedOrTamperedCiphertext {
        operation: AtRestCipherOperation::Open,
    };
    let pre_erase_cases = [
        (
            "aad_mismatch",
            build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
                envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                    AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                        ciphertext: Some(sealed.ciphertext.clone()),
                        context: Some(alt_ctx),
                        pairwise_session_key: Some(Some(good_key.clone())),
                    })),
                )),
                ..Default::default()
            }),
            expected_aad_member,
            good_key.clone(),
        ),
        (
            "tampered_tag",
            build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
                envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                    AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                        ciphertext: Some(tampered_ct),
                        context: Some(valid_ctx.clone()),
                        pairwise_session_key: Some(Some(good_key.clone())),
                    })),
                )),
                ..Default::default()
            }),
            expected_tamper_member.clone(),
            good_key.clone(),
        ),
        (
            "wrong_key",
            build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
                envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                    AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                        ciphertext: Some(sealed.ciphertext.clone()),
                        context: Some(valid_ctx.clone()),
                        pairwise_session_key: Some(Some(wrong_key.clone())),
                    })),
                )),
                ..Default::default()
            }),
            expected_tamper_member.clone(),
            wrong_key,
        ),
        (
            "untracked_custody_id",
            build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
                envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                    AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                        ciphertext: Some(untracked_ct),
                        context: Some(valid_ctx.clone()),
                        pairwise_session_key: Some(Some(good_key.clone())),
                    })),
                )),
                ..Default::default()
            }),
            expected_tamper_member,
            good_key.clone(),
        ),
    ];
    for (case_name, payload, expected_member, expected_key) in pre_erase_cases {
        let err = poll_ready(port.invoke(open_params.clone(), payload)).expect_err(case_name);
        assert_eq!(
            err,
            AtRestCipherError::new(AtRestCipherErrorNewParams {
                operation: AtRestCipherOperation::Open,
                failure: AtRestCipherTypedFailure::PreEffectMember {
                    disposition: AtRestPreEffectDisposition::ValueRefusal,
                    member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                    source: Box::new(expected_member.clone()),
                    recoverable_input: Some(AtRestRecoverableInput::PairwiseSessionKey(
                        expected_key.clone(),
                    )),
                },
            }),
            "{case_name}"
        );
        assert_eq!(
            err.downcast_member_source::<AtRestSubstituteMemberError>(),
            Some(&expected_member),
            "{case_name}"
        );
        assert_eq!(
            err.into_unconsumed_input(),
            Some(AtRestRecoverableInput::PairwiseSessionKey(expected_key)),
            "{case_name}"
        );
    }

    let erase_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Erase(
            build_at_rest_erase_input_slots(AtRestEraseInputSlotsOverrides {
                ciphertext_form: Some(ct_form),
                context_form: Some(pw_ctx_form),
                erasure_reason: Some(AtRestErasureReason::DeviceRevoked),
            }),
        )),
    });
    let _ = poll_ready(port.invoke(
        erase_params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Erase(build_at_rest_erase_input(AtRestEraseInputOverrides {
                    ciphertext: Some(sealed.ciphertext.clone()),
                    context: Some(valid_ctx.clone()),
                    erasure_reason: Some(AtRestErasureReason::DeviceRevoked),
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect("erase succeeds");

    let erased_err = poll_ready(port.invoke(
        open_params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                    ciphertext: Some(sealed.ciphertext),
                    context: Some(valid_ctx),
                    pairwise_session_key: Some(Some(good_key.clone())),
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("erased ciphertext refused");
    let expected_erased_member = AtRestSubstituteMemberError::CiphertextAlreadyErased {
        erasure_reason: AtRestErasureReason::DeviceRevoked,
    };
    assert_eq!(
        erased_err,
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Open,
            failure: AtRestCipherTypedFailure::PreEffectMember {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                source: Box::new(expected_erased_member.clone()),
                recoverable_input: Some(AtRestRecoverableInput::PairwiseSessionKey(
                    good_key.clone(),
                )),
            },
        })
    );
    assert_eq!(
        erased_err.downcast_member_source::<AtRestSubstituteMemberError>(),
        Some(&expected_erased_member)
    );
    assert_eq!(
        erased_err.into_unconsumed_input(),
        Some(AtRestRecoverableInput::PairwiseSessionKey(good_key))
    );
} // open_refuses_aad_mismatch_tag_tamper_wrong_key_and_erased_ciphertext

/// Covers: CR-07@v3, BRANCH-INVOKE-ERASE-VALIDATION-OR-AUTH-REFUSAL@v3, BRANCH-INVOKE-ERASE-IDEMPOTENT-SUCCESS@v3
/// Contract: Erase refuses untracked ciphertexts and AAD mismatches without mutating active records, and idempotently zeroizes/retires target HolderKeyring entries without disturbing sibling entries sharing the same wrapping_key_slot_id.
/// Arrange: an Operational substitute holding two HolderKeyringRootEvm entries sealed under the same context, plus an untracked ciphertext and an altered context.
/// Act: invoke Erase on the untracked ciphertext and altered context, then invoke Erase twice on entry 1 and Open on sibling entry 2.
/// Assert: invalid Erase calls fail closed with ValueRefusal (UntrackedOrTamperedCiphertext and AssociatedDataMismatch), both valid Erase calls emit key_material_zeroized == true receipts, and sibling entry 2 opens cleanly.
#[test]
fn erase_refuses_unauthenticated_requests_and_idempotently_isolates_keyring_siblings() {
    // Arrange
    let port = build_in_memory_at_rest_cipher_port(Default::default());
    let ctx_form = AtRestContextFormDescriptor::HolderKeyringRootEvm;
    let shared_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides::default());
    let subject_1 = AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            }),
            secret_bytes: Some(vec![0xA1_u8; AT_REST_AES_256_KEY_BYTES]),
        },
    ));
    let subject_2 = AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            }),
            secret_bytes: Some(vec![0xA2_u8; AT_REST_AES_256_KEY_BYTES]),
        },
    ));
    let seal_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        plaintext_form: Some(subject_1.form_descriptor()),
        context_form: Some(ctx_form),
        pairwise_session_key_form: Some(None),
    });
    let seal_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Seal(seal_slots)),
    });
    let AtRestCipherOutput::SealedCiphertext(sealed1) = poll_ready(port.invoke(
        seal_params.clone(),
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                    subject: Some(subject_1),
                    context: Some(shared_ctx.clone()),
                    pairwise_session_key: Some(None),
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect("seal 1 succeeds") else {
        panic!("expected SealedCiphertext");
    };
    let AtRestCipherOutput::SealedCiphertext(sealed2) = poll_ready(port.invoke(
        seal_params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                    subject: Some(subject_2),
                    context: Some(shared_ctx.clone()),
                    pairwise_session_key: Some(None),
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect("seal 2 succeeds") else {
        panic!("expected SealedCiphertext");
    };

    let ct_form = sealed1.ciphertext.form_descriptor();
    let erase_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Erase(
            build_at_rest_erase_input_slots(AtRestEraseInputSlotsOverrides {
                ciphertext_form: Some(ct_form),
                context_form: Some(ctx_form),
                erasure_reason: Some(AtRestErasureReason::UpgradeRetired),
            }),
        )),
    });

    let mut alt_ctx_view = shared_ctx
        .decode_receipt(AtRestContextReceiptParams {
            accepted_form: ctx_form,
        })
        .expect("context decodes");
    if let AtRestContextView::HolderKeyring(ref mut v) = alt_ctx_view {
        v.keyring_blob_version = v.keyring_blob_version.saturating_add(1);
    }
    let alt_ctx = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: ctx_form,
        view: alt_ctx_view,
    })
    .expect("alt context valid");

    let mut untracked_view = sealed1
        .ciphertext
        .decode_receipt(AtRestCiphertextReceiptParams {
            accepted_form: ct_form,
        })
        .expect("ct decodes");
    untracked_view.ciphertext_custody_id[0] ^= 0xFF;
    let untracked_ct = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
        form_descriptor: ct_form,
        view: untracked_view,
    })
    .expect("untracked ct valid");

    // Act
    let aad_err = poll_ready(port.invoke(
        erase_params.clone(),
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Erase(build_at_rest_erase_input(AtRestEraseInputOverrides {
                    ciphertext: Some(sealed1.ciphertext.clone()),
                    context: Some(alt_ctx),
                    erasure_reason: Some(AtRestErasureReason::UpgradeRetired),
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("AAD mismatch on Erase refused");

    let untracked_err = poll_ready(port.invoke(
        erase_params.clone(),
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Erase(build_at_rest_erase_input(AtRestEraseInputOverrides {
                    ciphertext: Some(untracked_ct),
                    context: Some(shared_ctx.clone()),
                    erasure_reason: Some(AtRestErasureReason::UpgradeRetired),
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("untracked ciphertext on Erase refused");

    let AtRestCipherOutput::ErasureConfirmed(first_erase) = poll_ready(port.invoke(
        erase_params.clone(),
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Erase(build_at_rest_erase_input(AtRestEraseInputOverrides {
                    ciphertext: Some(sealed1.ciphertext.clone()),
                    context: Some(shared_ctx.clone()),
                    erasure_reason: Some(AtRestErasureReason::UpgradeRetired),
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect("first erase succeeds") else {
        panic!("expected ErasureConfirmed");
    };

    let AtRestCipherOutput::ErasureConfirmed(second_erase) = poll_ready(port.invoke(
        erase_params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Erase(build_at_rest_erase_input(AtRestEraseInputOverrides {
                    ciphertext: Some(sealed1.ciphertext),
                    context: Some(shared_ctx.clone()),
                    erasure_reason: Some(AtRestErasureReason::UpgradeRetired),
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect("idempotent second erase succeeds") else {
        panic!("expected ErasureConfirmed");
    };

    let AtRestCipherOutput::OpenedPlaintext(sibling_opened) = poll_ready(port.invoke(
        build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
            plan_params: None,
            expected_input_slots: Some(AtRestInputSlotForms::Open(build_at_rest_open_input_slots(
                AtRestOpenInputSlotsOverrides {
                    ciphertext_form: Some(sealed2.ciphertext.form_descriptor()),
                    context_form: Some(ctx_form),
                    pairwise_session_key_form: Some(None),
                },
            ))),
        }),
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                    ciphertext: Some(sealed2.ciphertext),
                    context: Some(shared_ctx),
                    pairwise_session_key: Some(None),
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect("sibling open succeeds") else {
        panic!("expected OpenedPlaintext");
    };

    // Assert
    let expected_aad_member = AtRestSubstituteMemberError::AssociatedDataMismatch {
        operation: AtRestCipherOperation::Erase,
    };
    assert_eq!(
        aad_err,
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Erase,
            failure: AtRestCipherTypedFailure::PreEffectMember {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                source: Box::new(expected_aad_member.clone()),
                recoverable_input: None,
            },
        })
    );
    assert_eq!(
        aad_err.downcast_member_source::<AtRestSubstituteMemberError>(),
        Some(&expected_aad_member)
    );
    assert!(aad_err.into_unconsumed_input().is_none());

    let expected_untracked_member = AtRestSubstituteMemberError::UntrackedOrTamperedCiphertext {
        operation: AtRestCipherOperation::Erase,
    };
    assert_eq!(
        untracked_err,
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Erase,
            failure: AtRestCipherTypedFailure::PreEffectMember {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                source: Box::new(expected_untracked_member.clone()),
                recoverable_input: None,
            },
        })
    );
    assert_eq!(
        untracked_err.downcast_member_source::<AtRestSubstituteMemberError>(),
        Some(&expected_untracked_member)
    );
    assert!(untracked_err.into_unconsumed_input().is_none());

    for erased in [first_erase, second_erase] {
        let receipt_form = erased.erasure_receipt.form_descriptor();
        let view = erased
            .erasure_receipt
            .decode_receipt(AtRestErasureReceiptReceiptParams {
                accepted_form: receipt_form,
            })
            .expect("erasure receipt decodes");
        assert!(view.key_material_zeroized);
        assert_eq!(view.erasure_reason, AtRestErasureReason::UpgradeRetired);
    }
    assert_eq!(
        sibling_opened.subject,
        AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                }),
                secret_bytes: Some(vec![0xA2_u8; AT_REST_AES_256_KEY_BYTES]),
            },
        ))
    );
} // erase_refuses_unauthenticated_requests_and_idempotently_isolates_keyring_siblings
