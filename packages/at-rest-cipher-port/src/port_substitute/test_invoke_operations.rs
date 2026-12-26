//! Unit tests covering [`super::InMemoryAtRestCipherPort`] `Seal`, `Open`, and `Erase` operation branches and ledger transitions.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclarationError, AtRestCipherIdentifier,
    AtRestCipherOperation, AtRestCiphertextReceiptParams, AtRestContextConstructorParamsOverrides,
    AtRestContextFormDescriptor, AtRestCorruptedContextOverrides, AtRestCustodySubject,
    AtRestCustodySubjectOverrides, AtRestErasureReason, AtRestInputSlotForms,
    AtRestOpenInputSlotsOverrides, AtRestRecoverableInput, AtRestSealInputSlotsOverrides,
    build_at_rest_associated_data_context, build_at_rest_custody_subject,
    build_at_rest_open_input_slots, build_at_rest_seal_input_slots,
    build_corrupted_at_rest_associated_data_context,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition,
};
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput,
    AtRestCipherPayloadOverrides, AtRestCipherPortParamsOverrides, AtRestOpenInputOverrides,
    AtRestSealInputOverrides, IAtRestCipherPort, build_at_rest_cipher_payload,
    build_at_rest_cipher_port_params, build_at_rest_open_input, build_at_rest_seal_input,
};

use super::interface::{
    AtRestSubstituteCiphertextLifecycle, AtRestSubstituteKeySlotState, AtRestSubstituteMemberError,
};
use super::mock::{
    AtRestSubstituteLedgerQueryParamsOverrides, AtRestSubstituteLedgerQueryPayloadOverrides,
    InMemoryAtRestCipherPortConstructorParamsOverrides,
    build_at_rest_substitute_ledger_query_params, build_at_rest_substitute_ledger_query_payload,
    build_in_memory_at_rest_cipher_port,
};
use super::test::poll_ready;

/// Covers: CR-07@v3, BRANCH-INVOKE-SEAL-VALUE-REFUSAL@v3
/// Contract: Seal validates context decoding and pairwise session key non-consumingly before committing, refusing corrupted contexts or all-zero session keys with ValueRefusal and intact wrapper recovery.
/// Arrange: an Operational substitute, a Seal request carrying a corrupted context frame, and a PairwiseReaderSync Seal request carrying an all-zero 32-byte session key.
/// Act: invoke port.invoke on both invalid Seal requests.
/// Assert: both return ValueRefusal carrying AtRestSubstituteMemberError::Declaration(_) with intact subject and session-key recovery and zero ledger mutations.
#[test]
fn seal_refuses_corrupted_context_and_zero_session_key_with_intact_recovery() {
    // Arrange
    let port = build_in_memory_at_rest_cipher_port(Default::default());
    let lease_ctx_form = AtRestContextFormDescriptor::InFlightLeaseEvm;
    let lease_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        context_form: Some(lease_ctx_form),
        ..Default::default()
    });
    let corrupted_ctx =
        build_corrupted_at_rest_associated_data_context(AtRestCorruptedContextOverrides {
            form_descriptor: Some(lease_ctx_form),
            corrupted_encoding: None,
        });
    let corrupt_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Seal(lease_slots)),
    });
    let corrupt_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                context: Some(corrupted_ctx),
                ..Default::default()
            })),
        )),
        ..Default::default()
    });

    let pw_ctx_form = AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm;
    let pw_ctx = build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
        form_descriptor: Some(pw_ctx_form),
        view: None,
    });
    let pw_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        context_form: Some(pw_ctx_form),
        ..Default::default()
    });
    let zero_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0_u8; AT_REST_AES_256_KEY_BYTES]),
    });
    let zero_key_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Seal(pw_slots)),
    });
    let zero_key_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                context: Some(pw_ctx),
                pairwise_session_key: Some(Some(zero_key.clone())),
                ..Default::default()
            })),
        )),
        ..Default::default()
    });

    // Act
    let corrupt_err = poll_ready(port.invoke(corrupt_params, corrupt_payload))
        .expect_err("corrupted context refused");
    let zero_key_err = poll_ready(port.invoke(zero_key_params, zero_key_payload))
        .expect_err("zero session key refused");
    let snapshot = port
        .inspect_custody_ledger(
            build_at_rest_substitute_ledger_query_params(
                AtRestSubstituteLedgerQueryParamsOverrides,
            ),
            build_at_rest_substitute_ledger_query_payload(
                AtRestSubstituteLedgerQueryPayloadOverrides,
            ),
        )
        .expect("snapshot succeeds");

    // Assert
    let expected_corrupt_member = AtRestSubstituteMemberError::Declaration(
        AtRestCipherDeclarationError::UnsupportedEncodingVersion { wire_code: 0_u8 },
    );
    let expected_corrupt_err = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation: AtRestCipherOperation::Seal,
        failure: AtRestCipherTypedFailure::PreEffectMember {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            source: Box::new(expected_corrupt_member.clone()),
            recoverable_input: Some(AtRestRecoverableInput::CustodySubject(
                build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
                    subject: None,
                    plaintext_form: Some(lease_slots.plaintext_form),
                }),
            )),
        },
    });
    assert_eq!(corrupt_err, expected_corrupt_err);
    assert_eq!(
        corrupt_err.downcast_member_source::<AtRestSubstituteMemberError>(),
        Some(&expected_corrupt_member)
    );
    assert_eq!(
        corrupt_err.into_unconsumed_input(),
        Some(AtRestRecoverableInput::CustodySubject(
            build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
                subject: None,
                plaintext_form: Some(lease_slots.plaintext_form),
            }),
        ))
    );

    let expected_zero_member = AtRestSubstituteMemberError::Declaration(
        AtRestCipherDeclarationError::ZeroPairwiseSessionKeyBytes,
    );
    let expected_zero_err = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation: AtRestCipherOperation::Seal,
        failure: AtRestCipherTypedFailure::PreEffectMember {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            source: Box::new(expected_zero_member.clone()),
            recoverable_input: Some(AtRestRecoverableInput::SubjectWithPairwise {
                subject: build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
                    subject: None,
                    plaintext_form: Some(pw_slots.plaintext_form),
                }),
                pairwise_session_key: zero_key.clone(),
            }),
        },
    });
    assert_eq!(zero_key_err, expected_zero_err);
    assert_eq!(
        zero_key_err.downcast_member_source::<AtRestSubstituteMemberError>(),
        Some(&expected_zero_member)
    );
    assert_eq!(
        zero_key_err.into_unconsumed_input(),
        Some(AtRestRecoverableInput::SubjectWithPairwise {
            subject: build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
                subject: None,
                plaintext_form: Some(pw_slots.plaintext_form),
            }),
            pairwise_session_key: zero_key,
        })
    );
    assert_eq!(snapshot.sealed_nonce_counter, 0);
} // seal_refuses_corrupted_context_and_zero_session_key_with_intact_recovery

/// Covers: CR-07@v3, BRANCH-INVOKE-SEAL-CAPACITY-OR-NONCE-EXHAUSTED@v3
/// Contract: Seal refuses before committing single-use inputs when tracked capacity is exhausted or checked nonce advance overflows u64::MAX, returning PreEffectFailure with intact recovery.
/// Arrange: a capacity-1 substitute after one successful seal, and a second substitute whose sealed_nonce_counter is positioned at u64::MAX.
/// Act: invoke Seal on both substitutes with move-only single-use subjects.
/// Assert: capacity-full returns TrackedCapacityExhausted { max_tracked_ciphertexts: 1 }, overflow returns NonceSequenceOverflow, both carry PreEffectFailure, and both preserve unconsumed single-use subjects intact.
#[test]
fn seal_refuses_exhausted_capacity_and_nonce_overflow_with_recovery() {
    // Arrange
    let cap_port =
        build_in_memory_at_rest_cipher_port(InMemoryAtRestCipherPortConstructorParamsOverrides {
            max_tracked_ciphertexts: Some(1),
            ..Default::default()
        });
    let first_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides::default());
    let first_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides::default());
    let _ = poll_ready(cap_port.invoke(first_params, first_payload)).expect("first seal fills cap");

    let lease_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
            view: None,
        });
    let lease_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
        ..Default::default()
    });
    let lease_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Seal(lease_slots)),
    });
    let cap_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                context: Some(lease_ctx.clone()),
                ..Default::default()
            })),
        )),
        ..Default::default()
    });

    let overflow_port = build_in_memory_at_rest_cipher_port(Default::default());
    overflow_port.set_sealed_nonce_counter_for_test(u64::MAX);
    let ov_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                context: Some(lease_ctx),
                ..Default::default()
            })),
        )),
        ..Default::default()
    });

    // Act
    let cap_err = poll_ready(cap_port.invoke(lease_params.clone(), cap_payload))
        .expect_err("second seal exceeds capacity 1");
    let ov_err = poll_ready(overflow_port.invoke(lease_params, ov_payload))
        .expect_err("u64::MAX nonce counter overflows");

    // Assert
    let expected_cap_err = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation: AtRestCipherOperation::Seal,
        failure: AtRestCipherTypedFailure::PreEffectMember {
            disposition: AtRestPreEffectDisposition::PreEffectFailure,
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            source: Box::new(AtRestSubstituteMemberError::TrackedCapacityExhausted {
                max_tracked_ciphertexts: 1,
            }),
            recoverable_input: Some(AtRestRecoverableInput::CustodySubject(
                build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
                    subject: None,
                    plaintext_form: Some(lease_slots.plaintext_form),
                }),
            )),
        },
    });
    assert_eq!(cap_err, expected_cap_err);
    assert_eq!(
        cap_err.downcast_member_source::<AtRestSubstituteMemberError>(),
        Some(&AtRestSubstituteMemberError::TrackedCapacityExhausted {
            max_tracked_ciphertexts: 1,
        })
    );
    assert_eq!(
        cap_err.into_unconsumed_input(),
        Some(AtRestRecoverableInput::CustodySubject(
            build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
                subject: None,
                plaintext_form: Some(lease_slots.plaintext_form),
            }),
        ))
    );

    let expected_ov_err = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation: AtRestCipherOperation::Seal,
        failure: AtRestCipherTypedFailure::PreEffectMember {
            disposition: AtRestPreEffectDisposition::PreEffectFailure,
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            source: Box::new(AtRestSubstituteMemberError::NonceSequenceOverflow),
            recoverable_input: Some(AtRestRecoverableInput::CustodySubject(
                build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
                    subject: None,
                    plaintext_form: Some(lease_slots.plaintext_form),
                }),
            )),
        },
    });
    assert_eq!(ov_err, expected_ov_err);
    assert_eq!(
        ov_err.downcast_member_source::<AtRestSubstituteMemberError>(),
        Some(&AtRestSubstituteMemberError::NonceSequenceOverflow)
    );
    assert_eq!(
        ov_err.into_unconsumed_input(),
        Some(AtRestRecoverableInput::CustodySubject(
            build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
                subject: None,
                plaintext_form: Some(lease_slots.plaintext_form),
            }),
        ))
    );
} // seal_refuses_exhausted_capacity_and_nonce_overflow_with_recovery

/// Covers: CR-07@v3, BRANCH-INVOKE-SEAL-SUCCESS@v3, BRANCH-INVOKE-OPEN-SUCCESS@v3, BRANCH-INVOKE-OPEN-ALREADY-CLAIMED-SINGLE-USE@v3
/// Contract: Seal encrypts single-use and multi-use subjects with distinct nonces/key slots and deterministic completed_at_unix_millis; Open reconstructs matching plaintext in constant time, permits repeated multi-use Open, and transitions single-use entries to ClaimedAndScrubbed refusing a second Open with AlreadyClaimedSingleUseOutput.
/// Arrange: an Operational substitute sealing a single-use InFlightLease subject and a PairwiseReaderSync multi-use subject.
/// Act: open the single-use ciphertext twice, open the pairwise multi-use ciphertext twice, and inspect the custody ledger snapshot.
/// Assert: single-use Seal emits DurableStoreCustody receipt, first Open reconstructs identical bytes and retires slot/entry as ClaimedAndScrubbed, second Open fails with ValueRefusal AlreadyClaimedSingleUseOutput; pairwise Seal emits None receipt and both Opens reconstruct identical bytes while retaining LiveMultiEntry and PairwiseCallerBound.
#[test]
fn seal_and_open_enforce_single_use_claim_once_and_pairwise_multi_use_lifecycle() {
    // Arrange
    let port = build_in_memory_at_rest_cipher_port(Default::default());
    let su_seal_ts = 1_700_000_000_011_u64;
    let pw_seal_ts = 1_700_000_000_021_u64;
    let su_open_ts = 1_700_000_000_031_u64;
    let lease_ctx_form = AtRestContextFormDescriptor::InFlightLeaseEvm;
    let lease_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(lease_ctx_form),
            view: None,
        });
    let su_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        context_form: Some(lease_ctx_form),
        ..Default::default()
    });
    let expected_su_subject = build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
        subject: None,
        plaintext_form: Some(su_slots.plaintext_form),
    });
    let su_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Seal(su_slots)),
    });
    let su_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        call_started_at_unix_millis: Some(su_seal_ts),
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                context: Some(lease_ctx.clone()),
                ..Default::default()
            })),
        )),
        ..Default::default()
    });

    let pw_ctx_form = AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm;
    let pw_ctx = build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
        form_descriptor: Some(pw_ctx_form),
        view: None,
    });
    let pw_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0x77_u8; AT_REST_AES_256_KEY_BYTES]),
    });
    let pw_subject = AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            }),
            secret_bytes: Some(vec![0x66_u8; AT_REST_AES_256_KEY_BYTES]),
        },
    ));
    let pw_pt_form = pw_subject.form_descriptor();
    let pw_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        plaintext_form: Some(pw_pt_form),
        context_form: Some(pw_ctx_form),
        pairwise_session_key_form: Some(Some(pw_key.form_descriptor())),
    });
    let pw_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Seal(pw_slots)),
    });
    let pw_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        call_started_at_unix_millis: Some(pw_seal_ts),
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                subject: Some(pw_subject),
                context: Some(pw_ctx.clone()),
                pairwise_session_key: Some(Some(pw_key.clone())),
            })),
        )),
        ..Default::default()
    });

    // Act
    let AtRestCipherOutput::SealedCiphertext(su_sealed) =
        poll_ready(port.invoke(su_params, su_payload)).expect("single-use seal succeeds")
    else {
        panic!("expected SealedCiphertext");
    };
    let AtRestCipherOutput::SealedCiphertext(pw_sealed) =
        poll_ready(port.invoke(pw_params, pw_payload)).expect("pairwise seal succeeds")
    else {
        panic!("expected SealedCiphertext");
    };

    let su_ct_form = su_sealed.ciphertext.form_descriptor();
    let su_ct_view = su_sealed
        .ciphertext
        .decode_receipt(AtRestCiphertextReceiptParams {
            accepted_form: su_ct_form,
        })
        .expect("single-use ciphertext decodes");
    let su_open_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Open(build_at_rest_open_input_slots(
            AtRestOpenInputSlotsOverrides {
                ciphertext_form: Some(su_ct_form),
                context_form: Some(lease_ctx_form),
                pairwise_session_key_form: Some(None),
            },
        ))),
    });
    let AtRestCipherOutput::OpenedPlaintext(su_opened) = poll_ready(port.invoke(
        su_open_params.clone(),
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            call_started_at_unix_millis: Some(su_open_ts),
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                    ciphertext: Some(su_sealed.ciphertext.clone()),
                    context: Some(lease_ctx.clone()),
                    pairwise_session_key: Some(None),
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect("first single-use open succeeds") else {
        panic!("expected OpenedPlaintext");
    };
    let second_su_err = poll_ready(port.invoke(
        su_open_params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                    ciphertext: Some(su_sealed.ciphertext),
                    context: Some(lease_ctx),
                    pairwise_session_key: Some(None),
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("second single-use open refused");

    let pw_ct_form = pw_sealed.ciphertext.form_descriptor();
    let pw_ct_view = pw_sealed
        .ciphertext
        .decode_receipt(AtRestCiphertextReceiptParams {
            accepted_form: pw_ct_form,
        })
        .expect("pairwise ciphertext decodes");
    let pw_open_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Open(build_at_rest_open_input_slots(
            AtRestOpenInputSlotsOverrides {
                ciphertext_form: Some(pw_ct_form),
                context_form: Some(pw_ctx_form),
                pairwise_session_key_form: Some(Some(pw_key.form_descriptor())),
            },
        ))),
    });
    let mut pw_opens = Vec::new();
    for _ in 0..2_u8 {
        let AtRestCipherOutput::OpenedPlaintext(opened) = poll_ready(port.invoke(
            pw_open_params.clone(),
            build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
                envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                    AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                        ciphertext: Some(pw_sealed.ciphertext.clone()),
                        context: Some(pw_ctx.clone()),
                        pairwise_session_key: Some(Some(pw_key.clone())),
                    })),
                )),
                ..Default::default()
            }),
        ))
        .expect("pairwise open succeeds") else {
            panic!("expected OpenedPlaintext");
        };
        pw_opens.push(opened);
    }
    let snapshot = port
        .inspect_custody_ledger(
            build_at_rest_substitute_ledger_query_params(
                AtRestSubstituteLedgerQueryParamsOverrides,
            ),
            build_at_rest_substitute_ledger_query_payload(
                AtRestSubstituteLedgerQueryPayloadOverrides,
            ),
        )
        .expect("snapshot succeeds");

    // Assert
    assert_eq!(su_sealed.completed_at_unix_millis, su_seal_ts);
    assert_eq!(
        su_sealed.single_use_commit_receipt.map(|r| r.commit_mode),
        Some(SingleUseCommitMode::DurableStoreCustody)
    );
    assert_eq!(su_opened.completed_at_unix_millis, su_open_ts);
    assert_eq!(su_opened.subject, expected_su_subject);

    let expected_second_su_err = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation: AtRestCipherOperation::Open,
        failure: AtRestCipherTypedFailure::PreEffectRefusal {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            detail: AtRestLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
            recoverable_input: None,
        },
    });
    assert_eq!(second_su_err, expected_second_su_err);
    assert!(second_su_err.into_unconsumed_input().is_none());

    assert_eq!(pw_sealed.completed_at_unix_millis, pw_seal_ts);
    assert!(pw_sealed.single_use_commit_receipt.is_none());
    for opened in pw_opens {
        assert_eq!(
            opened.subject,
            AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
                        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                    }),
                    secret_bytes: Some(vec![0x66_u8; AT_REST_AES_256_KEY_BYTES]),
                },
            ))
        );
    }
    assert_eq!(
        snapshot.ciphertexts.get(&su_ct_view.ciphertext_custody_id),
        Some(&AtRestSubstituteCiphertextLifecycle::ClaimedAndScrubbed)
    );
    assert_eq!(
        snapshot.key_slots.get(&su_ct_view.key_slot_id),
        Some(&AtRestSubstituteKeySlotState::ZeroizedAndRetired {
            erasure_reason: AtRestErasureReason::Claimed,
        })
    );
    assert_eq!(
        snapshot.ciphertexts.get(&pw_ct_view.ciphertext_custody_id),
        Some(&AtRestSubstituteCiphertextLifecycle::LiveMultiEntry)
    );
    assert_eq!(
        snapshot.key_slots.get(&pw_ct_view.key_slot_id),
        Some(&AtRestSubstituteKeySlotState::PairwiseCallerBound)
    );
} // seal_and_open_enforce_single_use_claim_once_and_pairwise_multi_use_lifecycle
