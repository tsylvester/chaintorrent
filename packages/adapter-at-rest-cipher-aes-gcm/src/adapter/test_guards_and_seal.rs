//! Unit tests for pre-decode invocation guards, `Seal` input validation refusals, and managed key-slot capacity exhaustion (`CR-07`, `IW-05`).

use std::collections::BTreeSet;

use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestAssociatedDataContext, AtRestCipherDeclarationError,
    AtRestCipherOperation, AtRestCipherPlanParams, AtRestCipherSuiteIdentifier,
    AtRestContextFormDescriptor, AtRestContextReceiptParams, AtRestCorruptedContextOverrides,
    AtRestCustodyPurpose, AtRestInputSlotForms, AtRestKeyBindingMode,
    AtRestPlaintextFormDescriptor, AtRestRecoverableInput, AtRestSealInputSlots, DeviceCustodyRole,
    build_corrupted_at_rest_associated_data_context,
};
use at_rest_cipher_port::error::{
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition, AtRestReceiptSlot,
};
use at_rest_cipher_port::port::{
    AtRestCipherInvocationEnvelope, AtRestCipherPayload, AtRestCipherPortParams, IAtRestCipherPort,
};
use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;

use crate::declaration::Aes256GcmAtRestDeclarationError;
use crate::error::Aes256GcmAtRestErrorCause;

use super::test_fixtures::{
    TEST_START_UNIX_MILLIS, assert_stripped_member_error, assert_stripped_refusal_error,
    in_flight_seal_params, make_full_scope_declaration, make_in_flight_lease_context,
    make_pairwise_reader_context, make_pairwise_session_key, make_root_keyring_context,
    make_seal_payload, make_secret_subject, make_single_use_subject, pairwise_seal_params,
    root_keyring_seal_params, run_current_thread_async,
};
use super::{
    Aes256GcmAtRestCipherAdapterConstructorParamsOverrides,
    build_aes_256_gcm_at_rest_cipher_adapter,
};

/// Covers: CR-07@v3, BRANCH-INVOKE-ZERO-START-TIMESTAMP-REFUSAL@v2
/// Contract: invoke refuses call_started_at_unix_millis == 0 ahead of mutex/inner-port access with ValueRefusal, ReceiptFormRefusal(ClockTimestamp), and intact by-move single-use recovery.
/// Arrange: valid adapter, InFlightLease single-use subject, and payload with call_started_at_unix_millis == 0.
/// Act: invoke Seal and split the returned AtRestCipherError.
/// Assert: outer error equals ValueRefusal ReceiptFormRefusal(ClockTimestamp) and split_unconsumed_input recovers the intact SingleUseBuffer subject.
#[test]
fn invoke_refuses_zero_start_timestamp_and_recovers_single_use_subject() {
    // Arrange
    let adapter = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default(),
    );
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let subject = make_single_use_subject(secret_form, vec![0x3C_u8; AT_REST_AES_256_KEY_BYTES]);
    let plaintext_form = subject.form_descriptor();
    let params = in_flight_seal_params(plaintext_form);
    let payload = make_seal_payload(0, subject, make_in_flight_lease_context(0), None);

    // Act
    let err = run_current_thread_async(adapter.invoke(params, payload))
        .expect_err("zero start timestamp must be refused");

    // Assert
    assert_stripped_refusal_error(
        err,
        AtRestCipherOperation::Seal,
        AtRestLiveRefusalDetail::ReceiptFormRefusal {
            expected_slot: AtRestReceiptSlot::ClockTimestamp,
        },
        Some(AtRestRecoverableInput::CustodySubject(
            make_single_use_subject(secret_form, vec![0x3C_u8; AT_REST_AES_256_KEY_BYTES]),
        )),
    );
} // invoke_refuses_zero_start_timestamp_and_recovers_single_use_subject

/// Covers: CR-07@v3, IW-05@v3, BRANCH-INVOKE-ACCEPTANCE-OR-RECEIPT-SLOT-REFUSAL@v2
/// Contract: invoke enforces accept_at_rest_cipher_forms (refusing MemoryOnly secrets and Reader-forbidden Root material) and checks Fresh envelope slot descriptors in fixed order with intact recovery.
/// Arrange: full-scope adapter with (a) MemoryOnly DecryptedCredential secret, (b) Reader HolderKeyring with HolderSeed subject, and (c) Fresh envelope context descriptor mismatching expected_input_slots.
/// Act: invoke Seal on all three invalid requests.
/// Assert: each returns ValueRefusal with ReceiptFormRefusal on PlaintextSubject (a, b) or AssociatedDataContext (c) and recovers unconsumed custody input intact.
#[test]
fn invoke_refuses_memory_only_reader_confinement_and_envelope_slot_mismatch() {
    // Arrange
    let adapter = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(make_full_scope_declaration(
                8,
                5_000,
                BTreeSet::from([
                    AtRestCipherOperation::Seal,
                    AtRestCipherOperation::Open,
                    AtRestCipherOperation::Erase,
                ]),
            )),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );

    let mem_only_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let mem_only_subject =
        make_secret_subject(mem_only_form, vec![0xA1_u8; AT_REST_AES_256_KEY_BYTES]);
    let mem_only_params = root_keyring_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: mem_only_form,
    });
    let mem_only_payload = make_seal_payload(
        TEST_START_UNIX_MILLIS,
        mem_only_subject,
        make_root_keyring_context(0x11),
        None,
    );

    let seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let reader_seed_subject =
        make_secret_subject(seed_form, vec![0xB2_u8; AT_REST_AES_256_KEY_BYTES]);
    let reader_params = AtRestCipherPortParams {
        plan_params: AtRestCipherPlanParams {
            operation: AtRestCipherOperation::Seal,
            purpose: AtRestCustodyPurpose::HolderKeyring,
            suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
            key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
            device_role: Some(DeviceCustodyRole::Reader),
        },
        expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
            plaintext_form: AtRestPlaintextFormDescriptor::SecretBuffer {
                secret_form: seed_form,
            },
            context_form: AtRestContextFormDescriptor::HolderKeyringReaderEvm,
            pairwise_session_key_form: None,
        }),
    };
    let reader_payload = make_seal_payload(
        TEST_START_UNIX_MILLIS,
        reader_seed_subject,
        make_root_keyring_context(0x12),
        None,
    );

    let valid_seed_subject =
        make_secret_subject(seed_form, vec![0xC3_u8; AT_REST_AES_256_KEY_BYTES]);
    let mismatch_params = root_keyring_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: seed_form,
    });
    let mismatch_payload = make_seal_payload(
        TEST_START_UNIX_MILLIS,
        valid_seed_subject,
        make_in_flight_lease_context(0),
        None,
    );

    // Act
    let err_mem = run_current_thread_async(adapter.invoke(mem_only_params, mem_only_payload))
        .expect_err("MemoryOnly secret must be refused");
    let err_reader = run_current_thread_async(adapter.invoke(reader_params, reader_payload))
        .expect_err("HolderSeed on Reader must be refused");
    let err_slot = run_current_thread_async(adapter.invoke(mismatch_params, mismatch_payload))
        .expect_err("mismatched context slot must be refused");

    // Assert
    assert_stripped_refusal_error(
        err_mem,
        AtRestCipherOperation::Seal,
        AtRestLiveRefusalDetail::ReceiptFormRefusal {
            expected_slot: AtRestReceiptSlot::PlaintextSubject,
        },
        Some(AtRestRecoverableInput::CustodySubject(make_secret_subject(
            mem_only_form,
            vec![0xA1_u8; AT_REST_AES_256_KEY_BYTES],
        ))),
    );
    assert_stripped_refusal_error(
        err_reader,
        AtRestCipherOperation::Seal,
        AtRestLiveRefusalDetail::ReceiptFormRefusal {
            expected_slot: AtRestReceiptSlot::PlaintextSubject,
        },
        Some(AtRestRecoverableInput::CustodySubject(make_secret_subject(
            seed_form,
            vec![0xB2_u8; AT_REST_AES_256_KEY_BYTES],
        ))),
    );
    assert_stripped_refusal_error(
        err_slot,
        AtRestCipherOperation::Seal,
        AtRestLiveRefusalDetail::ReceiptFormRefusal {
            expected_slot: AtRestReceiptSlot::AssociatedDataContext,
        },
        Some(AtRestRecoverableInput::CustodySubject(make_secret_subject(
            seed_form,
            vec![0xC3_u8; AT_REST_AES_256_KEY_BYTES],
        ))),
    );
} // invoke_refuses_memory_only_reader_confinement_and_envelope_slot_mismatch

/// Covers: CR-07@v3, IW-05@v3, BRANCH-INVOKE-HOLDER-OPERATION-REFUSAL@v2
/// Contract: invoke enforces narrowed Aes256GcmAtRestSettings::allowed_operations ahead of payload decoding, wrapping OperationNotAdmittedByHolderScope inside Aes256GcmAtRestError with ValueRefusal and intact recovery.
/// Arrange: Open-only holder-scoped adapter and a valid Seal request carrying a HolderSeed subject.
/// Act: invoke Seal on the Open-only adapter and downcast the opaque member source.
/// Assert: returns ValueRefusal with downcast Aes256GcmAtRestError carrying AdapterDeclaration(OperationNotAdmittedByHolderScope { operation: Seal }) and intact recoverable input.
#[test]
fn invoke_refuses_operation_outside_holder_scope_with_intact_recovery() {
    // Arrange
    let open_only_decl =
        make_full_scope_declaration(4, 5_000, BTreeSet::from([AtRestCipherOperation::Open]));
    let adapter = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(open_only_decl),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );
    let seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let subject = make_secret_subject(seed_form, vec![0x55_u8; AT_REST_AES_256_KEY_BYTES]);
    let params = root_keyring_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: seed_form,
    });
    let payload = make_seal_payload(
        TEST_START_UNIX_MILLIS,
        subject,
        make_root_keyring_context(0x21),
        None,
    );

    // Act
    let err = run_current_thread_async(adapter.invoke(params, payload))
        .expect_err("Seal on Open-only holder scope must be refused");

    // Assert
    let _ = assert_stripped_member_error(
        err,
        AtRestCipherOperation::Seal,
        AtRestPreEffectDisposition::ValueRefusal,
        Aes256GcmAtRestErrorCause::AdapterDeclaration(
            Aes256GcmAtRestDeclarationError::OperationNotAdmittedByHolderScope {
                operation: AtRestCipherOperation::Seal,
            },
        ),
        Some(AtRestRecoverableInput::CustodySubject(make_secret_subject(
            seed_form,
            vec![0x55_u8; AT_REST_AES_256_KEY_BYTES],
        ))),
    );
} // invoke_refuses_operation_outside_holder_scope_with_intact_recovery

/// Covers: CR-07@v3, BRANCH-INVOKE-RESUME-BY-KEY-REFUSAL@v2
/// Contract: invoke refuses ResumeByKey fail-closed with ValueRefusal, ReceiptFormRefusal (PlaintextSubject on Seal), and recoverable_input == None.
/// Arrange: valid adapter, valid Seal params, and AtRestCipherInvocationEnvelope::ResumeByKey.
/// Act: invoke Seal with ResumeByKey.
/// Assert: returns exact ValueRefusal ReceiptFormRefusal(PlaintextSubject) with into_unconsumed_input() == None.
#[test]
fn invoke_refuses_resume_by_key_fail_closed() {
    // Arrange
    let adapter = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default(),
    );
    let seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let params = root_keyring_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: seed_form,
    });
    let payload = AtRestCipherPayload {
        idempotency_key: build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        call_started_at_unix_millis: TEST_START_UNIX_MILLIS,
        envelope: AtRestCipherInvocationEnvelope::ResumeByKey,
    };

    // Act
    let err = run_current_thread_async(adapter.invoke(params, payload))
        .expect_err("ResumeByKey must be refused");

    // Assert
    assert_stripped_refusal_error(
        err,
        AtRestCipherOperation::Seal,
        AtRestLiveRefusalDetail::ReceiptFormRefusal {
            expected_slot: AtRestReceiptSlot::PlaintextSubject,
        },
        None,
    );
} // invoke_refuses_resume_by_key_fail_closed

/// Covers: CR-07@v3, IW-05@v3, BRANCH-INVOKE-SEAL-INPUT-VALIDATION-REFUSAL@v2
/// Contract: Seal refuses malformed associated-data context bytes and all-zero pairwise session keys non-consumingly with ValueRefusal, downcast Aes256GcmAtRestError carrying PortDeclaration, and intact wrapper recovery.
/// Arrange: full-scope adapter with (a) corrupted context bytes under HolderKeyringRootEvm and (b) all-zero 32-byte pairwise session key under PairwiseReaderSync.
/// Act: invoke Seal on both malformed inputs.
/// Assert: both return ValueRefusal with downcast PortDeclaration cause and intact recoverable input.
#[test]
fn seal_refuses_malformed_context_and_zero_pairwise_key_with_recovery() {
    // Arrange
    let adapter = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(make_full_scope_declaration(
                8,
                5_000,
                BTreeSet::from([
                    AtRestCipherOperation::Seal,
                    AtRestCipherOperation::Open,
                    AtRestCipherOperation::Erase,
                ]),
            )),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );

    let seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let bad_ctx: AtRestAssociatedDataContext =
        build_corrupted_at_rest_associated_data_context(AtRestCorruptedContextOverrides {
            form_descriptor: Some(AtRestContextFormDescriptor::HolderKeyringRootEvm),
            corrupted_encoding: Some(vec![0_u8]),
        });
    let bad_ctx_expected_err = bad_ctx
        .decode_receipt(AtRestContextReceiptParams {
            accepted_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        })
        .expect_err("corrupted context fails decode");
    let bad_ctx_params = root_keyring_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: seed_form,
    });
    let bad_ctx_payload = make_seal_payload(
        TEST_START_UNIX_MILLIS,
        make_secret_subject(seed_form, vec![0x1A_u8; AT_REST_AES_256_KEY_BYTES]),
        bad_ctx,
        None,
    );

    let env_form = SecretFormDescriptor::RecipientEnvelopeSecret {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let zero_key_params = pairwise_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: env_form,
    });
    let zero_key_payload = make_seal_payload(
        TEST_START_UNIX_MILLIS,
        make_secret_subject(env_form, vec![0x2B_u8; AT_REST_AES_256_KEY_BYTES]),
        make_pairwise_reader_context(0x74),
        Some(make_pairwise_session_key(0x00)),
    );

    // Act
    let err_ctx = run_current_thread_async(adapter.invoke(bad_ctx_params, bad_ctx_payload))
        .expect_err("corrupted context must fail Seal");
    let err_zero_key = run_current_thread_async(adapter.invoke(zero_key_params, zero_key_payload))
        .expect_err("all-zero pairwise session key must fail Seal");

    // Assert
    let _ = assert_stripped_member_error(
        err_ctx,
        AtRestCipherOperation::Seal,
        AtRestPreEffectDisposition::ValueRefusal,
        Aes256GcmAtRestErrorCause::PortDeclaration(bad_ctx_expected_err),
        Some(AtRestRecoverableInput::CustodySubject(make_secret_subject(
            seed_form,
            vec![0x1A_u8; AT_REST_AES_256_KEY_BYTES],
        ))),
    );
    let _ = assert_stripped_member_error(
        err_zero_key,
        AtRestCipherOperation::Seal,
        AtRestPreEffectDisposition::ValueRefusal,
        Aes256GcmAtRestErrorCause::PortDeclaration(
            AtRestCipherDeclarationError::ZeroPairwiseSessionKeyBytes,
        ),
        Some(AtRestRecoverableInput::SubjectWithPairwise {
            subject: make_secret_subject(env_form, vec![0x2B_u8; AT_REST_AES_256_KEY_BYTES]),
            pairwise_session_key: make_pairwise_session_key(0x00),
        }),
    );
} // seal_refuses_malformed_context_and_zero_pairwise_key_with_recovery

/// Covers: CR-07@v3, BRANCH-INVOKE-SEAL-CAPACITY-EXHAUSTED
/// Contract: Seal returns PreEffectFailure carrying ManagedKeySlotCapacityExhausted and intact recoverable input once active managed key slots reach max_managed_key_slots.
/// Arrange: adapter configured with max_managed_key_slots == 1, after sealing one HolderManagedSlot keyring secret.
/// Act: invoke a second HolderManagedSlot Seal carrying a single-use subject.
/// Assert: second Seal returns PreEffectFailure with ManagedKeySlotCapacityExhausted { active_slots: 1, max_managed_key_slots: 1 } and recovers the single-use subject intact.
#[test]
fn seal_refuses_when_managed_key_slot_capacity_is_exhausted() {
    // Arrange
    let decl = make_full_scope_declaration(
        1,
        5_000,
        BTreeSet::from([
            AtRestCipherOperation::Seal,
            AtRestCipherOperation::Open,
            AtRestCipherOperation::Erase,
        ]),
    );
    let adapter = build_aes_256_gcm_at_rest_cipher_adapter(
        Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
            declaration: Some(decl),
            ..Aes256GcmAtRestCipherAdapterConstructorParamsOverrides::default()
        },
    );
    let seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let first_params = root_keyring_seal_params(AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: seed_form,
    });
    let first_payload = make_seal_payload(
        TEST_START_UNIX_MILLIS,
        make_secret_subject(seed_form, vec![0x11_u8; AT_REST_AES_256_KEY_BYTES]),
        make_root_keyring_context(0x31),
        None,
    );
    let _ = run_current_thread_async(adapter.invoke(first_params, first_payload))
        .expect("first Seal fits within capacity 1");

    let second_subject = make_single_use_subject(
        SecretFormDescriptor::WrappingKey {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        },
        vec![0x22_u8; AT_REST_AES_256_KEY_BYTES],
    );
    let second_params = in_flight_seal_params(second_subject.form_descriptor());
    let second_payload = make_seal_payload(
        TEST_START_UNIX_MILLIS,
        second_subject,
        make_in_flight_lease_context(1),
        None,
    );

    // Act
    let err = run_current_thread_async(adapter.invoke(second_params, second_payload))
        .expect_err("second Seal must hit managed key slot ceiling");

    // Assert
    let _ = assert_stripped_member_error(
        err,
        AtRestCipherOperation::Seal,
        AtRestPreEffectDisposition::PreEffectFailure,
        Aes256GcmAtRestErrorCause::ManagedKeySlotCapacityExhausted {
            active_slots: 1,
            max_managed_key_slots: 1,
        },
        Some(AtRestRecoverableInput::CustodySubject(
            make_single_use_subject(
                SecretFormDescriptor::WrappingKey {
                    declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                },
                vec![0x22_u8; AT_REST_AES_256_KEY_BYTES],
            ),
        )),
    );
} // seal_refuses_when_managed_key_slot_capacity_is_exhausted
