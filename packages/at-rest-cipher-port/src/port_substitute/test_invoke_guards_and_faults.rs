//! Unit tests covering [`super::InMemoryAtRestCipherPort`] `invoke` pre-decode guards, lock poison, declaration/slot mismatches, and `ResumeByKey` refusal.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclarationConstructorParamsOverrides,
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestContextConstructorParamsOverrides,
    AtRestContextFormDescriptor, AtRestCustodySubjectOverrides, AtRestInputSlotForms,
    AtRestPlaintextTargetKind, AtRestRecoverableInput, AtRestSealInputSlotsOverrides,
    build_at_rest_associated_data_context, build_at_rest_cipher_declaration,
    build_at_rest_custody_subject, build_at_rest_seal_input_slots,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition, AtRestReceiptSlot,
};
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherPayload,
    AtRestCipherPayloadOverrides, AtRestCipherPortParams, AtRestCipherPortParamsOverrides,
    AtRestOpenInputOverrides, AtRestSealInputOverrides, IAtRestCipherPort,
    build_at_rest_cipher_payload, build_at_rest_cipher_port_params, build_at_rest_open_input,
    build_at_rest_seal_input,
};

use super::interface::AtRestSubstituteMemberError;
use super::mock::{
    InMemoryAtRestCipherPortConstructorParamsOverrides, build_in_memory_at_rest_cipher_port,
};
use super::substitute::InMemoryAtRestCipherPort;
use super::test::poll_ready;

pub(super) struct ExpectedPreEffectMemberOutcome {
    pub(super) disposition: AtRestPreEffectDisposition,
    pub(super) expected_member: AtRestSubstituteMemberError,
    pub(super) expected_recovery: Option<AtRestRecoverableInput>,
}

pub(super) fn assert_invoke_pre_effect_member_error(
    port: &InMemoryAtRestCipherPort,
    params: AtRestCipherPortParams,
    payload: AtRestCipherPayload,
    outcome: ExpectedPreEffectMemberOutcome,
) {
    let operation = params.plan_params.operation;
    let err = poll_ready(port.invoke(params, payload)).expect_err("expected pre-effect member err");
    let expected_err = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation,
        failure: AtRestCipherTypedFailure::PreEffectMember {
            disposition: outcome.disposition,
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            source: Box::new(outcome.expected_member.clone()),
            recoverable_input: outcome.expected_recovery,
        },
    });
    assert_eq!(err, expected_err);
    assert_eq!(
        err.downcast_member_source::<AtRestSubstituteMemberError>(),
        Some(&outcome.expected_member)
    );
    assert_eq!(
        err.into_unconsumed_input(),
        expected_err.into_unconsumed_input()
    );
}

fn assert_invoke_pre_effect_slot_refusal(
    port: &InMemoryAtRestCipherPort,
    params: AtRestCipherPortParams,
    payload: AtRestCipherPayload,
    expected_slot: AtRestReceiptSlot,
    expected_recovery: Option<AtRestRecoverableInput>,
) {
    let operation = params.plan_params.operation;
    let err = poll_ready(port.invoke(params, payload)).expect_err("expected receipt slot refusal");
    let expected_err = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation,
        failure: AtRestCipherTypedFailure::PreEffectRefusal {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            detail: AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot },
            recoverable_input: expected_recovery,
        },
    });
    assert_eq!(err, expected_err);
    assert_eq!(
        err.into_unconsumed_input(),
        expected_err.into_unconsumed_input()
    );
}

/// Covers: CR-07@v3, BRANCH-INVOKE-ZERO-START-TIMESTAMP-REFUSAL@v3
/// Contract: invoke refuses call_started_at_unix_millis == 0 ahead of mutex acquisition on ClockTimestamp with intact single-use and pairwise key recovery.
/// Arrange: a poisoned substitute (proving check runs ahead of mutex) and a PairwiseReaderSync Seal request with call_started_at_unix_millis == 0.
/// Act: invoke port.invoke and poll the ready future.
/// Assert: returns ValueRefusal with ReceiptFormRefusal { expected_slot: ClockTimestamp } and intact recoverable subject and pairwise_session_key.
#[test]
fn invoke_refuses_zero_start_timestamp_ahead_of_mutex_with_recovery() {
    // Arrange
    let port = build_in_memory_at_rest_cipher_port(Default::default());
    port.poison_state_lock_for_test();
    let ctx_form = AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm;
    let context = build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
        form_descriptor: Some(ctx_form),
        view: None,
    });
    let seal_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        context_form: Some(ctx_form),
        ..Default::default()
    });
    let key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0x44_u8; AT_REST_AES_256_KEY_BYTES]),
    });
    let seal_input = build_at_rest_seal_input(AtRestSealInputOverrides {
        context: Some(context),
        pairwise_session_key: Some(Some(key.clone())),
        ..Default::default()
    });
    let expected_subject = build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
        subject: None,
        plaintext_form: Some(seal_slots.plaintext_form),
    });
    let params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Seal(seal_slots)),
    });
    let payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        call_started_at_unix_millis: Some(0),
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(seal_input),
        )),
        ..Default::default()
    });

    // Act & Assert
    assert_invoke_pre_effect_slot_refusal(
        &port,
        params,
        payload,
        AtRestReceiptSlot::ClockTimestamp,
        Some(AtRestRecoverableInput::SubjectWithPairwise {
            subject: expected_subject,
            pairwise_session_key: key,
        }),
    );
} // invoke_refuses_zero_start_timestamp_ahead_of_mutex_with_recovery

/// Covers: CR-07@v3, BRANCH-INVOKE-LOCK-POISONED@v3
/// Contract: invoke returns PreEffectFailure carrying StateLockPoisoned and preserves unconsumed single-use subject by move when mutex acquisition fails.
/// Arrange: a poisoned substitute and a valid non-zero-timestamp InFlightLease single-use Seal request.
/// Act: invoke port.invoke and poll the ready future.
/// Assert: returns PreEffectFailure with MemberSource downcastable to StateLockPoisoned and intact single-use subject recovery.
#[test]
fn invoke_returns_pre_effect_state_lock_poisoned_with_single_use_recovery() {
    // Arrange
    let port = build_in_memory_at_rest_cipher_port(Default::default());
    port.poison_state_lock_for_test();
    let ctx_form = AtRestContextFormDescriptor::InFlightLeaseEvm;
    let context = build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
        form_descriptor: Some(ctx_form),
        view: None,
    });
    let seal_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        context_form: Some(ctx_form),
        ..Default::default()
    });
    let params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Seal(seal_slots)),
    });
    let payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                context: Some(context),
                ..Default::default()
            })),
        )),
        ..Default::default()
    });
    let expected_subject = build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
        subject: None,
        plaintext_form: Some(seal_slots.plaintext_form),
    });

    // Act & Assert
    assert_invoke_pre_effect_member_error(
        &port,
        params,
        payload,
        ExpectedPreEffectMemberOutcome {
            disposition: AtRestPreEffectDisposition::PreEffectFailure,
            expected_member: AtRestSubstituteMemberError::StateLockPoisoned,
            expected_recovery: Some(AtRestRecoverableInput::CustodySubject(expected_subject)),
        },
    );
} // invoke_returns_pre_effect_state_lock_poisoned_with_single_use_recovery

/// Covers: CR-07@v3, BRANCH-INVOKE-DECLARATION-OR-RECEIPT-SLOT-MISMATCH@v3
/// Contract: invoke checks accept_at_rest_cipher_forms against self.declaration and checks Fresh arm and slot descriptors non-consumingly, returning ValueRefusal ReceiptFormRefusal with intact wrapper recovery.
/// Arrange: a narrower substitute admitting only HolderKeyringRootEvm, an excluded-context Seal request, a mismatched context descriptor Seal request, and an Open-arm payload against Seal expected slots.
/// Act: invoke port.invoke on all three mismatch scenarios.
/// Assert: each returns ValueRefusal with ReceiptFormRefusal on the exact offending AtRestReceiptSlot and preserves unconsumed inputs by move.
#[test]
fn invoke_refuses_declaration_exclusions_and_fresh_slot_mismatches_with_recovery() {
    // Arrange
    let narrow_decl =
        build_at_rest_cipher_declaration(AtRestCipherDeclarationConstructorParamsOverrides {
            accepted_context_forms: Some(BTreeSet::from([
                AtRestContextFormDescriptor::HolderKeyringRootEvm,
            ])),
            accepted_plaintext_target_kinds: Some(BTreeSet::from([
                AtRestPlaintextTargetKind::SecretBuffer,
            ])),
            max_plaintext_bytes: Some(1_024),
            ..Default::default()
        });
    let port =
        build_in_memory_at_rest_cipher_port(InMemoryAtRestCipherPortConstructorParamsOverrides {
            declaration: Some(narrow_decl),
            ..Default::default()
        });

    // 1. Narrow declaration excludes InFlightLeaseEvm
    let excl_ctx = build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
        form_descriptor: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
        view: None,
    });
    let excl_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
        ..Default::default()
    });
    let excl_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Seal(excl_slots)),
    });
    let excl_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                context: Some(excl_ctx),
                ..Default::default()
            })),
        )),
        ..Default::default()
    });
    // 2. Fresh context slot disagrees with expected_input_slots
    let mismatch_params =
        build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides::default());
    let default_seal_slots =
        build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides::default());
    let mismatch_subject = build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
        subject: None,
        plaintext_form: Some(default_seal_slots.plaintext_form),
    });
    let mismatch_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                subject: Some(mismatch_subject),
                context: Some(build_at_rest_associated_data_context(
                    AtRestContextConstructorParamsOverrides {
                        form_descriptor: Some(AtRestContextFormDescriptor::HolderKeyringRootPq),
                        view: None,
                    },
                )),
                pairwise_session_key: Some(None),
            })),
        )),
        ..Default::default()
    });

    // 3. Arm mismatch: Open input under Seal expected slots -> received arm primary slot Ciphertext
    let arm_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides::default())),
        )),
        ..Default::default()
    });

    // Act & Assert
    assert_invoke_pre_effect_slot_refusal(
        &port,
        excl_params,
        excl_payload,
        AtRestReceiptSlot::AssociatedDataContext,
        Some(AtRestRecoverableInput::CustodySubject(
            build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
                subject: None,
                plaintext_form: Some(excl_slots.plaintext_form),
            }),
        )),
    );
    assert_invoke_pre_effect_slot_refusal(
        &port,
        mismatch_params.clone(),
        mismatch_payload,
        AtRestReceiptSlot::AssociatedDataContext,
        Some(AtRestRecoverableInput::CustodySubject(
            build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
                subject: None,
                plaintext_form: Some(default_seal_slots.plaintext_form),
            }),
        )),
    );
    assert_invoke_pre_effect_slot_refusal(
        &port,
        mismatch_params,
        arm_payload,
        AtRestReceiptSlot::Ciphertext,
        None,
    );
} // invoke_refuses_declaration_exclusions_and_fresh_slot_mismatches_with_recovery

/// Covers: CR-07@v3, BRANCH-INVOKE-UNSUPPORTED-RESUME-BY-KEY@v3
/// Contract: invoke refuses ResumeByKey after pre-decode acceptance with ValueRefusal carrying UnsupportedResumeEnvelope { operation } and zero recoverable inputs.
/// Arrange: an Operational substitute and a valid Seal port request carrying AtRestCipherInvocationEnvelope::ResumeByKey.
/// Act: invoke port.invoke and poll the ready future.
/// Assert: returns ValueRefusal with MemberSource downcastable to UnsupportedResumeEnvelope { operation: Seal } and into_unconsumed_input() == None.
#[test]
fn invoke_refuses_resume_by_key_with_unsupported_resume_envelope() {
    // Arrange
    let port = build_in_memory_at_rest_cipher_port(Default::default());
    let params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides::default());
    let payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act & Assert
    assert_invoke_pre_effect_member_error(
        &port,
        params,
        payload,
        ExpectedPreEffectMemberOutcome {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            expected_member: AtRestSubstituteMemberError::UnsupportedResumeEnvelope {
                operation: AtRestCipherOperation::Seal,
            },
            expected_recovery: None,
        },
    );
} // invoke_refuses_resume_by_key_with_unsupported_resume_envelope
