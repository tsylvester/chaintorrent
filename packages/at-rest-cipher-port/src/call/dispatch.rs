//! Production `call_at_rest_cipher` dispatch, pre-dispatch and post-dispatch validation, secret-free `Debug`, and direct workspace instrumentation for [`super`].

use std::fmt::{Debug, Formatter, Write};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use tracing::{Instrument, info, info_span, warn};

use crate::acceptance::{
    AtRestCipherAcceptanceDeps, AtRestCipherAcceptanceParams, AtRestCipherAcceptancePayload,
    AtRestCipherCompositionRefusal, accept_at_rest_cipher_forms,
};
use crate::declaration::{
    AtRestCanonicalDeclarationParams, AtRestCipherDeclaration, AtRestCipherDeclarationError,
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestComputedOutputForms, AtRestInputSlotForms,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherRefusalDetail,
    AtRestCipherTypedFailure, AtRestLiveRefusalDetail, AtRestPostEffectDisposition,
    AtRestPreEffectDisposition, AtRestReceiptSlot, AtRestRecoverableInputDescriptors,
};
use crate::port::{
    AtRestCipherCallFuture, AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput,
    AtRestCipherPayload, AtRestCipherPortParams,
};

use super::interface::{AtRestCipherCallDeps, AtRestCipherCallParams};

impl Debug for AtRestCipherCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let registered_members: Vec<AtRestCipherIdentifier> =
            self.members.keys().copied().collect();
        f.debug_struct("AtRestCipherCallDeps")
            .field("members", &registered_members)
            .finish()
    }
}

fn format_hex_bytes<const N: usize>(bytes: &[u8; N]) -> String {
    let mut rendered = String::with_capacity(N.saturating_mul(2));
    for byte in bytes {
        let _ = write!(&mut rendered, "{byte:02x}");
    }
    rendered
}

const fn primary_slot_for_operation(operation: AtRestCipherOperation) -> AtRestReceiptSlot {
    match operation {
        AtRestCipherOperation::Seal => AtRestReceiptSlot::PlaintextSubject,
        AtRestCipherOperation::Open => AtRestReceiptSlot::Ciphertext,
        AtRestCipherOperation::Erase => AtRestReceiptSlot::ErasureReason,
    }
}

const fn map_declaration_error_to_slot(
    operation: AtRestCipherOperation,
    error: &AtRestCipherDeclarationError,
) -> AtRestReceiptSlot {
    match error {
        AtRestCipherDeclarationError::InvalidPlanKeyBindingForPurpose { .. }
        | AtRestCipherDeclarationError::DeviceRoleMismatch { .. }
        | AtRestCipherDeclarationError::ContextFormMismatch { .. }
        | AtRestCipherDeclarationError::NonMlDsa87ReaderDeviceSigner { .. }
        | AtRestCipherDeclarationError::ZeroWrappingKeySlotId
        | AtRestCipherDeclarationError::ZeroKeyringBlobVersion
        | AtRestCipherDeclarationError::NonEncryptedOutcomeCustodyMode { .. }
        | AtRestCipherDeclarationError::OutcomeSlotIndexOutOfBounds { .. }
        | AtRestCipherDeclarationError::NonPairwiseEnvelopeAlgebra { .. }
        | AtRestCipherDeclarationError::SelfPairingReaderDeviceCommitment
        | AtRestCipherDeclarationError::ZeroPairingTranscriptDigest
        | AtRestCipherDeclarationError::ZeroAdmissionTransactionDigest => {
            AtRestReceiptSlot::AssociatedDataContext
        }
        AtRestCipherDeclarationError::UnexpectedPairwiseSessionKeyForm
        | AtRestCipherDeclarationError::MissingPairwiseSessionKeyForm
        | AtRestCipherDeclarationError::InvalidPairwiseSessionKeyForm { .. }
        | AtRestCipherDeclarationError::ZeroPairwiseSessionKeyBytes => {
            AtRestReceiptSlot::PairwiseSessionKey
        }
        AtRestCipherDeclarationError::InvalidContextPurposeForVariant { .. }
        | AtRestCipherDeclarationError::CiphertextFormMismatch { .. }
        | AtRestCipherDeclarationError::ZeroCiphertextCustodyId
        | AtRestCipherDeclarationError::ZeroAadCommitmentDigest
        | AtRestCipherDeclarationError::ZeroNonceBytes
        | AtRestCipherDeclarationError::ZeroCiphertextAndTagBytes
        | AtRestCipherDeclarationError::CiphertextAndTagLengthOutOfBounds { .. } => {
            AtRestReceiptSlot::Ciphertext
        }
        AtRestCipherDeclarationError::ErasureReasonIncompatibleWithPurpose { .. } => {
            AtRestReceiptSlot::ErasureReason
        }
        AtRestCipherDeclarationError::ErasureReceiptFormMismatch { .. }
        | AtRestCipherDeclarationError::IncompleteKeyMaterialZeroization => {
            AtRestReceiptSlot::ErasureReceipt
        }
        AtRestCipherDeclarationError::ZeroDeclaredPlaintextLength
        | AtRestCipherDeclarationError::PlaintextLengthExceedsMaximum { .. }
        | AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused { .. }
        | AtRestCipherDeclarationError::SecretMaterialForbiddenForDeviceRole { .. }
        | AtRestCipherDeclarationError::PlaintextTargetIncompatibleWithPurpose { .. }
        | AtRestCipherDeclarationError::MultiUsePlaintextRefusedForSingleUseCustody { .. }
        | AtRestCipherDeclarationError::SingleUsePlaintextRefusedForMultiUseSlot { .. }
        | AtRestCipherDeclarationError::PairwiseSyncRefusesNonEnvelopeSecret { .. }
        | AtRestCipherDeclarationError::PairwiseSyncPlaintextLengthOutOfBounds { .. }
        | AtRestCipherDeclarationError::PlaintextFormMismatch { .. }
        | AtRestCipherDeclarationError::NonCanonicalPlaintextFormWire { .. } => match operation {
            AtRestCipherOperation::Seal => AtRestReceiptSlot::PlaintextSubject,
            AtRestCipherOperation::Open | AtRestCipherOperation::Erase => {
                AtRestReceiptSlot::Ciphertext
            }
        },
        AtRestCipherDeclarationError::SecretWrapper(_)
        | AtRestCipherDeclarationError::SingleUseWrapper(_)
        | AtRestCipherDeclarationError::IdempotencyPrimitive(_)
        | AtRestCipherDeclarationError::DeploymentIdentity(_)
        | AtRestCipherDeclarationError::KeyCommitment(_)
        | AtRestCipherDeclarationError::CredentialForms(_)
        | AtRestCipherDeclarationError::CapsuleAndKeyForms(_)
        | AtRestCipherDeclarationError::EnvelopeForms(_)
        | AtRestCipherDeclarationError::IntentAndVoucherForms(_)
        | AtRestCipherDeclarationError::UnknownIdentifierName { .. }
        | AtRestCipherDeclarationError::UnknownWireCode { .. }
        | AtRestCipherDeclarationError::EmptyProductEncoding
        | AtRestCipherDeclarationError::UnsupportedEncodingVersion { .. }
        | AtRestCipherDeclarationError::TruncatedEncoding { .. }
        | AtRestCipherDeclarationError::TrailingEncodingBytes { .. }
        | AtRestCipherDeclarationError::ArithmeticOverflow
        | AtRestCipherDeclarationError::DigestContextExceedsMaximum { .. }
        | AtRestCipherDeclarationError::DigestTranscriptLengthOverflow { .. }
        | AtRestCipherDeclarationError::DeclarationSuiteMismatch { .. }
        | AtRestCipherDeclarationError::NonCohesiveDeclaredOperations
        | AtRestCipherDeclarationError::EmptyAcceptedContextForms
        | AtRestCipherDeclarationError::EmptyAcceptedPlaintextTargets
        | AtRestCipherDeclarationError::DeclaredPlaintextCeilingOutOfBounds { .. }
        | AtRestCipherDeclarationError::IncompleteRequiredSlotRelations
        | AtRestCipherDeclarationError::InconsistentIrreversibleFinalityDeclaration { .. } => {
            primary_slot_for_operation(operation)
        }
    }
}

const fn map_acceptance_refusal_to_slot(
    operation: AtRestCipherOperation,
    refusal: &AtRestCipherCompositionRefusal,
) -> AtRestReceiptSlot {
    match refusal {
        AtRestCipherCompositionRefusal::Declaration(error) => {
            map_declaration_error_to_slot(operation, error)
        }
        AtRestCipherCompositionRefusal::OperationSlotMismatch { plan_operation, .. } => {
            primary_slot_for_operation(*plan_operation)
        }
        AtRestCipherCompositionRefusal::ContextPurposeMismatch { .. }
        | AtRestCipherCompositionRefusal::ContextDeviceRoleMismatch { .. }
        | AtRestCipherCompositionRefusal::UnacceptedContextForm { .. } => {
            AtRestReceiptSlot::AssociatedDataContext
        }
        AtRestCipherCompositionRefusal::CiphertextContextMismatch { .. } => {
            AtRestReceiptSlot::Ciphertext
        }
        AtRestCipherCompositionRefusal::UnacceptedPlaintextTarget { .. }
        | AtRestCipherCompositionRefusal::PlaintextExceedsDeclaredCeiling { .. } => match operation
        {
            AtRestCipherOperation::Seal => AtRestReceiptSlot::PlaintextSubject,
            AtRestCipherOperation::Open | AtRestCipherOperation::Erase => {
                AtRestReceiptSlot::Ciphertext
            }
        },
        AtRestCipherCompositionRefusal::IncompatibleErasureReason { .. } => {
            AtRestReceiptSlot::ErasureReason
        }
    }
}

fn check_fresh_envelope_slots(
    expected_input_slots: AtRestInputSlotForms,
    envelope: &AtRestCipherInvocationEnvelope,
) -> Option<AtRestReceiptSlot> {
    let AtRestCipherInvocationEnvelope::Fresh(input) = envelope else {
        return None;
    };
    match (expected_input_slots, input) {
        (AtRestInputSlotForms::Seal(expected), AtRestCipherInput::Seal(actual)) => {
            if actual.context.form_descriptor() != expected.context_form {
                return Some(AtRestReceiptSlot::AssociatedDataContext);
            }
            if actual
                .pairwise_session_key
                .as_ref()
                .map(SecretWrapper::form_descriptor)
                != expected.pairwise_session_key_form
            {
                return Some(AtRestReceiptSlot::PairwiseSessionKey);
            }
            if actual.subject.form_descriptor() != expected.plaintext_form {
                return Some(AtRestReceiptSlot::PlaintextSubject);
            }
            None
        }
        (AtRestInputSlotForms::Open(expected), AtRestCipherInput::Open(actual)) => {
            if actual.context.form_descriptor() != expected.context_form {
                return Some(AtRestReceiptSlot::AssociatedDataContext);
            }
            if actual
                .pairwise_session_key
                .as_ref()
                .map(SecretWrapper::form_descriptor)
                != expected.pairwise_session_key_form
            {
                return Some(AtRestReceiptSlot::PairwiseSessionKey);
            }
            if actual.ciphertext.form_descriptor() != expected.ciphertext_form {
                return Some(AtRestReceiptSlot::Ciphertext);
            }
            None
        }
        (AtRestInputSlotForms::Erase(expected), AtRestCipherInput::Erase(actual)) => {
            if actual.context.form_descriptor() != expected.context_form {
                return Some(AtRestReceiptSlot::AssociatedDataContext);
            }
            if actual.ciphertext.form_descriptor() != expected.ciphertext_form {
                return Some(AtRestReceiptSlot::Ciphertext);
            }
            if actual.erasure_reason != expected.erasure_reason {
                return Some(AtRestReceiptSlot::ErasureReason);
            }
            None
        }
        (
            AtRestInputSlotForms::Seal(_),
            AtRestCipherInput::Open(_) | AtRestCipherInput::Erase(_),
        ) => Some(AtRestReceiptSlot::PlaintextSubject),
        (
            AtRestInputSlotForms::Open(_),
            AtRestCipherInput::Seal(_) | AtRestCipherInput::Erase(_),
        ) => Some(AtRestReceiptSlot::Ciphertext),
        (
            AtRestInputSlotForms::Erase(_),
            AtRestCipherInput::Seal(_) | AtRestCipherInput::Open(_),
        ) => Some(AtRestReceiptSlot::ErasureReason),
    }
}

fn check_emitted_output(
    computed: AtRestComputedOutputForms,
    output: &AtRestCipherOutput,
) -> Option<AtRestReceiptSlot> {
    if output.completed_at_unix_millis() < MIN_ISSUED_AT_UNIX_MILLIS {
        return Some(AtRestReceiptSlot::ClockTimestamp);
    }
    match (computed, output) {
        (
            AtRestComputedOutputForms::SealedCiphertext { ciphertext_form },
            AtRestCipherOutput::SealedCiphertext(sealed),
        ) => {
            if sealed.ciphertext.form_descriptor() != ciphertext_form {
                return Some(AtRestReceiptSlot::Ciphertext);
            }
            let expected_single_use = ciphertext_form.plaintext_form().is_single_use();
            if sealed.single_use_commit_receipt.is_some() != expected_single_use {
                return Some(AtRestReceiptSlot::PlaintextSubject);
            }
            None
        }
        (
            AtRestComputedOutputForms::OpenedPlaintext { plaintext_form },
            AtRestCipherOutput::OpenedPlaintext(opened),
        ) => {
            if opened.subject.form_descriptor() != plaintext_form {
                return Some(AtRestReceiptSlot::PlaintextSubject);
            }
            None
        }
        (
            AtRestComputedOutputForms::ErasureConfirmed {
                erasure_receipt_form,
            },
            AtRestCipherOutput::ErasureConfirmed(erased),
        ) => {
            if erased.erasure_receipt.form_descriptor() != erasure_receipt_form {
                return Some(AtRestReceiptSlot::ErasureReceipt);
            }
            None
        }
        (
            AtRestComputedOutputForms::SealedCiphertext { .. },
            AtRestCipherOutput::OpenedPlaintext(_) | AtRestCipherOutput::ErasureConfirmed(_),
        ) => Some(AtRestReceiptSlot::Ciphertext),
        (
            AtRestComputedOutputForms::OpenedPlaintext { .. },
            AtRestCipherOutput::SealedCiphertext(_) | AtRestCipherOutput::ErasureConfirmed(_),
        ) => Some(AtRestReceiptSlot::PlaintextSubject),
        (
            AtRestComputedOutputForms::ErasureConfirmed { .. },
            AtRestCipherOutput::SealedCiphertext(_) | AtRestCipherOutput::OpenedPlaintext(_),
        ) => Some(AtRestReceiptSlot::ErasureReceipt),
    }
}

const fn refusal_detail_kind_label(detail: Option<&AtRestCipherRefusalDetail>) -> &'static str {
    match detail {
        Some(inner) => inner.kind().name(),
        None => "none",
    }
}

const fn refusal_detail_slot_label(detail: Option<&AtRestCipherRefusalDetail>) -> &'static str {
    match detail {
        Some(AtRestCipherRefusalDetail::ReceiptFormRefusal { expected_slot }) => {
            expected_slot.name()
        }
        Some(
            AtRestCipherRefusalDetail::UnselectedIdentifier { .. }
            | AtRestCipherRefusalDetail::ReplayedFailure { .. }
            | AtRestCipherRefusalDetail::LiveLeaseConflict
            | AtRestCipherRefusalDetail::KeyPayloadMismatch
            | AtRestCipherRefusalDetail::AlreadyClaimedSingleUseOutput,
        )
        | None => "none",
    }
}

const fn recoverable_subject_label(
    descriptors: Option<AtRestRecoverableInputDescriptors>,
) -> &'static str {
    match descriptors {
        Some(
            AtRestRecoverableInputDescriptors::CustodySubject(subject)
            | AtRestRecoverableInputDescriptors::SubjectWithPairwise {
                subject_form: subject,
                ..
            },
        ) => subject.target_kind().name(),
        Some(AtRestRecoverableInputDescriptors::PairwiseSessionKey(_)) | None => "none",
    }
}

const fn recoverable_session_key_present(
    descriptors: Option<AtRestRecoverableInputDescriptors>,
) -> bool {
    match descriptors {
        Some(
            AtRestRecoverableInputDescriptors::PairwiseSessionKey(_)
            | AtRestRecoverableInputDescriptors::SubjectWithPairwise { .. },
        ) => true,
        Some(AtRestRecoverableInputDescriptors::CustodySubject(_)) | None => false,
    }
}

fn emit_error_event(error: &AtRestCipherError, duration_millis: u64) {
    let detail = error.refusal_detail();
    let recoverable = error.recoverable_input_descriptors();
    warn!(
        duration_millis,
        operation = error.operation().name(),
        disposition = error.disposition().name(),
        cause_kind = error.cause_kind().name(),
        refusal_kind = refusal_detail_kind_label(detail),
        refusal_slot = refusal_detail_slot_label(detail),
        recoverable_subject = recoverable_subject_label(recoverable),
        recoverable_pairwise_key = recoverable_session_key_present(recoverable),
        "at-rest cipher family call failed"
    );
}

fn emit_success_event(
    operation: AtRestCipherOperation,
    output: &AtRestCipherOutput,
    duration_millis: u64,
) {
    match output {
        AtRestCipherOutput::SealedCiphertext(sealed) => {
            info!(
                duration_millis,
                operation = operation.name(),
                output_form_kind = sealed.ciphertext.form_descriptor().form_kind().name(),
                context_form = sealed.ciphertext.form_descriptor().context_form().name(),
                plaintext_target = sealed
                    .ciphertext
                    .form_descriptor()
                    .plaintext_form()
                    .target_kind()
                    .name(),
                "at-rest cipher family call succeeded"
            );
        }
        AtRestCipherOutput::OpenedPlaintext(opened) => {
            info!(
                duration_millis,
                operation = operation.name(),
                plaintext_target = opened.subject.form_descriptor().target_kind().name(),
                "at-rest cipher family call succeeded"
            );
        }
        AtRestCipherOutput::ErasureConfirmed(erased) => {
            info!(
                duration_millis,
                operation = operation.name(),
                erasure_receipt_kind = erased.erasure_receipt.form_descriptor().form_kind().name(),
                context_form = erased
                    .erasure_receipt
                    .form_descriptor()
                    .context_form()
                    .name(),
                "at-rest cipher family call succeeded"
            );
        }
    }
}

pub(super) fn execute_call_at_rest_cipher<'a>(
    deps: &'a AtRestCipherCallDeps,
    params: AtRestCipherCallParams,
    payload: AtRestCipherPayload,
) -> AtRestCipherCallFuture<'a> {
    let member_port = deps.members.get(&params.identifier).map(Arc::clone);
    let correlation_id = format_hex_bytes(payload.idempotency_key.correlation_id());
    let stage_identity_digest = format_hex_bytes(payload.idempotency_key.stage_identity_digest());
    let scope_kind = payload.idempotency_key.scope_kind().name();
    let operation = params.plan_params.operation;
    let span = info_span!(
        "at_rest_cipher_call",
        correlation_id = %correlation_id,
        stage_identity_digest = %stage_identity_digest,
        scope_kind,
        operation = operation.name(),
        member = params.identifier.name(),
    );

    Box::pin(
        async move {
            let Some(port) = member_port else {
                let error = AtRestCipherError::new(AtRestCipherErrorNewParams {
                    operation,
                    failure: AtRestCipherTypedFailure::PreEffectRefusal {
                        disposition: AtRestPreEffectDisposition::PreEffectFailure,
                        detail: AtRestLiveRefusalDetail::UnselectedIdentifier {
                            identifier: params.identifier,
                        },
                        recoverable_input: payload.into_recoverable_input(),
                    },
                });
                emit_error_event(&error, 0_u64);
                return Err(error);
            };

            let call_started_at_unix_millis = payload.call_started_at_unix_millis;
            if call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
                let error = AtRestCipherError::new(AtRestCipherErrorNewParams {
                    operation,
                    failure: AtRestCipherTypedFailure::PreEffectRefusal {
                        disposition: AtRestPreEffectDisposition::ValueRefusal,
                        detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                            expected_slot: AtRestReceiptSlot::ClockTimestamp,
                        },
                        recoverable_input: payload.into_recoverable_input(),
                    },
                });
                emit_error_event(&error, 0_u64);
                return Err(error);
            }

            let canonical_declaration =
                AtRestCipherDeclaration::canonical_for_member(AtRestCanonicalDeclarationParams {
                    identifier: params.identifier,
                });
            let computed = match accept_at_rest_cipher_forms(
                &AtRestCipherAcceptanceDeps,
                AtRestCipherAcceptanceParams {
                    declaration: canonical_declaration,
                    plan_params: params.plan_params,
                },
                AtRestCipherAcceptancePayload {
                    input_slot_forms: params.expected_input_slots,
                },
            ) {
                Ok(computed) => computed,
                Err(refusal) => {
                    let expected_slot = map_acceptance_refusal_to_slot(operation, &refusal);
                    let error = AtRestCipherError::new(AtRestCipherErrorNewParams {
                        operation,
                        failure: AtRestCipherTypedFailure::PreEffectRefusal {
                            disposition: AtRestPreEffectDisposition::ValueRefusal,
                            detail: AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot },
                            recoverable_input: payload.into_recoverable_input(),
                        },
                    });
                    emit_error_event(&error, 0_u64);
                    return Err(error);
                }
            };

            if let Some(expected_slot) =
                check_fresh_envelope_slots(params.expected_input_slots, &payload.envelope)
            {
                let error = AtRestCipherError::new(AtRestCipherErrorNewParams {
                    operation,
                    failure: AtRestCipherTypedFailure::PreEffectRefusal {
                        disposition: AtRestPreEffectDisposition::ValueRefusal,
                        detail: AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot },
                        recoverable_input: payload.into_recoverable_input(),
                    },
                });
                emit_error_event(&error, 0_u64);
                return Err(error);
            }

            let port_params = AtRestCipherPortParams {
                plan_params: params.plan_params,
                expected_input_slots: params.expected_input_slots,
            };
            let output = match port.invoke(port_params, payload).await {
                Ok(output) => output,
                Err(error) => {
                    emit_error_event(&error, 0_u64);
                    return Err(error);
                }
            };

            let duration_millis = output
                .completed_at_unix_millis()
                .saturating_sub(call_started_at_unix_millis);
            if let Some(expected_slot) = check_emitted_output(computed, &output) {
                drop(output);
                let failure = match operation {
                    AtRestCipherOperation::Open => AtRestCipherTypedFailure::PreEffectRefusal {
                        disposition: AtRestPreEffectDisposition::ValueRefusal,
                        detail: AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot },
                        recoverable_input: None,
                    },
                    AtRestCipherOperation::Seal | AtRestCipherOperation::Erase => {
                        AtRestCipherTypedFailure::PostEffectRefusal {
                            disposition: AtRestPostEffectDisposition::SettledPostEffect,
                            detail: AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot },
                        }
                    }
                };
                let error =
                    AtRestCipherError::new(AtRestCipherErrorNewParams { operation, failure });
                emit_error_event(&error, duration_millis);
                return Err(error);
            }

            emit_success_event(operation, &output, duration_millis);
            Ok(output)
        }
        .instrument(span),
    )
}
