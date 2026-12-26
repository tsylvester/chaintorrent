//! Production `call_at_rest_cipher` dispatch, pre-dispatch and post-dispatch validation, and secret-free `Debug` for [`super`].

use std::fmt::{Debug, Formatter};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::acceptance::{
    AtRestCipherAcceptanceDeps, AtRestCipherAcceptanceParams, AtRestCipherAcceptancePayload,
    AtRestCipherCompositionRefusal, accept_at_rest_cipher_forms,
};
use crate::declaration::{
    AtRestCanonicalDeclarationParams, AtRestCipherDeclaration, AtRestCipherDeclarationError,
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestComputedOutputForms, AtRestInputSlotForms,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPostEffectDisposition, AtRestPreEffectDisposition,
    AtRestReceiptSlot,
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

pub(super) fn execute_call_at_rest_cipher<'a>(
    deps: &'a AtRestCipherCallDeps,
    params: AtRestCipherCallParams,
    payload: AtRestCipherPayload,
) -> AtRestCipherCallFuture<'a> {
    let member_port = deps.members.get(&params.identifier).map(Arc::clone);
    let operation = params.plan_params.operation;

    Box::pin(async move {
        let Some(port) = member_port else {
            return Err(AtRestCipherError::new(AtRestCipherErrorNewParams {
                operation,
                failure: AtRestCipherTypedFailure::PreEffectRefusal {
                    disposition: AtRestPreEffectDisposition::PreEffectFailure,
                    detail: AtRestLiveRefusalDetail::UnselectedIdentifier {
                        identifier: params.identifier,
                    },
                    recoverable_input: payload.into_recoverable_input(),
                },
            }));
        };

        let call_started_at_unix_millis = payload.call_started_at_unix_millis;
        if call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(AtRestCipherError::new(AtRestCipherErrorNewParams {
                operation,
                failure: AtRestCipherTypedFailure::PreEffectRefusal {
                    disposition: AtRestPreEffectDisposition::ValueRefusal,
                    detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: AtRestReceiptSlot::ClockTimestamp,
                    },
                    recoverable_input: payload.into_recoverable_input(),
                },
            }));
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
                return Err(AtRestCipherError::new(AtRestCipherErrorNewParams {
                    operation,
                    failure: AtRestCipherTypedFailure::PreEffectRefusal {
                        disposition: AtRestPreEffectDisposition::ValueRefusal,
                        detail: AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot },
                        recoverable_input: payload.into_recoverable_input(),
                    },
                }));
            }
        };

        if let Some(expected_slot) =
            check_fresh_envelope_slots(params.expected_input_slots, &payload.envelope)
        {
            return Err(AtRestCipherError::new(AtRestCipherErrorNewParams {
                operation,
                failure: AtRestCipherTypedFailure::PreEffectRefusal {
                    disposition: AtRestPreEffectDisposition::ValueRefusal,
                    detail: AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot },
                    recoverable_input: payload.into_recoverable_input(),
                },
            }));
        }

        let port_params = AtRestCipherPortParams {
            plan_params: params.plan_params,
            expected_input_slots: params.expected_input_slots,
        };
        let output = port.invoke(port_params, payload).await?;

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
            return Err(AtRestCipherError::new(AtRestCipherErrorNewParams {
                operation,
                failure,
            }));
        }

        Ok(output)
    })
}
