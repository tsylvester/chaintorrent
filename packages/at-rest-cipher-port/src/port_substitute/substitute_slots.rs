//! Internal ledger state structs, pre-effect member-error builder, and receipt-slot mapping helpers for [`super::substitute`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::acceptance::AtRestCipherCompositionRefusal;
use crate::declaration::{
    AES_256_GCM_NONCE_BYTES, AtRestCipherDeclaration, AtRestCipherDeclarationError,
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestCipherPlanParams,
    AtRestCiphertextFormDescriptor, AtRestInputSlotForms, AtRestRecoverableInput,
    BYTES64_IDENTIFIER_BYTES,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestPreEffectDisposition, AtRestReceiptSlot,
};
use crate::port::{AtRestCipherInput, AtRestCipherInvocationEnvelope};

use super::interface::{
    AtRestSubstituteCiphertextLifecycle, AtRestSubstituteKeySlotState, AtRestSubstituteMemberError,
    AtRestSubstituteServiceState,
};

pub(super) struct TrackedCiphertextRecord {
    pub(super) lifecycle: AtRestSubstituteCiphertextLifecycle,
    pub(super) form_descriptor: AtRestCiphertextFormDescriptor,
    pub(super) key_slot_id: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) aad_commitment_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) nonce: [u8; AES_256_GCM_NONCE_BYTES],
    pub(super) ciphertext_and_tag: Vec<u8>,
}

pub(super) struct TrackedKeySlotRecord {
    pub(super) state: AtRestSubstituteKeySlotState,
    pub(super) key_material: Option<SecretWrapper>,
}

pub(super) struct SubstituteLedgerState {
    pub(super) service_state: AtRestSubstituteServiceState,
    pub(super) sealed_nonce_counter: u64,
    pub(super) ciphertexts: BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], TrackedCiphertextRecord>,
    pub(super) key_slots: BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], TrackedKeySlotRecord>,
}

pub(super) struct OperationContext<'a> {
    pub(super) declaration: &'a AtRestCipherDeclaration,
    pub(super) seed_key: &'a SecretWrapper,
    pub(super) max_tracked_ciphertexts: usize,
    pub(super) plan_params: AtRestCipherPlanParams,
    pub(super) call_started_at_unix_millis: u64,
}

pub(super) fn member_error(
    operation: AtRestCipherOperation,
    disposition: AtRestPreEffectDisposition,
    member_identifier: AtRestCipherIdentifier,
    source: AtRestSubstituteMemberError,
    recoverable_input: Option<AtRestRecoverableInput>,
) -> AtRestCipherError {
    AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation,
        failure: AtRestCipherTypedFailure::PreEffectMember {
            disposition,
            member_identifier,
            source: Box::new(source),
            recoverable_input,
        },
    })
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

pub(super) const fn map_acceptance_refusal_to_slot(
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

pub(super) fn check_fresh_envelope_slots(
    expected_input_slots: AtRestInputSlotForms,
    envelope: &AtRestCipherInvocationEnvelope,
) -> Option<AtRestReceiptSlot> {
    let input = match envelope {
        AtRestCipherInvocationEnvelope::Fresh(input) => input,
        AtRestCipherInvocationEnvelope::ResumeByKey => return None,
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
            AtRestInputSlotForms::Open(_) | AtRestInputSlotForms::Erase(_),
            AtRestCipherInput::Seal(_),
        ) => Some(AtRestReceiptSlot::PlaintextSubject),
        (
            AtRestInputSlotForms::Seal(_) | AtRestInputSlotForms::Erase(_),
            AtRestCipherInput::Open(_),
        ) => Some(AtRestReceiptSlot::Ciphertext),
        (
            AtRestInputSlotForms::Seal(_) | AtRestInputSlotForms::Open(_),
            AtRestCipherInput::Erase(_),
        ) => Some(AtRestReceiptSlot::ErasureReason),
    }
}
