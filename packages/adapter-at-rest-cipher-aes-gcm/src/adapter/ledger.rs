//! Single-`Mutex` custody ledger, managed key-slot table, synchronous lock helper, and pre-decode slot/receipt mapping helpers for [`super`] (`CR-07`, `IW-05`).

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use at_rest_cipher_port::acceptance::AtRestCipherCompositionRefusal;
use at_rest_cipher_port::declaration::{
    AES_256_GCM_NONCE_BYTES, AtRestCipherDeclarationError, AtRestCipherOperation,
    AtRestCiphertextFormDescriptor, AtRestContextFormDescriptor, AtRestErasureReason,
    AtRestInputSlotForms, BYTES64_IDENTIFIER_BYTES,
};
use at_rest_cipher_port::error::AtRestReceiptSlot;
use at_rest_cipher_port::port::{AtRestCipherInput, AtRestCipherInvocationEnvelope};
use boundary_wrappers::secret_wrapper::SecretWrapper;

pub(super) enum ManagedKeySlotEntry {
    Active {
        context_form: AtRestContextFormDescriptor,
        key_material: SecretWrapper,
    },
    ZeroizedAndRetired {
        context_form: AtRestContextFormDescriptor,
        erasure_reason: AtRestErasureReason,
    },
}

pub(super) enum CustodyLifecycleState {
    LiveMultiUse,
    PendingSingleClaim,
    ClaimedAndScrubbed,
    Erased { erasure_reason: AtRestErasureReason },
}

pub(super) struct TrackedCustodyRecord {
    pub(super) ciphertext_form: AtRestCiphertextFormDescriptor,
    pub(super) key_slot_id: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) aad_commitment_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) nonce: [u8; AES_256_GCM_NONCE_BYTES],
    pub(super) lifecycle: CustodyLifecycleState,
}

pub(super) struct AdapterLedgerState {
    pub(super) managed_key_slots: BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], ManagedKeySlotEntry>,
    pub(super) custody_records: BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], TrackedCustodyRecord>,
}

impl AdapterLedgerState {
    pub(super) const fn new() -> Self {
        Self {
            managed_key_slots: BTreeMap::new(),
            custody_records: BTreeMap::new(),
        }
    }

    pub(super) fn active_managed_key_slot_count(&self) -> usize {
        self.managed_key_slots
            .values()
            .filter(|entry| match entry {
                ManagedKeySlotEntry::Active { .. } => true,
                ManagedKeySlotEntry::ZeroizedAndRetired { .. } => false,
            })
            .count()
    }
}

pub(super) fn lock_ledger(
    ledger: &Mutex<AdapterLedgerState>,
) -> MutexGuard<'_, AdapterLedgerState> {
    ledger.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(super) const fn primary_slot_for_operation(
    operation: AtRestCipherOperation,
) -> AtRestReceiptSlot {
    match operation {
        AtRestCipherOperation::Seal => AtRestReceiptSlot::PlaintextSubject,
        AtRestCipherOperation::Open => AtRestReceiptSlot::Ciphertext,
        AtRestCipherOperation::Erase => AtRestReceiptSlot::ErasureReason,
    }
}

pub(super) const fn resume_slot_for_operation(
    operation: AtRestCipherOperation,
) -> AtRestReceiptSlot {
    match operation {
        AtRestCipherOperation::Seal => AtRestReceiptSlot::PlaintextSubject,
        AtRestCipherOperation::Open | AtRestCipherOperation::Erase => AtRestReceiptSlot::Ciphertext,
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
