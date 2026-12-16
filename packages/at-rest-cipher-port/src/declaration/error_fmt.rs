//! Secret-free [`Display`] and [`std::error::Error`] implementations for [`super::AtRestCipherDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{AtRestCipherDeclarationError, DeviceCustodyRole};

fn format_opt_role(role: Option<DeviceCustodyRole>) -> &'static str {
    match role {
        Some(r) => r.name(),
        None => "none",
    }
}

impl Display for AtRestCipherDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(inner) => write!(f, "secret wrapper error: {inner}"),
            Self::SingleUseWrapper(inner) => write!(f, "single-use wrapper error: {inner}"),
            Self::IdempotencyPrimitive(inner) => write!(f, "idempotency primitive error: {inner}"),
            Self::DeploymentIdentity(inner) => write!(f, "deployment identity error: {inner}"),
            Self::KeyCommitment(inner) => write!(f, "key commitment error: {inner}"),
            Self::CredentialForms(inner) => write!(f, "credential forms error: {inner}"),
            Self::CapsuleAndKeyForms(inner) => write!(f, "capsule and key forms error: {inner}"),
            Self::EnvelopeForms(inner) => write!(f, "envelope forms error: {inner}"),
            Self::IntentAndVoucherForms(inner) => {
                write!(f, "intent and voucher forms error: {inner}")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier name '{unrecognized_name}' in domain {}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code:#04x} in domain {}",
                domain.name()
            ),
            Self::EmptyProductEncoding => {
                write!(
                    f,
                    "at-rest product encoding is empty and lacks version byte"
                )
            }
            Self::UnsupportedEncodingVersion { wire_code } => {
                write!(
                    f,
                    "unsupported at-rest encoding version wire code {wire_code:#04x}"
                )
            }
            Self::TruncatedEncoding {
                expected_min_bytes,
                actual_bytes,
            } => write!(
                f,
                "truncated at-rest encoding ({actual_bytes}B < {expected_min_bytes}B)"
            ),
            Self::TrailingEncodingBytes {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "trailing bytes in at-rest encoding ({actual_bytes}B > {expected_bytes}B)"
            ),
            Self::NonCanonicalPlaintextFormWire { reason_byte } => write!(
                f,
                "non-canonical 10-byte plaintext form frame (offending byte {reason_byte:#04x})"
            ),
            Self::ZeroDeclaredPlaintextLength => {
                write!(f, "declared custody plaintext byte length cannot be zero")
            }
            Self::PlaintextLengthExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "custody plaintext length {actual_bytes}B exceeds maximum {max_bytes}B"
            ),
            Self::ArithmeticOverflow => write!(f, "checked integer arithmetic overflowed"),
            Self::MemoryOnlyPlaintextPersistenceRefused {
                target_kind,
                material_kind,
            } => match material_kind {
                Some(kind) => write!(
                    f,
                    "memory-only plaintext target {} ({}) cannot be persisted at rest",
                    target_kind.name(),
                    kind.name()
                ),
                None => write!(
                    f,
                    "memory-only plaintext target {} cannot be persisted at rest",
                    target_kind.name()
                ),
            },
            Self::SecretMaterialForbiddenForDeviceRole {
                device_role,
                material_kind,
            } => write!(
                f,
                "secret material {} is forbidden in {} keyring custody",
                material_kind.name(),
                device_role.name()
            ),
            Self::PlaintextTargetIncompatibleWithPurpose {
                target_kind,
                purpose,
            } => write!(
                f,
                "plaintext target {} is incompatible with custody purpose {}",
                target_kind.name(),
                purpose.name()
            ),
            Self::MultiUsePlaintextRefusedForSingleUseCustody {
                target_kind,
                purpose,
            } => write!(
                f,
                "multi-use target {} refused for single-use custody purpose {}",
                target_kind.name(),
                purpose.name()
            ),
            Self::SingleUsePlaintextRefusedForMultiUseSlot { target_kind } => write!(
                f,
                "single-use target {} refused for multi-use outcome slot",
                target_kind.name()
            ),
            Self::PairwiseSyncRefusesNonEnvelopeSecret {
                target_kind,
                material_kind,
            } => match material_kind {
                Some(kind) => write!(
                    f,
                    "pairwise reader sync refuses target {} ({})",
                    target_kind.name(),
                    kind.name()
                ),
                None => write!(
                    f,
                    "pairwise reader sync refuses non-envelope target {}",
                    target_kind.name()
                ),
            },
            Self::PairwiseSyncPlaintextLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_min_bytes,
                actual_max_bytes,
            } => write!(
                f,
                "pairwise sync plaintext bounds {actual_min_bytes}..={actual_max_bytes}B outside {min_bytes}..={max_bytes}B"
            ),
            Self::UnexpectedPairwiseSessionKeyForm => {
                write!(
                    f,
                    "unexpected pairwise session key under holder_managed_slot"
                )
            }
            Self::MissingPairwiseSessionKeyForm => {
                write!(
                    f,
                    "missing 32-byte pairwise session key under pairwise_session_derived"
                )
            }
            Self::InvalidPairwiseSessionKeyForm { secret_form } => {
                write!(f, "invalid pairwise session key form {secret_form}")
            }
            Self::ZeroPairwiseSessionKeyBytes => {
                write!(f, "pairwise session key bytes cannot be all-zero")
            }
            Self::InvalidContextPurposeForVariant {
                expected_purpose,
                actual_purpose,
            } => write!(
                f,
                "context purpose {} disagrees with descriptor variant purpose {}",
                actual_purpose.name(),
                expected_purpose.name()
            ),
            Self::ContextFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "context form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::PlaintextFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "plaintext form mismatch (expected {}, actual {})",
                expected_form.target_kind().name(),
                actual_form.target_kind().name()
            ),
            Self::CiphertextFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "ciphertext form mismatch (expected {}, actual {})",
                expected_form.form_kind().name(),
                actual_form.form_kind().name()
            ),
            Self::ErasureReceiptFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "erasure-receipt form mismatch (expected {}, actual {})",
                expected_form.form_kind().name(),
                actual_form.form_kind().name()
            ),
            Self::DeviceRoleMismatch {
                expected_role,
                actual_role,
            } => write!(
                f,
                "device role mismatch (expected {}, actual {})",
                format_opt_role(*expected_role),
                format_opt_role(*actual_role)
            ),
            Self::NonMlDsa87ReaderDeviceSigner { actual_scheme } => write!(
                f,
                "reader device signer requires ml_dsa_87 (got {})",
                actual_scheme.name()
            ),
            Self::ZeroWrappingKeySlotId => write!(f, "key slot identifier cannot be all-zero"),
            Self::ZeroKeyringBlobVersion => write!(f, "keyring blob version must be >= 1"),
            Self::NonEncryptedOutcomeCustodyMode { custody_mode } => write!(
                f,
                "settled outcome custody mode {} is not encrypted at rest",
                custody_mode.name()
            ),
            Self::OutcomeSlotIndexOutOfBounds {
                slot_index,
                max_slots,
            } => write!(
                f,
                "settled outcome slot index {slot_index} >= maximum {max_slots}"
            ),
            Self::NonPairwiseEnvelopeAlgebra { algebra } => write!(
                f,
                "envelope algebra {} is not a pairwise device-pairing algebra",
                algebra.name()
            ),
            Self::SelfPairingReaderDeviceCommitment => {
                write!(
                    f,
                    "reader device commitment cannot equal root post-quantum anchor"
                )
            }
            Self::ZeroPairingTranscriptDigest => {
                write!(f, "pairing transcript digest cannot be all-zero")
            }
            Self::ZeroAdmissionTransactionDigest => {
                write!(f, "admission transaction digest cannot be all-zero")
            }
            Self::ZeroCiphertextCustodyId => {
                write!(f, "ciphertext custody identifier cannot be all-zero")
            }
            Self::ZeroAadCommitmentDigest => {
                write!(f, "associated-data commitment digest cannot be all-zero")
            }
            Self::ZeroNonceBytes => write!(f, "12-byte AES-256-GCM nonce cannot be all-zero"),
            Self::ZeroCiphertextAndTagBytes => {
                write!(f, "AEAD ciphertext_and_tag payload cannot be all-zero")
            }
            Self::CiphertextAndTagLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "ciphertext_and_tag length {actual_bytes}B outside {min_bytes}..={max_bytes}B"
            ),
            Self::ErasureReasonIncompatibleWithPurpose {
                erasure_reason,
                purpose,
            } => write!(
                f,
                "erasure reason {} is incompatible with custody purpose {}",
                erasure_reason.name(),
                purpose.name()
            ),
            Self::IncompleteKeyMaterialZeroization => {
                write!(f, "erasure receipt requires key_material_zeroized == true")
            }
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "keyed-digest context length {actual_bytes}B exceeds maximum {max_bytes}B"
            ),
            Self::DigestTranscriptLengthOverflow {
                context_bytes,
                encoding_bytes,
            } => write!(
                f,
                "keyed-digest transcript sizing overflowed ({context_bytes}B context, {encoding_bytes}B encoding)"
            ),
            Self::InvalidPlanKeyBindingForPurpose {
                purpose,
                key_binding_mode,
            } => write!(
                f,
                "plan key-binding mode {} is invalid for custody purpose {}",
                key_binding_mode.name(),
                purpose.name()
            ),
            Self::DeclarationSuiteMismatch {
                member_identifier,
                expected_suite,
                actual_suite,
            } => write!(
                f,
                "member {} requires suite {} (got {})",
                member_identifier.name(),
                expected_suite.name(),
                actual_suite.name()
            ),
            Self::NonCohesiveDeclaredOperations => {
                write!(
                    f,
                    "member declaration must accept all cohesive port operations"
                )
            }
            Self::EmptyAcceptedContextForms => {
                write!(
                    f,
                    "member declaration must accept at least one context form"
                )
            }
            Self::EmptyAcceptedPlaintextTargets => {
                write!(
                    f,
                    "member declaration must accept at least one plaintext target kind"
                )
            }
            Self::DeclaredPlaintextCeilingOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "declared max_plaintext_bytes {actual_bytes}B outside {min_bytes}..={max_bytes}B"
            ),
            Self::IncompleteRequiredSlotRelations => {
                write!(
                    f,
                    "member declaration must enforce all required slot relations"
                )
            }
            Self::InconsistentIrreversibleFinalityDeclaration {
                performs_irreversible_side_effect,
                finality_mode,
                can_refuse_after_irreversible_effect,
            } => write!(
                f,
                "inconsistent finality declaration (irreversible={performs_irreversible_side_effect}, finality={}, post_effect_refusal={can_refuse_after_irreversible_effect})",
                finality_mode.map_or("none", |m| m.name())
            ),
        }
    }
}

impl Error for AtRestCipherDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::IdempotencyPrimitive(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::KeyCommitment(inner) => Some(inner),
            Self::CredentialForms(inner) => Some(inner),
            Self::CapsuleAndKeyForms(inner) => Some(inner),
            Self::EnvelopeForms(inner) => Some(inner),
            Self::IntentAndVoucherForms(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::TruncatedEncoding { .. }
            | Self::TrailingEncodingBytes { .. }
            | Self::NonCanonicalPlaintextFormWire { .. }
            | Self::ZeroDeclaredPlaintextLength
            | Self::PlaintextLengthExceedsMaximum { .. }
            | Self::ArithmeticOverflow
            | Self::MemoryOnlyPlaintextPersistenceRefused { .. }
            | Self::SecretMaterialForbiddenForDeviceRole { .. }
            | Self::PlaintextTargetIncompatibleWithPurpose { .. }
            | Self::MultiUsePlaintextRefusedForSingleUseCustody { .. }
            | Self::SingleUsePlaintextRefusedForMultiUseSlot { .. }
            | Self::PairwiseSyncRefusesNonEnvelopeSecret { .. }
            | Self::PairwiseSyncPlaintextLengthOutOfBounds { .. }
            | Self::UnexpectedPairwiseSessionKeyForm
            | Self::MissingPairwiseSessionKeyForm
            | Self::InvalidPairwiseSessionKeyForm { .. }
            | Self::ZeroPairwiseSessionKeyBytes
            | Self::InvalidContextPurposeForVariant { .. }
            | Self::ContextFormMismatch { .. }
            | Self::PlaintextFormMismatch { .. }
            | Self::CiphertextFormMismatch { .. }
            | Self::ErasureReceiptFormMismatch { .. }
            | Self::DeviceRoleMismatch { .. }
            | Self::NonMlDsa87ReaderDeviceSigner { .. }
            | Self::ZeroWrappingKeySlotId
            | Self::ZeroKeyringBlobVersion
            | Self::NonEncryptedOutcomeCustodyMode { .. }
            | Self::OutcomeSlotIndexOutOfBounds { .. }
            | Self::NonPairwiseEnvelopeAlgebra { .. }
            | Self::SelfPairingReaderDeviceCommitment
            | Self::ZeroPairingTranscriptDigest
            | Self::ZeroAdmissionTransactionDigest
            | Self::ZeroCiphertextCustodyId
            | Self::ZeroAadCommitmentDigest
            | Self::ZeroNonceBytes
            | Self::ZeroCiphertextAndTagBytes
            | Self::CiphertextAndTagLengthOutOfBounds { .. }
            | Self::ErasureReasonIncompatibleWithPurpose { .. }
            | Self::IncompleteKeyMaterialZeroization
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::InvalidPlanKeyBindingForPurpose { .. }
            | Self::DeclarationSuiteMismatch { .. }
            | Self::NonCohesiveDeclaredOperations
            | Self::EmptyAcceptedContextForms
            | Self::EmptyAcceptedPlaintextTargets
            | Self::DeclaredPlaintextCeilingOutOfBounds { .. }
            | Self::IncompleteRequiredSlotRelations
            | Self::InconsistentIrreversibleFinalityDeclaration { .. } => None,
        }
    }
}
