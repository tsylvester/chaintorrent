//! Unconditional outer `PartialEq`/`Eq`, secret-free `Display`, and `std::error::Error` for [`SchnorrBls12_381ArkworksError`] in [`super`].

use std::error::Error;
use std::fmt;

use chain_forms_port::declaration::ChainFormsIdentifier;
use entropy_port::declaration::EntropyIdentifier;
use envelope_port::declaration::EnvelopeIdentifier;
use hashing_port::declaration::HashingIdentifier;
use hashing_port::error::HashingError;
use kem_port::declaration::KemIdentifier;
use kem_port::error::KemError;
use proof_port::declaration::DeliveryProofIdentifier;
use proof_port::error::DeliveryProofStdErrorRef;

use super::interface::SchnorrBls12_381ArkworksError;

impl PartialEq for SchnorrBls12_381ArkworksError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Declaration(left), Self::Declaration(right)) => left == right,
            (Self::ProofDeclaration(left), Self::ProofDeclaration(right)) => left == right,
            (Self::EntropyDeclaration(left), Self::EntropyDeclaration(right)) => left == right,
            (Self::HashingDeclaration(left), Self::HashingDeclaration(right)) => left == right,
            (Self::ChainFormsDeclaration(left), Self::ChainFormsDeclaration(right)) => {
                left == right
            }
            (Self::KemDeclaration(left), Self::KemDeclaration(right)) => left == right,
            (Self::EnvelopeDeclaration(left), Self::EnvelopeDeclaration(right)) => left == right,
            (Self::Entropy(left), Self::Entropy(right)) => left == right,
            (Self::Hashing(left), Self::Hashing(right)) => {
                left.disposition() == right.disposition()
                    && HashingError::cause(left) == HashingError::cause(right)
                    && left.unconsumed_single_use_inputs().len()
                        == right.unconsumed_single_use_inputs().len()
                    && left
                        .unconsumed_single_use_inputs()
                        .iter()
                        .zip(right.unconsumed_single_use_inputs().iter())
                        .all(|(lhs, rhs)| lhs.form_descriptor() == rhs.form_descriptor())
            }
            (Self::ChainForms(left), Self::ChainForms(right)) => {
                left.disposition() == right.disposition()
                    && left.context() == right.context()
                    && left.refusal_detail() == right.refusal_detail()
                    && left.member_source().is_some() == right.member_source().is_some()
                    && left.unconsumed_single_use_inputs().len()
                        == right.unconsumed_single_use_inputs().len()
                    && left
                        .unconsumed_single_use_inputs()
                        .iter()
                        .zip(right.unconsumed_single_use_inputs().iter())
                        .all(|(lhs, rhs)| {
                            lhs.kind() == rhs.kind()
                                && lhs.single_use_form_descriptor()
                                    == rhs.single_use_form_descriptor()
                                && lhs.signed_intent_form_descriptor()
                                    == rhs.signed_intent_form_descriptor()
                                && lhs.claim_voucher_form_descriptor()
                                    == rhs.claim_voucher_form_descriptor()
                        })
            }
            (Self::Kem(left), Self::Kem(right)) => {
                left.disposition() == right.disposition()
                    && KemError::cause(left) == KemError::cause(right)
                    && left.unconsumed_single_use().map(|input| {
                        (
                            input.kind(),
                            input.credential_form(),
                            input.identity_scope(),
                            input.single_use_scope(),
                        )
                    }) == right.unconsumed_single_use().map(|input| {
                        (
                            input.kind(),
                            input.credential_form(),
                            input.identity_scope(),
                            input.single_use_scope(),
                        )
                    })
            }
            (Self::Envelope(left), Self::Envelope(right)) => left == right,
            (
                Self::SlotEncoding {
                    operation: left_op,
                    slot: left_slot,
                    reason: left_reason,
                },
                Self::SlotEncoding {
                    operation: right_op,
                    slot: right_slot,
                    reason: right_reason,
                },
            ) => left_op == right_op && left_slot == right_slot && left_reason == right_reason,
            (
                Self::CrossSlotInvariant {
                    operation: left_op,
                    relation: left_rel,
                },
                Self::CrossSlotInvariant {
                    operation: right_op,
                    relation: right_rel,
                },
            ) => left_op == right_op && left_rel == right_rel,
            (
                Self::MaskingEntropyWidth {
                    operation: left_op,
                    expected_byte_length: left_exp,
                    actual_byte_length: left_act,
                },
                Self::MaskingEntropyWidth {
                    operation: right_op,
                    expected_byte_length: right_exp,
                    actual_byte_length: right_act,
                },
            ) => left_op == right_op && left_exp == right_exp && left_act == right_act,
            (
                Self::ProvingArithmetic {
                    operation: left_op,
                    stage: left_stage,
                },
                Self::ProvingArithmetic {
                    operation: right_op,
                    stage: right_stage,
                },
            ) => left_op == right_op && left_stage == right_stage,
            (
                Self::VerificationFailed { stage: left_stage },
                Self::VerificationFailed { stage: right_stage },
            ) => left_stage == right_stage,
            (
                Self::CollaboratorOutputMismatch {
                    operation: left_op,
                    role: left_role,
                },
                Self::CollaboratorOutputMismatch {
                    operation: right_op,
                    role: right_role,
                },
            ) => left_op == right_op && left_role == right_role,
            (
                Self::Declaration(_)
                | Self::ProofDeclaration(_)
                | Self::EntropyDeclaration(_)
                | Self::HashingDeclaration(_)
                | Self::ChainFormsDeclaration(_)
                | Self::KemDeclaration(_)
                | Self::EnvelopeDeclaration(_)
                | Self::Entropy(_)
                | Self::Hashing(_)
                | Self::ChainForms(_)
                | Self::Kem(_)
                | Self::Envelope(_)
                | Self::SlotEncoding { .. }
                | Self::CrossSlotInvariant { .. }
                | Self::MaskingEntropyWidth { .. }
                | Self::ProvingArithmetic { .. }
                | Self::VerificationFailed { .. }
                | Self::CollaboratorOutputMismatch { .. },
                _,
            ) => false,
        }
    }
}

impl Eq for SchnorrBls12_381ArkworksError {}

impl fmt::Display for SchnorrBls12_381ArkworksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let member = DeliveryProofIdentifier::SchnorrBls12_381Arkworks.name();
        match self {
            Self::Declaration(inner) => write!(f, "{member} declaration error: {inner}"),
            Self::ProofDeclaration(inner) => write!(f, "{member} proof declaration error: {inner}"),
            Self::EntropyDeclaration(inner) => {
                write!(f, "{member} entropy declaration error: {inner}")
            }
            Self::HashingDeclaration(inner) => {
                write!(f, "{member} hashing declaration error: {inner}")
            }
            Self::ChainFormsDeclaration(inner) => {
                write!(f, "{member} chain_forms declaration error: {inner}")
            }
            Self::KemDeclaration(inner) => write!(f, "{member} kem declaration error: {inner}"),
            Self::EnvelopeDeclaration(inner) => {
                write!(f, "{member} envelope declaration error: {inner}")
            }
            Self::Entropy(inner) => write!(
                f,
                "{member} entropy collaborator ({}) error: {inner}",
                EntropyIdentifier::Os.name()
            ),
            Self::Hashing(inner) => write!(
                f,
                "{member} hashing collaborator ({}) error: {inner}",
                HashingIdentifier::CtMerkle.name()
            ),
            Self::ChainForms(inner) => write!(
                f,
                "{member} chain_forms collaborator ({}) error: {inner}",
                ChainFormsIdentifier::Evm.name()
            ),
            Self::Kem(inner) => write!(
                f,
                "{member} kem collaborator ({}) error: {inner}",
                KemIdentifier::Bb1Bls12_381Arkworks.name()
            ),
            Self::Envelope(inner) => write!(
                f,
                "{member} envelope collaborator ({}) error: {inner}",
                EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()
            ),
            Self::SlotEncoding {
                operation,
                slot,
                reason,
            } => write!(
                f,
                "{member} {} slot_encoding refusal on {}: {}",
                operation.name(),
                slot.name(),
                reason.name()
            ),
            Self::CrossSlotInvariant {
                operation,
                relation,
            } => write!(
                f,
                "{member} {} cross_slot_invariant refusal: {}",
                operation.name(),
                relation.name()
            ),
            Self::MaskingEntropyWidth {
                operation,
                expected_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "{member} {} masking_entropy_width refusal: expected {expected_byte_length} bytes, actual {actual_byte_length} bytes",
                operation.name()
            ),
            Self::ProvingArithmetic { operation, stage } => write!(
                f,
                "{member} {} proving_arithmetic refusal at {}",
                operation.name(),
                stage.name()
            ),
            Self::VerificationFailed { stage } => {
                write!(f, "{member} verification_failed at {}", stage.name())
            }
            Self::CollaboratorOutputMismatch { operation, role } => write!(
                f,
                "{member} {} collaborator_output_mismatch on {}",
                operation.name(),
                role.name()
            ),
        }
    }
}

impl Error for SchnorrBls12_381ArkworksError {
    fn source(&self) -> Option<DeliveryProofStdErrorRef<'_>> {
        match self {
            Self::Declaration(inner) => Some(&**inner),
            Self::ProofDeclaration(inner) => Some(&**inner),
            Self::EntropyDeclaration(inner) => Some(&**inner),
            Self::HashingDeclaration(inner) => Some(&**inner),
            Self::ChainFormsDeclaration(inner) => Some(&**inner),
            Self::KemDeclaration(inner) => Some(&**inner),
            Self::EnvelopeDeclaration(inner) => Some(&**inner),
            Self::Entropy(inner) => Some(&**inner),
            Self::Hashing(inner) => Some(&**inner),
            Self::ChainForms(inner) => Some(&**inner),
            Self::Kem(inner) => Some(&**inner),
            Self::Envelope(inner) => Some(&**inner),
            Self::SlotEncoding { .. }
            | Self::CrossSlotInvariant { .. }
            | Self::MaskingEntropyWidth { .. }
            | Self::ProvingArithmetic { .. }
            | Self::VerificationFailed { .. }
            | Self::CollaboratorOutputMismatch { .. } => None,
        }
    }
}
