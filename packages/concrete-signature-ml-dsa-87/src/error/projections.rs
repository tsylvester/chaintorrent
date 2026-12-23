//! Callee-error reference accessors on [`MlDsa87Error`] preserving inner collaborator, idempotency-primitive, declaration, and acceptance errors unchanged (`CR-03`).

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use entropy_port::acceptance::EntropyCompositionRefusal;
use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::EntropyError;
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::SignatureDeclarationError;

use super::interface::{MlDsa87Error, MlDsa87ErrorReason};

impl MlDsa87Error {
    /// Borrows the preserved inner [`EntropyError`] when `self.reason()` is `Entropy`.
    #[must_use]
    pub const fn entropy_error(&self) -> Option<&EntropyError> {
        match &self.reason {
            MlDsa87ErrorReason::Entropy(inner) => Some(inner),
            MlDsa87ErrorReason::IdempotencyPrimitive(_)
            | MlDsa87ErrorReason::EntropyDeclaration(_)
            | MlDsa87ErrorReason::EntropyAcceptance(_)
            | MlDsa87ErrorReason::SignatureDeclaration(_)
            | MlDsa87ErrorReason::SignatureAcceptance(_)
            | MlDsa87ErrorReason::UnexpectedEntropyDrawForm { .. }
            | MlDsa87ErrorReason::EntropyDrawByteWidth { .. }
            | MlDsa87ErrorReason::DisallowedLayerRole { .. }
            | MlDsa87ErrorReason::DisallowedMessageForm { .. }
            | MlDsa87ErrorReason::DisallowedSigningKeyForm { .. }
            | MlDsa87ErrorReason::DisallowedVerifyingKeyForm { .. }
            | MlDsa87ErrorReason::DisallowedDigitalSignatureForm { .. }
            | MlDsa87ErrorReason::SigningKeyByteWidth { .. }
            | MlDsa87ErrorReason::MalformedExpandedSigningKey { .. }
            | MlDsa87ErrorReason::VerifyingKeyByteWidth { .. }
            | MlDsa87ErrorReason::MalformedVerifyingKey
            | MlDsa87ErrorReason::DomainContextLengthOutOfBounds { .. }
            | MlDsa87ErrorReason::HedgedSigningRejected { .. }
            | MlDsa87ErrorReason::SignatureByteWidth { .. }
            | MlDsa87ErrorReason::CryptographicVerificationFailed { .. }
            | MlDsa87ErrorReason::KeyCommitmentMismatch { .. } => None,
        }
    }

    /// Borrows the preserved inner [`IdempotencyPrimitiveError`] when `self.reason()` is `IdempotencyPrimitive`.
    #[must_use]
    pub const fn idempotency_primitive_error(&self) -> Option<&IdempotencyPrimitiveError> {
        match &self.reason {
            MlDsa87ErrorReason::IdempotencyPrimitive(inner) => Some(inner),
            MlDsa87ErrorReason::Entropy(_)
            | MlDsa87ErrorReason::EntropyDeclaration(_)
            | MlDsa87ErrorReason::EntropyAcceptance(_)
            | MlDsa87ErrorReason::SignatureDeclaration(_)
            | MlDsa87ErrorReason::SignatureAcceptance(_)
            | MlDsa87ErrorReason::UnexpectedEntropyDrawForm { .. }
            | MlDsa87ErrorReason::EntropyDrawByteWidth { .. }
            | MlDsa87ErrorReason::DisallowedLayerRole { .. }
            | MlDsa87ErrorReason::DisallowedMessageForm { .. }
            | MlDsa87ErrorReason::DisallowedSigningKeyForm { .. }
            | MlDsa87ErrorReason::DisallowedVerifyingKeyForm { .. }
            | MlDsa87ErrorReason::DisallowedDigitalSignatureForm { .. }
            | MlDsa87ErrorReason::SigningKeyByteWidth { .. }
            | MlDsa87ErrorReason::MalformedExpandedSigningKey { .. }
            | MlDsa87ErrorReason::VerifyingKeyByteWidth { .. }
            | MlDsa87ErrorReason::MalformedVerifyingKey
            | MlDsa87ErrorReason::DomainContextLengthOutOfBounds { .. }
            | MlDsa87ErrorReason::HedgedSigningRejected { .. }
            | MlDsa87ErrorReason::SignatureByteWidth { .. }
            | MlDsa87ErrorReason::CryptographicVerificationFailed { .. }
            | MlDsa87ErrorReason::KeyCommitmentMismatch { .. } => None,
        }
    }

    /// Borrows the preserved inner [`EntropyDeclarationError`] when `self.reason()` is `EntropyDeclaration`.
    #[must_use]
    pub const fn entropy_declaration_error(&self) -> Option<&EntropyDeclarationError> {
        match &self.reason {
            MlDsa87ErrorReason::EntropyDeclaration(inner) => Some(inner),
            MlDsa87ErrorReason::Entropy(_)
            | MlDsa87ErrorReason::IdempotencyPrimitive(_)
            | MlDsa87ErrorReason::EntropyAcceptance(_)
            | MlDsa87ErrorReason::SignatureDeclaration(_)
            | MlDsa87ErrorReason::SignatureAcceptance(_)
            | MlDsa87ErrorReason::UnexpectedEntropyDrawForm { .. }
            | MlDsa87ErrorReason::EntropyDrawByteWidth { .. }
            | MlDsa87ErrorReason::DisallowedLayerRole { .. }
            | MlDsa87ErrorReason::DisallowedMessageForm { .. }
            | MlDsa87ErrorReason::DisallowedSigningKeyForm { .. }
            | MlDsa87ErrorReason::DisallowedVerifyingKeyForm { .. }
            | MlDsa87ErrorReason::DisallowedDigitalSignatureForm { .. }
            | MlDsa87ErrorReason::SigningKeyByteWidth { .. }
            | MlDsa87ErrorReason::MalformedExpandedSigningKey { .. }
            | MlDsa87ErrorReason::VerifyingKeyByteWidth { .. }
            | MlDsa87ErrorReason::MalformedVerifyingKey
            | MlDsa87ErrorReason::DomainContextLengthOutOfBounds { .. }
            | MlDsa87ErrorReason::HedgedSigningRejected { .. }
            | MlDsa87ErrorReason::SignatureByteWidth { .. }
            | MlDsa87ErrorReason::CryptographicVerificationFailed { .. }
            | MlDsa87ErrorReason::KeyCommitmentMismatch { .. } => None,
        }
    }

    /// Borrows the preserved inner [`EntropyCompositionRefusal`] when `self.reason()` is `EntropyAcceptance`.
    #[must_use]
    pub const fn entropy_composition_refusal(&self) -> Option<&EntropyCompositionRefusal> {
        match &self.reason {
            MlDsa87ErrorReason::EntropyAcceptance(inner) => Some(inner),
            MlDsa87ErrorReason::Entropy(_)
            | MlDsa87ErrorReason::IdempotencyPrimitive(_)
            | MlDsa87ErrorReason::EntropyDeclaration(_)
            | MlDsa87ErrorReason::SignatureDeclaration(_)
            | MlDsa87ErrorReason::SignatureAcceptance(_)
            | MlDsa87ErrorReason::UnexpectedEntropyDrawForm { .. }
            | MlDsa87ErrorReason::EntropyDrawByteWidth { .. }
            | MlDsa87ErrorReason::DisallowedLayerRole { .. }
            | MlDsa87ErrorReason::DisallowedMessageForm { .. }
            | MlDsa87ErrorReason::DisallowedSigningKeyForm { .. }
            | MlDsa87ErrorReason::DisallowedVerifyingKeyForm { .. }
            | MlDsa87ErrorReason::DisallowedDigitalSignatureForm { .. }
            | MlDsa87ErrorReason::SigningKeyByteWidth { .. }
            | MlDsa87ErrorReason::MalformedExpandedSigningKey { .. }
            | MlDsa87ErrorReason::VerifyingKeyByteWidth { .. }
            | MlDsa87ErrorReason::MalformedVerifyingKey
            | MlDsa87ErrorReason::DomainContextLengthOutOfBounds { .. }
            | MlDsa87ErrorReason::HedgedSigningRejected { .. }
            | MlDsa87ErrorReason::SignatureByteWidth { .. }
            | MlDsa87ErrorReason::CryptographicVerificationFailed { .. }
            | MlDsa87ErrorReason::KeyCommitmentMismatch { .. } => None,
        }
    }

    /// Borrows the preserved inner [`SignatureDeclarationError`] when `self.reason()` is `SignatureDeclaration`.
    #[must_use]
    pub const fn signature_declaration_error(&self) -> Option<&SignatureDeclarationError> {
        match &self.reason {
            MlDsa87ErrorReason::SignatureDeclaration(inner) => Some(inner),
            MlDsa87ErrorReason::Entropy(_)
            | MlDsa87ErrorReason::IdempotencyPrimitive(_)
            | MlDsa87ErrorReason::EntropyDeclaration(_)
            | MlDsa87ErrorReason::EntropyAcceptance(_)
            | MlDsa87ErrorReason::SignatureAcceptance(_)
            | MlDsa87ErrorReason::UnexpectedEntropyDrawForm { .. }
            | MlDsa87ErrorReason::EntropyDrawByteWidth { .. }
            | MlDsa87ErrorReason::DisallowedLayerRole { .. }
            | MlDsa87ErrorReason::DisallowedMessageForm { .. }
            | MlDsa87ErrorReason::DisallowedSigningKeyForm { .. }
            | MlDsa87ErrorReason::DisallowedVerifyingKeyForm { .. }
            | MlDsa87ErrorReason::DisallowedDigitalSignatureForm { .. }
            | MlDsa87ErrorReason::SigningKeyByteWidth { .. }
            | MlDsa87ErrorReason::MalformedExpandedSigningKey { .. }
            | MlDsa87ErrorReason::VerifyingKeyByteWidth { .. }
            | MlDsa87ErrorReason::MalformedVerifyingKey
            | MlDsa87ErrorReason::DomainContextLengthOutOfBounds { .. }
            | MlDsa87ErrorReason::HedgedSigningRejected { .. }
            | MlDsa87ErrorReason::SignatureByteWidth { .. }
            | MlDsa87ErrorReason::CryptographicVerificationFailed { .. }
            | MlDsa87ErrorReason::KeyCommitmentMismatch { .. } => None,
        }
    }

    /// Borrows the preserved inner [`SignatureCompositionRefusal`] when `self.reason()` is `SignatureAcceptance`.
    #[must_use]
    pub const fn signature_composition_refusal(&self) -> Option<&SignatureCompositionRefusal> {
        match &self.reason {
            MlDsa87ErrorReason::SignatureAcceptance(inner) => Some(inner),
            MlDsa87ErrorReason::Entropy(_)
            | MlDsa87ErrorReason::IdempotencyPrimitive(_)
            | MlDsa87ErrorReason::EntropyDeclaration(_)
            | MlDsa87ErrorReason::EntropyAcceptance(_)
            | MlDsa87ErrorReason::SignatureDeclaration(_)
            | MlDsa87ErrorReason::UnexpectedEntropyDrawForm { .. }
            | MlDsa87ErrorReason::EntropyDrawByteWidth { .. }
            | MlDsa87ErrorReason::DisallowedLayerRole { .. }
            | MlDsa87ErrorReason::DisallowedMessageForm { .. }
            | MlDsa87ErrorReason::DisallowedSigningKeyForm { .. }
            | MlDsa87ErrorReason::DisallowedVerifyingKeyForm { .. }
            | MlDsa87ErrorReason::DisallowedDigitalSignatureForm { .. }
            | MlDsa87ErrorReason::SigningKeyByteWidth { .. }
            | MlDsa87ErrorReason::MalformedExpandedSigningKey { .. }
            | MlDsa87ErrorReason::VerifyingKeyByteWidth { .. }
            | MlDsa87ErrorReason::MalformedVerifyingKey
            | MlDsa87ErrorReason::DomainContextLengthOutOfBounds { .. }
            | MlDsa87ErrorReason::HedgedSigningRejected { .. }
            | MlDsa87ErrorReason::SignatureByteWidth { .. }
            | MlDsa87ErrorReason::CryptographicVerificationFailed { .. }
            | MlDsa87ErrorReason::KeyCommitmentMismatch { .. } => None,
        }
    }
}
