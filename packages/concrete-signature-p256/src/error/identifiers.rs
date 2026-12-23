//! Closed-set `ALL` arrays, canonical lowercase snake-case `name` projections, and exhaustive
//! operation/kind/receipt-slot projections for [`super`] (`CR-03`, `LC08`).

use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    SignatureInputSlot, SignatureOperationKind, SignatureSignInputSlot, SignatureVerifyInputSlot,
};

use super::interface::{
    P256ErrorKind, P256ErrorReason, P256SignDeclarationStage, P256SignErrorReason,
    P256VerifyDeclarationStage, P256VerifyErrorReason,
};

impl P256SignDeclarationStage {
    /// Complete ordered array of all four `Sign`-scoped declaration stages in strictly ascending
    /// derived `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::SigningKeyReceiptDecode,
        Self::MessageReceiptDecode,
        Self::DigitalSignatureOutputEncode,
        Self::SingleUseMaterialCommit,
    ];

    /// Total canonical lowercase snake-case spelling for secret-free diagnostics and `tracing`
    /// fields (`CR-03`, `LC08`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SigningKeyReceiptDecode => "signing_key_receipt_decode",
            Self::MessageReceiptDecode => "message_receipt_decode",
            Self::DigitalSignatureOutputEncode => "digital_signature_output_encode",
            Self::SingleUseMaterialCommit => "single_use_material_commit",
        }
    }
}

impl P256VerifyDeclarationStage {
    /// Complete ordered array of all four `Verify`-scoped declaration stages in strictly ascending
    /// derived `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::VerifyingKeyReceiptDecode,
        Self::MessageReceiptDecode,
        Self::DigitalSignatureReceiptDecode,
        Self::VerificationOutputEncode,
    ];

    /// Total canonical lowercase snake-case spelling for secret-free diagnostics and `tracing`
    /// fields (`CR-03`, `LC08`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::VerifyingKeyReceiptDecode => "verifying_key_receipt_decode",
            Self::MessageReceiptDecode => "message_receipt_decode",
            Self::DigitalSignatureReceiptDecode => "digital_signature_receipt_decode",
            Self::VerificationOutputEncode => "verification_output_encode",
        }
    }
}

impl P256ErrorKind {
    /// Complete ordered array of all thirteen closed failure kinds in strictly ascending derived
    /// `Ord` order.
    pub const ALL: [Self; 13] = [
        Self::SignatureAcceptance,
        Self::SignatureDeclaration,
        Self::DomainContextOutsideStageBounds,
        Self::ExcludedKeyCommitment,
        Self::InvalidSigningKeyScalar,
        Self::SigningKeyCommitmentMismatch,
        Self::SigningFailed,
        Self::InvalidVerifyingKeyEncoding,
        Self::VerifyingKeyCommitmentMismatch,
        Self::SignerKeyCommitmentMismatch,
        Self::SignatureLayerOrContextMismatch,
        Self::InvalidSignatureEncoding,
        Self::VerificationFailed,
    ];

    /// Total canonical lowercase snake-case spelling for secret-free diagnostics and `tracing`
    /// fields (`CR-03`, `LC08`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SignatureAcceptance => "signature_acceptance",
            Self::SignatureDeclaration => "signature_declaration",
            Self::DomainContextOutsideStageBounds => "domain_context_outside_stage_bounds",
            Self::ExcludedKeyCommitment => "excluded_key_commitment",
            Self::InvalidSigningKeyScalar => "invalid_signing_key_scalar",
            Self::SigningKeyCommitmentMismatch => "signing_key_commitment_mismatch",
            Self::SigningFailed => "signing_failed",
            Self::InvalidVerifyingKeyEncoding => "invalid_verifying_key_encoding",
            Self::VerifyingKeyCommitmentMismatch => "verifying_key_commitment_mismatch",
            Self::SignerKeyCommitmentMismatch => "signer_key_commitment_mismatch",
            Self::SignatureLayerOrContextMismatch => "signature_layer_or_context_mismatch",
            Self::InvalidSignatureEncoding => "invalid_signature_encoding",
            Self::VerificationFailed => "verification_failed",
        }
    }
}

pub(super) const fn sign_acceptance_refusal_slot(
    refusal: &SignatureCompositionRefusal,
) -> SignatureSignInputSlot {
    match refusal {
        SignatureCompositionRefusal::CollaboratorSetMismatch { .. }
        | SignatureCompositionRefusal::OperationMismatch { .. }
        | SignatureCompositionRefusal::SigningKeySchemeOrIsolationMismatch { .. }
        | SignatureCompositionRefusal::SigningKeyMaterialKindMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedSigningKeyForm { .. }
        | SignatureCompositionRefusal::MemoryOnlySigningCustodyForbidden { .. }
        | SignatureCompositionRefusal::InvalidSingleUseSigningScope { .. }
        | SignatureCompositionRefusal::InvalidSingleUseSigningPayloadKind { .. }
        | SignatureCompositionRefusal::SigningCustodyDescriptorMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedVerifyingKeyForm { .. }
        | SignatureCompositionRefusal::UnacceptedDigitalSignatureForm { .. }
        | SignatureCompositionRefusal::ZeroProvenanceCommitment
        | SignatureCompositionRefusal::TooManyProvenanceCommitments { .. }
        | SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch { .. }
        | SignatureCompositionRefusal::MissingCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::UnexpectedCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::DuplicateCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden { .. } => {
            SignatureSignInputSlot::SigningKey
        }
        SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied { .. }
        | SignatureCompositionRefusal::SchemeDisallowedForLayer { .. }
        | SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme { .. }
        | SignatureCompositionRefusal::MessageLayerOrContextMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedMessageForm { .. }
        | SignatureCompositionRefusal::IncompatibleProtocolFormBinding { .. } => {
            SignatureSignInputSlot::MessageTranscript
        }
    }
}

pub(super) const fn verify_acceptance_refusal_slot(
    refusal: &SignatureCompositionRefusal,
) -> SignatureVerifyInputSlot {
    match refusal {
        SignatureCompositionRefusal::CollaboratorSetMismatch { .. }
        | SignatureCompositionRefusal::OperationMismatch { .. }
        | SignatureCompositionRefusal::SigningKeySchemeOrIsolationMismatch { .. }
        | SignatureCompositionRefusal::SigningKeyMaterialKindMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedSigningKeyForm { .. }
        | SignatureCompositionRefusal::MemoryOnlySigningCustodyForbidden { .. }
        | SignatureCompositionRefusal::InvalidSingleUseSigningScope { .. }
        | SignatureCompositionRefusal::InvalidSingleUseSigningPayloadKind { .. }
        | SignatureCompositionRefusal::SigningCustodyDescriptorMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedVerifyingKeyForm { .. }
        | SignatureCompositionRefusal::ZeroProvenanceCommitment
        | SignatureCompositionRefusal::TooManyProvenanceCommitments { .. }
        | SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch { .. }
        | SignatureCompositionRefusal::MissingCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::UnexpectedCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::DuplicateCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden { .. } => {
            SignatureVerifyInputSlot::VerifyingKey
        }
        SignatureCompositionRefusal::UnacceptedDigitalSignatureForm { .. } => {
            SignatureVerifyInputSlot::DigitalSignature
        }
        SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied { .. }
        | SignatureCompositionRefusal::SchemeDisallowedForLayer { .. }
        | SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme { .. }
        | SignatureCompositionRefusal::MessageLayerOrContextMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedMessageForm { .. }
        | SignatureCompositionRefusal::IncompatibleProtocolFormBinding { .. } => {
            SignatureVerifyInputSlot::MessageTranscript
        }
    }
}

impl P256SignErrorReason {
    /// Projects the compact secret-free [`P256ErrorKind`] for this `Sign` failure reason (`CR-03`,
    /// `LC08`).
    #[must_use]
    pub const fn kind(&self) -> P256ErrorKind {
        match self {
            Self::SignatureAcceptance(_) => P256ErrorKind::SignatureAcceptance,
            Self::SignatureDeclaration { .. } => P256ErrorKind::SignatureDeclaration,
            Self::DomainContextOutsideStageBounds { .. } => {
                P256ErrorKind::DomainContextOutsideStageBounds
            }
            Self::ExcludedKeyCommitment => P256ErrorKind::ExcludedKeyCommitment,
            Self::InvalidSigningKeyScalar => P256ErrorKind::InvalidSigningKeyScalar,
            Self::SigningKeyCommitmentMismatch => P256ErrorKind::SigningKeyCommitmentMismatch,
            Self::SigningFailed => P256ErrorKind::SigningFailed,
        }
    }

    /// Maps pre-decode [`Self::SignatureAcceptance`] exhaustively across all `24`
    /// [`SignatureCompositionRefusal`] variants to its [`SignatureSignInputSlot`], returning
    /// `None` on every post-acceptance reason (`CR-03`, `LC08`).
    #[must_use]
    pub const fn receipt_refusal_slot(&self) -> Option<SignatureSignInputSlot> {
        match self {
            Self::SignatureAcceptance(refusal) => Some(sign_acceptance_refusal_slot(refusal)),
            Self::SignatureDeclaration { .. }
            | Self::DomainContextOutsideStageBounds { .. }
            | Self::ExcludedKeyCommitment
            | Self::InvalidSigningKeyScalar
            | Self::SigningKeyCommitmentMismatch
            | Self::SigningFailed => None,
        }
    }
}

impl P256VerifyErrorReason {
    /// Projects the compact secret-free [`P256ErrorKind`] for this `Verify` failure reason
    /// (`CR-03`, `LC08`).
    #[must_use]
    pub const fn kind(&self) -> P256ErrorKind {
        match self {
            Self::SignatureAcceptance(_) => P256ErrorKind::SignatureAcceptance,
            Self::SignatureDeclaration { .. } => P256ErrorKind::SignatureDeclaration,
            Self::DomainContextOutsideStageBounds { .. } => {
                P256ErrorKind::DomainContextOutsideStageBounds
            }
            Self::ExcludedKeyCommitment => P256ErrorKind::ExcludedKeyCommitment,
            Self::InvalidVerifyingKeyEncoding => P256ErrorKind::InvalidVerifyingKeyEncoding,
            Self::VerifyingKeyCommitmentMismatch => P256ErrorKind::VerifyingKeyCommitmentMismatch,
            Self::SignerKeyCommitmentMismatch => P256ErrorKind::SignerKeyCommitmentMismatch,
            Self::SignatureLayerOrContextMismatch { .. } => {
                P256ErrorKind::SignatureLayerOrContextMismatch
            }
            Self::InvalidSignatureEncoding => P256ErrorKind::InvalidSignatureEncoding,
            Self::VerificationFailed => P256ErrorKind::VerificationFailed,
        }
    }

    /// Maps pre-decode [`Self::SignatureAcceptance`] exhaustively across all `24`
    /// [`SignatureCompositionRefusal`] variants to its [`SignatureVerifyInputSlot`], returning
    /// `None` on every post-acceptance reason (`CR-03`, `LC08`).
    #[must_use]
    pub const fn receipt_refusal_slot(&self) -> Option<SignatureVerifyInputSlot> {
        match self {
            Self::SignatureAcceptance(refusal) => Some(verify_acceptance_refusal_slot(refusal)),
            Self::SignatureDeclaration { .. }
            | Self::DomainContextOutsideStageBounds { .. }
            | Self::ExcludedKeyCommitment
            | Self::InvalidVerifyingKeyEncoding
            | Self::VerifyingKeyCommitmentMismatch
            | Self::SignerKeyCommitmentMismatch
            | Self::SignatureLayerOrContextMismatch { .. }
            | Self::InvalidSignatureEncoding
            | Self::VerificationFailed => None,
        }
    }
}

impl P256ErrorReason {
    /// Projects [`SignatureOperationKind::Sign`] or [`SignatureOperationKind::Verify`] (`CR-03`,
    /// `LC08`).
    #[must_use]
    pub const fn operation(&self) -> SignatureOperationKind {
        match self {
            Self::Sign(_) => SignatureOperationKind::Sign,
            Self::Verify(_) => SignatureOperationKind::Verify,
        }
    }

    /// Projects the compact secret-free [`P256ErrorKind`] for `self` (`CR-03`, `LC08`).
    #[must_use]
    pub const fn kind(&self) -> P256ErrorKind {
        match self {
            Self::Sign(reason) => reason.kind(),
            Self::Verify(reason) => reason.kind(),
        }
    }

    /// Projects the widened [`SignatureInputSlot`] on pre-decode `SignatureAcceptance` reasons via
    /// `into_input_slot`, returning `None` on every post-acceptance reason (`CR-03`, `LC08`).
    #[must_use]
    pub const fn receipt_refusal_slot(&self) -> Option<SignatureInputSlot> {
        match self {
            Self::Sign(reason) => match reason.receipt_refusal_slot() {
                Some(slot) => Some(slot.into_input_slot()),
                None => None,
            },
            Self::Verify(reason) => match reason.receipt_refusal_slot() {
                Some(slot) => Some(slot.into_input_slot()),
                None => None,
            },
        }
    }
}
