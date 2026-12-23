//! `std::error::Error::source` chaining, unconditional `PartialEq`/`Eq` semantics, and secret-free `Debug`/`Display` implementations for [`super`] (`CR-03`, `X33`).

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use signature_port::declaration::{SigningKeyFormDescriptor, SingleUseSigningMaterial};

use crate::declaration::{
    SECP256K1_ACCEPTED_PUBLIC_KEY_WIDTHS, SECP256K1_MEMBER_IDENTIFIER,
    SECP256K1_SIGNATURE_BYTE_MAX, SECP256K1_SIGNATURE_BYTE_MIN, SECP256K1_SIGNING_KEY_SCALAR_BYTES,
};

use super::interface::{
    Secp256k1Error, Secp256k1ErrorCause, Secp256k1ErrorClassification, Secp256k1ErrorParams,
    Secp256k1ReceiptRefusalOperation, Secp256k1ReceiptRefusalParams, Secp256k1SignReason,
    Secp256k1VerifyReason,
};

fn unconsumed_signing_material_eq(
    left: &Option<SingleUseSigningMaterial>,
    right: &Option<SingleUseSigningMaterial>,
) -> bool {
    if left.as_ref().map(SingleUseSigningMaterial::form_descriptor)
        != right
            .as_ref()
            .map(SingleUseSigningMaterial::form_descriptor)
    {
        return false;
    }
    #[cfg(any(test, feature = "test-support"))]
    {
        left == right
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        true
    }
}

impl PartialEq for Secp256k1Error {
    fn eq(&self, other: &Self) -> bool {
        self.cause == other.cause
            && unconsumed_signing_material_eq(
                &self.unconsumed_signing_material,
                &other.unconsumed_signing_material,
            )
    }
}

impl Eq for Secp256k1Error {}

impl Error for Secp256k1SignReason {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SigningKeyReceipt(source)
            | Self::MessageReceipt(source)
            | Self::SingleUseCustody(source)
            | Self::SignatureProduct(source) => Some(source),
            Self::PqRotationAndMigrationAuthorityDenied { .. }
            | Self::DisallowedLayerOrContextPolicy { .. }
            | Self::DomainContextOutsideDeclaredBounds { .. }
            | Self::DisallowedSignerKeyCommitment
            | Self::InvalidSigningKeyScalar { .. }
            | Self::SigningKeyCommitmentMismatch
            | Self::DeterministicSigningRefused => None,
        }
    }
}

impl Error for Secp256k1VerifyReason {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::VerifyingKeyReceipt(source)
            | Self::MessageReceipt(source)
            | Self::DigitalSignatureReceipt(source)
            | Self::VerificationProduct(source) => Some(source),
            Self::PqRotationAndMigrationAuthorityDenied { .. }
            | Self::DisallowedLayerOrContextPolicy { .. }
            | Self::DomainContextOutsideDeclaredBounds { .. }
            | Self::DisallowedSignerKeyCommitment
            | Self::SignerKeyCommitmentMismatch
            | Self::SignatureLayerOrContextMismatch { .. }
            | Self::InvalidVerifyingKeyEncoding { .. }
            | Self::VerifyingKeyCommitmentMismatch
            | Self::InvalidSignatureEncoding { .. }
            | Self::NonCanonicalHighSSignature
            | Self::VerificationRejected => None,
        }
    }
}

impl Error for Secp256k1ErrorCause {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Sign(reason) => reason.source(),
            Self::Verify(reason) => reason.source(),
        }
    }
}

impl Error for Secp256k1Error {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.cause.source()
    }
}

impl Display for Secp256k1SignReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SigningKeyReceipt(source) => {
                write!(f, "signing_key receipt decode failed: {source}")
            }
            Self::MessageReceipt(source) => {
                write!(f, "message_transcript receipt decode failed: {source}")
            }
            Self::PqRotationAndMigrationAuthorityDenied { layer_role } => write!(
                f,
                "{} has zero rotation or migration authority on layer {}",
                SECP256K1_MEMBER_IDENTIFIER.name(),
                layer_role.name(),
            ),
            Self::DisallowedLayerOrContextPolicy {
                layer_role,
                context_policy,
            } => write!(
                f,
                "{} refuses layer {} under context policy {}",
                SECP256K1_MEMBER_IDENTIFIER.name(),
                layer_role.name(),
                context_policy.name(),
            ),
            Self::DomainContextOutsideDeclaredBounds {
                declared_bounds,
                actual_bytes,
            } => write!(
                f,
                "domain_context byte length {actual_bytes} falls outside declared bounds {}..={}",
                declared_bounds.min_bytes(),
                declared_bounds.max_bytes(),
            ),
            Self::DisallowedSignerKeyCommitment => {
                write!(
                    f,
                    "{} signing key commitment is disallowed by stage exclusions",
                    SECP256K1_MEMBER_IDENTIFIER.name(),
                )
            }
            Self::InvalidSigningKeyScalar { actual_bytes } => write!(
                f,
                "{} signing key scalar refused (expected {SECP256K1_SIGNING_KEY_SCALAR_BYTES}-byte non-zero scalar below curve order, observed {actual_bytes} bytes)",
                SECP256K1_MEMBER_IDENTIFIER.name(),
            ),
            Self::SigningKeyCommitmentMismatch => write!(
                f,
                "{} derived public key disagrees with declared signing key commitment",
                SECP256K1_MEMBER_IDENTIFIER.name(),
            ),
            Self::DeterministicSigningRefused => write!(
                f,
                "{} deterministic RFC 6979 signing refused ahead of output emission",
                SECP256K1_MEMBER_IDENTIFIER.name(),
            ),
            Self::SingleUseCustody(source) => {
                write!(f, "single-use signing material commit failed: {source}")
            }
            Self::SignatureProduct(source) => {
                write!(f, "digital signature product encoding failed: {source}")
            }
        }
    }
}

impl Display for Secp256k1VerifyReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VerifyingKeyReceipt(source) => {
                write!(f, "verifying_key receipt decode failed: {source}")
            }
            Self::MessageReceipt(source) => {
                write!(f, "message_transcript receipt decode failed: {source}")
            }
            Self::DigitalSignatureReceipt(source) => {
                write!(f, "digital_signature receipt decode failed: {source}")
            }
            Self::PqRotationAndMigrationAuthorityDenied { layer_role } => write!(
                f,
                "{} has zero rotation or migration authority on layer {}",
                SECP256K1_MEMBER_IDENTIFIER.name(),
                layer_role.name(),
            ),
            Self::DisallowedLayerOrContextPolicy {
                layer_role,
                context_policy,
            } => write!(
                f,
                "{} refuses layer {} under context policy {}",
                SECP256K1_MEMBER_IDENTIFIER.name(),
                layer_role.name(),
                context_policy.name(),
            ),
            Self::DomainContextOutsideDeclaredBounds {
                declared_bounds,
                actual_bytes,
            } => write!(
                f,
                "domain_context byte length {actual_bytes} falls outside declared bounds {}..={}",
                declared_bounds.min_bytes(),
                declared_bounds.max_bytes(),
            ),
            Self::DisallowedSignerKeyCommitment => write!(
                f,
                "{} verifying key commitment is disallowed by stage exclusions",
                SECP256K1_MEMBER_IDENTIFIER.name(),
            ),
            Self::SignerKeyCommitmentMismatch => write!(
                f,
                "{} signature signer key commitment disagrees with verifying key commitment",
                SECP256K1_MEMBER_IDENTIFIER.name(),
            ),
            Self::SignatureLayerOrContextMismatch {
                message_layer_role,
                signature_layer_role,
                message_context_policy,
                signature_context_policy,
            } => write!(
                f,
                "signature metadata (layer={}, context_policy={}) disagrees with message transcript (layer={}, context_policy={})",
                signature_layer_role.name(),
                signature_context_policy.name(),
                message_layer_role.name(),
                message_context_policy.name(),
            ),
            Self::InvalidVerifyingKeyEncoding { actual_bytes } => write!(
                f,
                "{} verifying key encoding refused (accepted widths {:?}, observed {actual_bytes} bytes)",
                SECP256K1_MEMBER_IDENTIFIER.name(),
                SECP256K1_ACCEPTED_PUBLIC_KEY_WIDTHS,
            ),
            Self::VerifyingKeyCommitmentMismatch => write!(
                f,
                "{} verifying key bytes disagree with declared verifying key commitment",
                SECP256K1_MEMBER_IDENTIFIER.name(),
            ),
            Self::InvalidSignatureEncoding { actual_bytes } => write!(
                f,
                "{} signature encoding refused (accepted byte bounds {SECP256K1_SIGNATURE_BYTE_MIN}..={SECP256K1_SIGNATURE_BYTE_MAX}, observed {actual_bytes} bytes)",
                SECP256K1_MEMBER_IDENTIFIER.name(),
            ),
            Self::NonCanonicalHighSSignature => write!(
                f,
                "{} refused non-canonical malleable high-s ECDSA signature",
                SECP256K1_MEMBER_IDENTIFIER.name(),
            ),
            Self::VerificationRejected => write!(
                f,
                "{} cryptographic signature verification rejected",
                SECP256K1_MEMBER_IDENTIFIER.name(),
            ),
            Self::VerificationProduct(source) => {
                write!(f, "verification receipt product encoding failed: {source}")
            }
        }
    }
}

impl Display for Secp256k1ErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sign(reason) => write!(f, "{}: {reason}", self.operation().name()),
            Self::Verify(reason) => write!(f, "{}: {reason}", self.operation().name()),
        }
    }
}

impl Display for Secp256k1Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} ({}",
            self.member_identifier().name(),
            self.pre_effect_disposition().name(),
            self.operation().name(),
        )?;
        match &self.unconsumed_signing_material {
            Some(material) => write!(
                f,
                ", unconsumed_signing_material={}): {}",
                material.form_descriptor().name(),
                self.cause,
            ),
            None => write!(f, ", unconsumed_signing_material=none): {}", self.cause),
        }
    }
}

impl Debug for Secp256k1ErrorClassification {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sign {
                reason,
                unconsumed_signing_material,
            } => f
                .debug_struct("Secp256k1ErrorClassification::Sign")
                .field("reason", reason)
                .field(
                    "unconsumed_signing_key_form",
                    &unconsumed_signing_material
                        .as_ref()
                        .map(|material| material.form_descriptor().name()),
                )
                .field("unconsumed_signing_material", unconsumed_signing_material)
                .finish(),
            Self::Verify { reason } => f
                .debug_struct("Secp256k1ErrorClassification::Verify")
                .field("reason", reason)
                .finish(),
        }
    }
}

impl Debug for Secp256k1ErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secp256k1ErrorParams")
            .field("classification", &self.classification)
            .finish()
    }
}

impl Debug for Secp256k1ReceiptRefusalOperation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sign {
                unconsumed_signing_material,
            } => f
                .debug_struct("Secp256k1ReceiptRefusalOperation::Sign")
                .field(
                    "unconsumed_signing_key_form",
                    &unconsumed_signing_material
                        .as_ref()
                        .map(|material| material.form_descriptor().name()),
                )
                .field("unconsumed_signing_material", unconsumed_signing_material)
                .finish(),
            Self::Verify => f.write_str("Secp256k1ReceiptRefusalOperation::Verify"),
        }
    }
}

impl Debug for Secp256k1ReceiptRefusalParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secp256k1ReceiptRefusalParams")
            .field("refusal", &format_args!("{}", self.refusal))
            .field("stage_idempotency_key", &self.stage_idempotency_key)
            .field("operation", &self.operation)
            .finish()
    }
}

impl Debug for Secp256k1Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secp256k1Error")
            .field("member_identifier", &self.member_identifier().name())
            .field("operation", &self.operation().name())
            .field(
                "pre_effect_disposition",
                &self.pre_effect_disposition().name(),
            )
            .field("cause", &self.cause)
            .field(
                "unconsumed_signing_key_form",
                &self
                    .unconsumed_signing_key_form()
                    .map(SigningKeyFormDescriptor::name),
            )
            .field(
                "unconsumed_signing_material",
                &self.unconsumed_signing_material,
            )
            .finish()
    }
}
