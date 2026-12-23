//! Secret-free, vendor-free `Display` formatting and `std::error::Error` source chaining for [`MlDsa87Error`] (`CR-03`).

use std::error::Error;
use std::fmt;

use signature_port::declaration::SignatureIdentifier;

use crate::declaration::{
    ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES, ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES,
    ML_DSA_87_INNER_ENTROPY_DRAW_FORM, ML_DSA_87_INNER_ENTROPY_IDENTIFIER,
    ML_DSA_87_SIGNATURE_BYTE_LENGTH, ML_DSA_87_VERIFYING_KEY_BYTES,
};

use super::interface::{MlDsa87Error, MlDsa87ErrorReason};

impl fmt::Display for MlDsa87Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let member = SignatureIdentifier::MlDsa87.name();
        let kind = self.kind().name();
        let entropy_member = ML_DSA_87_INNER_ENTROPY_IDENTIFIER.name();
        match &self.reason {
            MlDsa87ErrorReason::Entropy(inner) => write!(
                f,
                "{member} error ({kind}) from inner entropy member {entropy_member}: {inner}",
            ),
            MlDsa87ErrorReason::IdempotencyPrimitive(inner) => {
                write!(f, "{member} error ({kind}): {inner}")
            }
            MlDsa87ErrorReason::EntropyDeclaration(inner) => write!(
                f,
                "{member} error ({kind}) for inner entropy member {entropy_member}: {inner}",
            ),
            MlDsa87ErrorReason::EntropyAcceptance(inner) => write!(
                f,
                "{member} error ({kind}) for inner entropy member {entropy_member}: {inner}",
            ),
            MlDsa87ErrorReason::SignatureDeclaration(inner) => {
                write!(f, "{member} error ({kind}): {inner}")
            }
            MlDsa87ErrorReason::SignatureAcceptance(inner) => {
                write!(f, "{member} error ({kind}): {inner}")
            }
            MlDsa87ErrorReason::UnexpectedEntropyDrawForm { actual_form } => write!(
                f,
                "{member} error ({kind}) from inner entropy member {entropy_member}: expected {ML_DSA_87_INNER_ENTROPY_DRAW_FORM}, got {actual_form}",
            ),
            MlDsa87ErrorReason::EntropyDrawByteWidth { actual_bytes } => write!(
                f,
                "{member} error ({kind}) from inner entropy member {entropy_member}: expected {ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES} bytes, got {actual_bytes} bytes",
            ),
            MlDsa87ErrorReason::DisallowedLayerRole { layer_role } => write!(
                f,
                "{member} error ({kind}): layer role {} is not admitted",
                layer_role.name(),
            ),
            MlDsa87ErrorReason::DisallowedMessageForm { message_form } => write!(
                f,
                "{member} error ({kind}): message form {} is not admitted",
                message_form.name(),
            ),
            MlDsa87ErrorReason::DisallowedSigningKeyForm { key_form } => write!(
                f,
                "{member} error ({kind}): signing key form {} is not admitted",
                key_form.name(),
            ),
            MlDsa87ErrorReason::DisallowedVerifyingKeyForm { key_form } => write!(
                f,
                "{member} error ({kind}): verifying key form {} is not admitted",
                key_form.name(),
            ),
            MlDsa87ErrorReason::DisallowedDigitalSignatureForm { signature_form } => write!(
                f,
                "{member} error ({kind}): digital signature form {} is not admitted",
                signature_form.name(),
            ),
            MlDsa87ErrorReason::SigningKeyByteWidth {
                key_form,
                actual_bytes,
            } => write!(
                f,
                "{member} error ({kind}): signing key form {} expects {} bytes, got {actual_bytes} bytes",
                key_form.name(),
                key_form.into_form_descriptor().key_byte_length(),
            ),
            MlDsa87ErrorReason::MalformedExpandedSigningKey { key_form } => write!(
                f,
                "{member} error ({kind}): expanded signing key form {} ({ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES} bytes) failed canonical FIPS 204 deserialization",
                key_form.name(),
            ),
            MlDsa87ErrorReason::VerifyingKeyByteWidth { actual_bytes } => write!(
                f,
                "{member} error ({kind}): verifying key expects {ML_DSA_87_VERIFYING_KEY_BYTES} bytes, got {actual_bytes} bytes",
            ),
            MlDsa87ErrorReason::MalformedVerifyingKey => write!(
                f,
                "{member} error ({kind}): verifying key ({ML_DSA_87_VERIFYING_KEY_BYTES} bytes) failed canonical FIPS 204 deserialization",
            ),
            MlDsa87ErrorReason::DomainContextLengthOutOfBounds {
                context_policy,
                actual_bytes,
            } => {
                let bounds = context_policy.context_byte_bounds();
                write!(
                    f,
                    "{member} error ({kind}): context policy {} requires {}..={} bytes, got {actual_bytes} bytes",
                    context_policy.name(),
                    bounds.min_bytes(),
                    bounds.max_bytes(),
                )
            }
            MlDsa87ErrorReason::HedgedSigningRejected {
                key_form,
                context_policy,
                context_bytes,
            } => {
                let bounds = context_policy.context_byte_bounds();
                write!(
                    f,
                    "{member} error ({kind}): hedged signing rejected for key form {} under context policy {} ({}..={} bytes, context length {context_bytes} bytes)",
                    key_form.name(),
                    context_policy.name(),
                    bounds.min_bytes(),
                    bounds.max_bytes(),
                )
            }
            MlDsa87ErrorReason::SignatureByteWidth { actual_bytes } => write!(
                f,
                "{member} error ({kind}): digital signature expects {ML_DSA_87_SIGNATURE_BYTE_LENGTH} bytes, got {actual_bytes} bytes",
            ),
            MlDsa87ErrorReason::CryptographicVerificationFailed {
                layer_role,
                context_policy,
            } => write!(
                f,
                "{member} error ({kind}): cryptographic verification failed for layer role {} under context policy {}",
                layer_role.name(),
                context_policy.name(),
            ),
            MlDsa87ErrorReason::KeyCommitmentMismatch { operation } => write!(
                f,
                "{member} error ({kind}): CT-KEY-COMMIT-V1 key commitment mismatch during {} operation",
                operation.name(),
            ),
        }
    }
}

impl Error for MlDsa87Error {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.reason {
            MlDsa87ErrorReason::Entropy(inner) => Some(inner),
            MlDsa87ErrorReason::IdempotencyPrimitive(inner) => Some(inner),
            MlDsa87ErrorReason::EntropyDeclaration(inner) => Some(inner),
            MlDsa87ErrorReason::EntropyAcceptance(inner) => Some(inner),
            MlDsa87ErrorReason::SignatureDeclaration(inner) => Some(inner),
            MlDsa87ErrorReason::SignatureAcceptance(inner) => Some(inner),
            MlDsa87ErrorReason::UnexpectedEntropyDrawForm { .. }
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
