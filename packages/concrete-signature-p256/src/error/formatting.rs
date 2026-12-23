//! Unconditional `PartialEq`/`Eq`, secret-free form-descriptor-only `Debug` and `Display`
//! formatting, and `std::error::Error` source chaining for [`P256Error`] (`CR-03`, `LC08`).

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use signature_port::declaration::{SigningKeyFormDescriptor, SingleUseSigningMaterial};

use super::interface::{P256Error, P256ErrorReason, P256SignErrorReason, P256VerifyErrorReason};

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

impl PartialEq for P256Error {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && unconsumed_signing_material_eq(
                &self.unconsumed_signing_material,
                &other.unconsumed_signing_material,
            )
    }
}

impl Eq for P256Error {}

impl Debug for P256Error {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("P256Error")
            .field("member_identifier", &self.member_identifier().name())
            .field("operation", &self.operation().name())
            .field("disposition", &self.disposition().name())
            .field("reason_kind", &self.reason_kind().name())
            .field("reason", &self.reason)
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

impl Display for P256Error {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} {} error ({}",
            self.member_identifier().name(),
            self.operation().name(),
            self.reason_kind().name(),
        )?;
        match &self.unconsumed_signing_material {
            Some(material) => write!(
                formatter,
                ", unconsumed_signing_material={} [{}]): ",
                material,
                material.form_descriptor().name(),
            )?,
            None => formatter.write_str("): ")?,
        }
        match &self.reason {
            P256ErrorReason::Sign(sign_reason) => match sign_reason {
                P256SignErrorReason::SignatureAcceptance(refusal) => write!(formatter, "{refusal}"),
                P256SignErrorReason::SignatureDeclaration { stage, source } => {
                    write!(formatter, "stage={} ({source})", stage.name())
                }
                P256SignErrorReason::DomainContextOutsideStageBounds {
                    min_bytes,
                    max_bytes,
                    actual_bytes,
                } => write!(
                    formatter,
                    "domain context length {actual_bytes} outside declared stage bounds {min_bytes}..={max_bytes}",
                ),
                P256SignErrorReason::ExcludedKeyCommitment => {
                    formatter.write_str("signing key commitment is excluded by stage plan")
                }
                P256SignErrorReason::InvalidSigningKeyScalar => {
                    formatter.write_str("invalid SEC1 P-256 signing key scalar")
                }
                P256SignErrorReason::SigningKeyCommitmentMismatch => formatter.write_str(
                    "derived P-256 public key disagreed with declared CT-KEY-COMMIT-V1 signing key commitment",
                ),
                P256SignErrorReason::SigningFailed => {
                    formatter.write_str("deterministic RFC 6979 ECDSA P-256 signing failed")
                }
            },
            P256ErrorReason::Verify(verify_reason) => match verify_reason {
                P256VerifyErrorReason::SignatureAcceptance(refusal) => {
                    write!(formatter, "{refusal}")
                }
                P256VerifyErrorReason::SignatureDeclaration { stage, source } => {
                    write!(formatter, "stage={} ({source})", stage.name())
                }
                P256VerifyErrorReason::DomainContextOutsideStageBounds {
                    min_bytes,
                    max_bytes,
                    actual_bytes,
                } => write!(
                    formatter,
                    "domain context length {actual_bytes} outside declared stage bounds {min_bytes}..={max_bytes}",
                ),
                P256VerifyErrorReason::ExcludedKeyCommitment => {
                    formatter.write_str("verifying key commitment is excluded by stage plan")
                }
                P256VerifyErrorReason::InvalidVerifyingKeyEncoding => {
                    formatter.write_str("invalid SEC1 P-256 verifying key point encoding")
                }
                P256VerifyErrorReason::VerifyingKeyCommitmentMismatch => formatter.write_str(
                    "decoded P-256 verifying key disagreed with declared CT-KEY-COMMIT-V1 key commitment",
                ),
                P256VerifyErrorReason::SignerKeyCommitmentMismatch => formatter.write_str(
                    "verifying key commitment disagreed with digital signature signer key commitment",
                ),
                P256VerifyErrorReason::SignatureLayerOrContextMismatch {
                    expected_layer_role,
                    actual_layer_role,
                    expected_context_policy,
                    actual_context_policy,
                } => write!(
                    formatter,
                    "layer/context mismatch: expected layer={} context={}, actual layer={} context={}",
                    expected_layer_role.name(),
                    expected_context_policy.name(),
                    actual_layer_role.name(),
                    actual_context_policy.name(),
                ),
                P256VerifyErrorReason::InvalidSignatureEncoding => formatter.write_str(
                    "invalid P-256 fixed or ASN.1 DER digital signature encoding",
                ),
                P256VerifyErrorReason::VerificationFailed => {
                    formatter.write_str("ECDSA P-256 cryptographic verification failed")
                }
            },
        }
    }
}

impl Error for P256Error {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.reason {
            P256ErrorReason::Sign(P256SignErrorReason::SignatureDeclaration { source, .. })
            | P256ErrorReason::Verify(P256VerifyErrorReason::SignatureDeclaration {
                source, ..
            }) => Some(source),
            P256ErrorReason::Sign(P256SignErrorReason::SignatureAcceptance(refusal))
            | P256ErrorReason::Verify(P256VerifyErrorReason::SignatureAcceptance(refusal)) => {
                Some(refusal)
            }
            P256ErrorReason::Sign(
                P256SignErrorReason::DomainContextOutsideStageBounds { .. }
                | P256SignErrorReason::ExcludedKeyCommitment
                | P256SignErrorReason::InvalidSigningKeyScalar
                | P256SignErrorReason::SigningKeyCommitmentMismatch
                | P256SignErrorReason::SigningFailed,
            )
            | P256ErrorReason::Verify(
                P256VerifyErrorReason::DomainContextOutsideStageBounds { .. }
                | P256VerifyErrorReason::ExcludedKeyCommitment
                | P256VerifyErrorReason::InvalidVerifyingKeyEncoding
                | P256VerifyErrorReason::VerifyingKeyCommitmentMismatch
                | P256VerifyErrorReason::SignerKeyCommitmentMismatch
                | P256VerifyErrorReason::SignatureLayerOrContextMismatch { .. }
                | P256VerifyErrorReason::InvalidSignatureEncoding
                | P256VerifyErrorReason::VerificationFailed,
            ) => None,
        }
    }
}
