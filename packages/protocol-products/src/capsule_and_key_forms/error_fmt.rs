//! Secret-free `std::fmt::Debug`, `std::fmt::Display`, and `std::error::Error` implementations across secret/single-use product wrappers, `*CommitError`, and `CapsuleAndKeyFormsError`.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface_error::CapsuleAndKeyFormsError;
use super::interface_keys_and_error::{
    PieceGroupKeyProduct, SingleUsePieceGroupKeyCommitError, SingleUsePieceGroupKeyProduct,
};
use super::interface_products::{
    EncapsulatedKeyProduct, SingleUseEncapsulatedKeyCommitError, SingleUseEncapsulatedKeyProduct,
};

impl Debug for EncapsulatedKeyProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncapsulatedKeyProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl Display for EncapsulatedKeyProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "EncapsulatedKeyProduct({})", self.form_descriptor.name())
    }
}

impl Debug for SingleUseEncapsulatedKeyProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseEncapsulatedKeyProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl Display for SingleUseEncapsulatedKeyProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SingleUseEncapsulatedKeyProduct({})",
            self.form_descriptor.name()
        )
    }
}

impl Debug for PieceGroupKeyProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PieceGroupKeyProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl Display for PieceGroupKeyProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "PieceGroupKeyProduct({})", self.form_descriptor.name())
    }
}

impl Debug for SingleUsePieceGroupKeyProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUsePieceGroupKeyProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl Display for SingleUsePieceGroupKeyProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SingleUsePieceGroupKeyProduct({})",
            self.form_descriptor.name()
        )
    }
}

impl Debug for SingleUseEncapsulatedKeyCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseEncapsulatedKeyCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl Display for SingleUseEncapsulatedKeyCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single-use encapsulated-key commit refused for {}: {}",
            self.unconsumed.form_descriptor().name(),
            self.reason
        )
    }
}

impl Error for SingleUseEncapsulatedKeyCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

impl Debug for SingleUsePieceGroupKeyCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUsePieceGroupKeyCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl Display for SingleUsePieceGroupKeyCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single-use piece-group key commit refused for {}: {}",
            self.unconsumed.form_descriptor().name(),
            self.reason
        )
    }
}

impl Error for SingleUsePieceGroupKeyCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

impl Display for CapsuleAndKeyFormsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CanonicalCodec(err) => write!(f, "canonical codec refusal: {err}"),
            Self::SecretWrapper(err) => write!(f, "secret wrapper refusal: {err}"),
            Self::SingleUseWrapper(err) => write!(f, "single-use wrapper refusal: {err}"),
            Self::DeploymentIdentity(err) => write!(f, "deployment identity refusal: {err}"),
            Self::PieceGeometry(err) => write!(f, "piece geometry refusal: {err}"),
            Self::CredentialForms(err) => write!(f, "credential forms refusal: {err}"),
            Self::EmptyProductEncoding => {
                write!(f, "product encoding buffer is empty and lacks version tag")
            }
            Self::UnsupportedEncodingVersion { wire_code } => {
                write!(
                    f,
                    "unsupported product encoding-version wire code {wire_code}"
                )
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling ({} bytes)",
                domain.name(),
                unrecognized_name.len()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unrecognized {} wire code {wire_code}", domain.name())
            }
            Self::UnsupportedCredentialWrapSuiteCombination {
                credential_form,
                wrap_suite,
            } => write!(
                f,
                "unsupported credential/wrap-suite combination ({}, {})",
                credential_form.name(),
                wrap_suite.name()
            ),
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "digest context length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::DigestTranscriptLengthOverflow {
                context_bytes,
                encoding_bytes,
            } => write!(
                f,
                "digest transcript dimension overflow (context {context_bytes} bytes, encoding {encoding_bytes} bytes)"
            ),
            Self::CapsuleFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "capsule form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::EncapsulatedKeyFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "encapsulated-key form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::PieceGroupKeyFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "piece-group key form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::WrappedPieceGroupKeyFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "wrapped piece-group key form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::SidecarEntryFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "sidecar-entry form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::CredentialFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "wire header credential form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::IdentityScopeMismatch {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "wire header identity scope mismatch (expected {}, actual {})",
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::WrapSuiteMismatch {
                expected_suite,
                actual_suite,
            } => write!(
                f,
                "wire header wrap suite mismatch (expected {}, actual {})",
                expected_suite.name(),
                actual_suite.name()
            ),
            Self::CounterLayoutMismatch {
                expected_layout,
                actual_layout,
            } => write!(
                f,
                "wire header counter layout mismatch (expected {}, actual {})",
                expected_layout.name(),
                actual_layout.name()
            ),
            Self::ZeroCapsuleComponent => write!(f, "all-zero capsule component refused"),
            Self::NonCanonicalEip2537CoordinatePadding => {
                write!(
                    f,
                    "non-canonical EIP-2537 BLS12-381 top-16-byte coordinate padding refused"
                )
            }
            Self::ZeroWrappedPieceGroupKey => {
                write!(f, "all-zero wrapped piece-group key refused")
            }
            Self::EncapsulatedKeyMaterialMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "encapsulated-key material kind mismatch (expected {}, actual {})",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::EncapsulatedKeyByteLengthMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "encapsulated-key byte length mismatch (expected {expected_bytes}, actual {actual_bytes})"
            ),
            Self::ZeroEncapsulatedKey => write!(f, "all-zero encapsulated key refused"),
            Self::PieceGroupKeyMaterialMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "piece-group key material kind mismatch (expected {}, actual {})",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::PieceGroupKeyByteLengthMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "piece-group key byte length mismatch (expected {expected_bytes}, actual {actual_bytes})"
            ),
            Self::ZeroPieceGroupKey => write!(f, "all-zero piece-group key refused"),
        }
    }
}

impl Error for CapsuleAndKeyFormsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CanonicalCodec(err) => Some(err),
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::PieceGeometry(err) => Some(err),
            Self::CredentialForms(err) => Some(err),
            Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::UnsupportedCredentialWrapSuiteCombination { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::CapsuleFormMismatch { .. }
            | Self::EncapsulatedKeyFormMismatch { .. }
            | Self::PieceGroupKeyFormMismatch { .. }
            | Self::WrappedPieceGroupKeyFormMismatch { .. }
            | Self::SidecarEntryFormMismatch { .. }
            | Self::CredentialFormMismatch { .. }
            | Self::IdentityScopeMismatch { .. }
            | Self::WrapSuiteMismatch { .. }
            | Self::CounterLayoutMismatch { .. }
            | Self::ZeroCapsuleComponent
            | Self::NonCanonicalEip2537CoordinatePadding
            | Self::ZeroWrappedPieceGroupKey
            | Self::EncapsulatedKeyMaterialMismatch { .. }
            | Self::EncapsulatedKeyByteLengthMismatch { .. }
            | Self::ZeroEncapsulatedKey
            | Self::PieceGroupKeyMaterialMismatch { .. }
            | Self::PieceGroupKeyByteLengthMismatch { .. }
            | Self::ZeroPieceGroupKey => None,
        }
    }
}
