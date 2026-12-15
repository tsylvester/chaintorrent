//! Secret-free `std::fmt::Debug`, `std::fmt::Display`, and `std::error::Error` implementations across secret/single-use product wrappers, `*CommitError`, and `CredentialFormsError`.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface_products::{
    CredentialProduct, IssuanceSecretCommitError, IssuanceSecretProduct,
    SingleUseCredentialCommitError, SingleUseCredentialProduct,
};
use super::interface_witness_and_error::{
    CredentialFormsError, ReissueWitnessCommitError, ReissueWitnessProduct,
};

impl Debug for IssuanceSecretProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuanceSecretProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl Display for IssuanceSecretProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "IssuanceSecretProduct({})", self.form_descriptor.name())
    }
}

impl Debug for CredentialProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl Display for CredentialProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "CredentialProduct({})", self.form_descriptor.name())
    }
}

impl Debug for SingleUseCredentialProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseCredentialProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl Display for SingleUseCredentialProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SingleUseCredentialProduct({})",
            self.form_descriptor.name()
        )
    }
}

impl Debug for ReissueWitnessProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReissueWitnessProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl Display for ReissueWitnessProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "ReissueWitnessProduct({})", self.form_descriptor.name())
    }
}

impl Debug for IssuanceSecretCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuanceSecretCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", self.unconsumed.as_ref())
            .finish()
    }
}

impl Display for IssuanceSecretCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "issuance secret commit refused for {}: {}",
            self.unconsumed.form_descriptor().name(),
            self.reason
        )
    }
}

impl Error for IssuanceSecretCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

impl Debug for SingleUseCredentialCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseCredentialCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", self.unconsumed.as_ref())
            .finish()
    }
}

impl Display for SingleUseCredentialCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single-use credential commit refused for {}: {}",
            self.unconsumed.form_descriptor().name(),
            self.reason
        )
    }
}

impl Error for SingleUseCredentialCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

impl Debug for ReissueWitnessCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReissueWitnessCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", self.unconsumed.as_ref())
            .finish()
    }
}

impl Display for ReissueWitnessCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "reissue witness commit refused for {}: {}",
            self.unconsumed.form_descriptor().name(),
            self.reason
        )
    }
}

impl Error for ReissueWitnessCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

impl Display for CredentialFormsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CanonicalCodec(err) => write!(f, "canonical codec refusal: {err}"),
            Self::SecretWrapper(err) => write!(f, "secret wrapper refusal: {err}"),
            Self::SingleUseWrapper(err) => write!(f, "single-use wrapper refusal: {err}"),
            Self::DeploymentIdentity(err) => write!(f, "deployment identity refusal: {err}"),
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
            Self::UnscopedSingleUseScopeNotAdmitted => {
                write!(
                    f,
                    "unscoped single-use scope is not admitted for credential forms"
                )
            }
            Self::UnsupportedCapabilityScopeCombination {
                capability_choice,
                identity_scope,
            } => write!(
                f,
                "unsupported capability/scope combination ({}, {})",
                capability_choice.name(),
                identity_scope.name()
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
                "digest transcript length overflow (context {context_bytes}B, encoding {encoding_bytes}B)"
            ),
            Self::ParameterSetFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "parameter-set form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::IssuanceSecretFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "issuance-secret form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::CredentialProductFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "credential form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ReissueWitnessFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "reissue-witness form mismatch (expected {}, actual {})",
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
            Self::WitnessOriginMismatch {
                expected_origin,
                actual_origin,
            } => write!(
                f,
                "wire header witness origin mismatch (expected {}, actual {})",
                expected_origin.name(),
                actual_origin.name()
            ),
            Self::ZeroParameterSetComponent => {
                write!(f, "all-zero parameter-set public component refused")
            }
            Self::NonCanonicalEip2537CoordinatePadding => {
                write!(
                    f,
                    "non-canonical EIP-2537 BLS12-381 top-16-byte coordinate padding"
                )
            }
            Self::IssuanceSecretMaterialMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "issuance secret material kind mismatch (expected {}, actual {})",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::IssuanceSecretByteLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "issuance secret byte length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::ZeroIssuanceSecretComponent => {
                write!(f, "all-zero issuance-secret component refused")
            }
            Self::CredentialMaterialMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "credential material kind mismatch (expected {}, actual {})",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::CredentialByteLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "credential byte length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::ZeroCredentialComponent => {
                write!(f, "all-zero credential component refused")
            }
            Self::ReissueWitnessMaterialMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "reissue witness material kind mismatch (expected {}, actual {})",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::ReissueWitnessByteLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "reissue witness byte length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::ZeroReissueWitnessComponent => {
                write!(f, "all-zero reissue-witness component refused")
            }
        }
    }
}

impl Error for CredentialFormsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CanonicalCodec(err) => Some(err),
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::UnscopedSingleUseScopeNotAdmitted
            | Self::UnsupportedCapabilityScopeCombination { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::ParameterSetFormMismatch { .. }
            | Self::IssuanceSecretFormMismatch { .. }
            | Self::CredentialProductFormMismatch { .. }
            | Self::ReissueWitnessFormMismatch { .. }
            | Self::CredentialFormMismatch { .. }
            | Self::IdentityScopeMismatch { .. }
            | Self::WitnessOriginMismatch { .. }
            | Self::ZeroParameterSetComponent
            | Self::NonCanonicalEip2537CoordinatePadding
            | Self::IssuanceSecretMaterialMismatch { .. }
            | Self::IssuanceSecretByteLengthOutOfBounds { .. }
            | Self::ZeroIssuanceSecretComponent
            | Self::CredentialMaterialMismatch { .. }
            | Self::CredentialByteLengthOutOfBounds { .. }
            | Self::ZeroCredentialComponent
            | Self::ReissueWitnessMaterialMismatch { .. }
            | Self::ReissueWitnessByteLengthOutOfBounds { .. }
            | Self::ZeroReissueWitnessComponent => None,
        }
    }
}
