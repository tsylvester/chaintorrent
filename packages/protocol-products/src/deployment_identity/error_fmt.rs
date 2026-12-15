//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::interface::DeploymentIdentityError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::DeploymentIdentityError;

impl Display for DeploymentIdentityError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CanonicalCodec(err) => write!(f, "canonical codec refusal: {err}"),
            Self::SecretWrapper(err) => write!(f, "secret wrapper refusal: {err}"),
            Self::SingleUseWrapper(err) => write!(f, "single-use wrapper refusal: {err}"),
            Self::EmptyProductEncoding => {
                write!(f, "empty product encoding lacks leading version wire byte")
            }
            Self::UnsupportedEncodingVersion { wire_code } => {
                write!(
                    f,
                    "unsupported deployment-identity encoding version {wire_code}"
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
            Self::PricedDeploymentRequiresSoftOrHigherTier { attempted_tier } => write!(
                f,
                "priced deployment requires soft or higher settlement tier (attempted {})",
                attempted_tier.name()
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
            Self::ZeroDeploymentId => write!(f, "all-zero bytes64 deployment identifier refused"),
            Self::ZeroCompatibilitySuiteId => {
                write!(f, "all-zero bytes64 compatibility suite identifier refused")
            }
            Self::ZeroParameterSetDigest => {
                write!(f, "all-zero bytes64 parameter-set digest refused")
            }
            Self::PrincipalIdFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "principal id form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ZeroPrincipalId { form_descriptor } => write!(
                f,
                "all-zero principal id refused under {}",
                form_descriptor.name()
            ),
            Self::EntitlementIdFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "entitlement id form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ZeroEntitlementId { form_descriptor } => write!(
                f,
                "all-zero entitlement id refused under {}",
                form_descriptor.name()
            ),
            Self::IntervalIndexFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "interval index form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::NonZeroGenesisInterval { actual_interval } => write!(
                f,
                "genesis interval form requires 0 (actual {actual_interval})"
            ),
            Self::ZeroPostGenesisInterval => {
                write!(f, "post-genesis interval form requires interval >= 1")
            }
            Self::PaymentAssetIdFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "payment asset id form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::PaymentAssetKindMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "payment asset kind mismatch (expected {}, actual {})",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::ZeroPaymentAssetId => write!(f, "all-zero bytes64 payment asset id refused"),
            Self::InvalidCaip19AssetType { byte_length } => {
                write!(f, "invalid CAIP-19 asset type ({byte_length} bytes)")
            }
            Self::ContentTermsFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "content terms form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ContentTermsPolicyMismatch {
                expected_policy,
                actual_policy,
            } => write!(
                f,
                "content terms policy mismatch (expected {}, actual {})",
                expected_policy.name(),
                actual_policy.name()
            ),
            Self::InvalidLicenseIdentifier { byte_length } => {
                write!(f, "invalid license identifier ({byte_length} bytes)")
            }
            Self::ZeroContentTermsDigest => {
                write!(f, "all-zero bytes64 content terms digest refused")
            }
            Self::InvalidContentTermsText { byte_length } => {
                write!(f, "invalid content terms text ({byte_length} bytes)")
            }
            Self::ProjectContentTermsMissingObligations {
                obligates_entitlement_for_use,
                obligates_license_per_distributed_copy,
            } => write!(
                f,
                "project package content terms require both LI-01 obligations (entitlement={obligates_entitlement_for_use}, per_copy={obligates_license_per_distributed_copy})"
            ),
        }
    }
}

impl Error for DeploymentIdentityError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CanonicalCodec(err) => Some(err),
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::PricedDeploymentRequiresSoftOrHigherTier { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::ZeroDeploymentId
            | Self::ZeroCompatibilitySuiteId
            | Self::ZeroParameterSetDigest
            | Self::PrincipalIdFormMismatch { .. }
            | Self::ZeroPrincipalId { .. }
            | Self::EntitlementIdFormMismatch { .. }
            | Self::ZeroEntitlementId { .. }
            | Self::IntervalIndexFormMismatch { .. }
            | Self::NonZeroGenesisInterval { .. }
            | Self::ZeroPostGenesisInterval
            | Self::PaymentAssetIdFormMismatch { .. }
            | Self::PaymentAssetKindMismatch { .. }
            | Self::ZeroPaymentAssetId
            | Self::InvalidCaip19AssetType { .. }
            | Self::ContentTermsFormMismatch { .. }
            | Self::ContentTermsPolicyMismatch { .. }
            | Self::InvalidLicenseIdentifier { .. }
            | Self::ZeroContentTermsDigest
            | Self::InvalidContentTermsText { .. }
            | Self::ProjectContentTermsMissingObligations { .. } => None,
        }
    }
}
