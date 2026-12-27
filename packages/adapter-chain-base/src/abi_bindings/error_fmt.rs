//! 1-to-1 [`crate::error::BaseAbiDecodeReason`] projection, secret-free `Display`, and lossless `Error::source` for [`super::BaseAbiBindingError`].

use std::fmt;

use crate::error::{BaseAbiDecodeReason, BaseChainErrorDetail};

use super::interface::BaseAbiBindingError;

impl BaseAbiBindingError {
    /// Projects `self` 1-to-1 onto [`BaseAbiDecodeReason`] from [`crate::error`].
    #[must_use]
    pub const fn reason(&self) -> BaseAbiDecodeReason {
        match self {
            Self::UnknownIdentifierName { .. }
            | Self::PayloadExceedsCeiling { .. }
            | Self::TruncatedOrMisalignedPayload { .. }
            | Self::MissingMandatoryContentTermsOrLocator { .. }
            | Self::CanonicalCodec { .. }
            | Self::ProductReceipt { .. } => BaseAbiDecodeReason::MalformedAbiPayload,
            Self::SelectorOrVariantMismatch { .. }
            | Self::DirectEntitlementTransferDisabled { .. }
            | Self::ChainFormsDeclaration { .. } => BaseAbiDecodeReason::UnexpectedSelectorOrTuple,
            Self::PairingPrecompile { .. }
            | Self::PairingPrecompileOutputInvalid { .. }
            | Self::Rip7212AttestationInputInvalid { .. } => {
                BaseAbiDecodeReason::PairingPrecompileEncodingInvalid
            }
            Self::UnknownWireCode { .. }
            | Self::InvalidCeilingParam { .. }
            | Self::DisallowedStageOnePricingPolicy { .. }
            | Self::OutOfRangePaginationOrWord { .. } => BaseAbiDecodeReason::OutOfRangeWordValue,
        }
    }

    /// Returns the offending payload byte length recorded on `self` (`0` for pure parameter/identifier refusals).
    #[must_use]
    pub const fn payload_byte_length(&self) -> usize {
        match self {
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::InvalidCeilingParam { .. } => 0,
            Self::PayloadExceedsCeiling { actual_bytes, .. }
            | Self::TruncatedOrMisalignedPayload { actual_bytes, .. }
            | Self::PairingPrecompileOutputInvalid { actual_bytes, .. } => *actual_bytes,
            Self::SelectorOrVariantMismatch {
                payload_byte_length,
                ..
            }
            | Self::DirectEntitlementTransferDisabled {
                payload_byte_length,
            }
            | Self::DisallowedStageOnePricingPolicy {
                payload_byte_length,
                ..
            }
            | Self::OutOfRangePaginationOrWord {
                payload_byte_length,
                ..
            }
            | Self::MissingMandatoryContentTermsOrLocator {
                payload_byte_length,
            }
            | Self::CanonicalCodec {
                payload_byte_length,
                ..
            }
            | Self::PairingPrecompile {
                payload_byte_length,
                ..
            }
            | Self::Rip7212AttestationInputInvalid {
                payload_byte_length,
            }
            | Self::ChainFormsDeclaration {
                payload_byte_length,
                ..
            }
            | Self::ProductReceipt {
                payload_byte_length,
                ..
            } => *payload_byte_length,
        }
    }

    /// Consumes `self` and projects it directly into [`BaseChainErrorDetail::AbiDecode`].
    #[must_use]
    pub fn into_base_chain_error_detail(self) -> BaseChainErrorDetail {
        BaseChainErrorDetail::AbiDecode {
            reason: self.reason(),
            payload_byte_length: self.payload_byte_length(),
        }
    }
}

impl fmt::Display for BaseAbiBindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIdentifierName { domain } => {
                write!(
                    f,
                    "unknown base abi identifier in domain `{}`",
                    domain.name()
                )
            }
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unknown base abi wire code {wire_code} in domain `{}`",
                domain.name()
            ),
            Self::InvalidCeilingParam {
                actual,
                max_allowed,
            } => write!(
                f,
                "invalid base abi ceiling parameter {actual} (max allowed {max_allowed})"
            ),
            Self::PayloadExceedsCeiling {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "base abi payload length {actual_bytes} exceeds ceiling {max_bytes}"
            ),
            Self::TruncatedOrMisalignedPayload {
                needed_bytes,
                actual_bytes,
            } => write!(
                f,
                "base abi payload truncated or misaligned: actual {actual_bytes}, needed at least {needed_bytes}"
            ),
            Self::SelectorOrVariantMismatch {
                expected_function,
                payload_byte_length,
            } => write!(
                f,
                "base abi selector or payload variant mismatch for `{}` (payload_bytes={payload_byte_length})",
                expected_function.name()
            ),
            Self::DirectEntitlementTransferDisabled {
                payload_byte_length,
            } => write!(
                f,
                "base abi direct entitlement transfer disabled (payload_bytes={payload_byte_length})"
            ),
            Self::DisallowedStageOnePricingPolicy {
                raw_code,
                payload_byte_length,
            } => write!(
                f,
                "base abi disallowed stage-one pricing policy wire code {raw_code} (payload_bytes={payload_byte_length})"
            ),
            Self::OutOfRangePaginationOrWord {
                actual_value,
                max_allowed,
                payload_byte_length,
            } => write!(
                f,
                "base abi pagination or word value {actual_value} outside allowed bound {max_allowed} (payload_bytes={payload_byte_length})"
            ),
            Self::MissingMandatoryContentTermsOrLocator {
                payload_byte_length,
            } => write!(
                f,
                "base abi missing mandatory content terms or swarm locator (payload_bytes={payload_byte_length})"
            ),
            Self::CanonicalCodec {
                payload_byte_length,
                source,
            } => write!(
                f,
                "base abi canonical codec refused payload (payload_bytes={payload_byte_length}): {source}"
            ),
            Self::PairingPrecompile {
                kind,
                payload_byte_length,
                source,
            } => write!(
                f,
                "base abi precompile `{}` algebraic validation failed (payload_bytes={payload_byte_length}): {source}",
                kind.name()
            ),
            Self::PairingPrecompileOutputInvalid { kind, actual_bytes } => write!(
                f,
                "base abi precompile `{}` output invalid (actual_bytes={actual_bytes})",
                kind.name()
            ),
            Self::Rip7212AttestationInputInvalid {
                payload_byte_length,
            } => write!(
                f,
                "base abi rip7212 p256 attestation input invalid (payload_bytes={payload_byte_length})"
            ),
            Self::ChainFormsDeclaration {
                payload_byte_length,
                source,
            } => write!(
                f,
                "base abi chain-forms transcript validation failed (payload_bytes={payload_byte_length}): {source}"
            ),
            Self::ProductReceipt {
                payload_byte_length,
                kind,
            } => write!(
                f,
                "base abi product receipt refused in `{}` (payload_bytes={payload_byte_length})",
                kind.name()
            ),
        }
    }
}

impl std::error::Error for BaseAbiBindingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CanonicalCodec { source, .. } => Some(source),
            Self::PairingPrecompile { source, .. } => Some(source),
            Self::ChainFormsDeclaration { source, .. } => Some(source),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::InvalidCeilingParam { .. }
            | Self::PayloadExceedsCeiling { .. }
            | Self::TruncatedOrMisalignedPayload { .. }
            | Self::SelectorOrVariantMismatch { .. }
            | Self::DirectEntitlementTransferDisabled { .. }
            | Self::DisallowedStageOnePricingPolicy { .. }
            | Self::OutOfRangePaginationOrWord { .. }
            | Self::MissingMandatoryContentTermsOrLocator { .. }
            | Self::PairingPrecompileOutputInvalid { .. }
            | Self::Rip7212AttestationInputInvalid { .. }
            | Self::ProductReceipt { .. } => None,
        }
    }
}
