//! Reusable `test-support` `Overrides` and `build_*` builders for [`super`] owned types.

use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use super::interface::{
    SigstoreVerifierError, SigstoreVerifierErrorKind, SigstoreVerifierErrorParams,
    SigstoreVerifierErrorTicketSplit,
};

/// Optional field overrides for [`build_sigstore_verifier_error_params`] and [`build_sigstore_verifier_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SigstoreVerifierErrorParamsOverrides {
    /// Optional replacement [`SigstoreVerifierErrorKind`].
    pub kind: Option<SigstoreVerifierErrorKind>,
    /// Optional replacement optional unconsumed move-only [`SingleUseWrapper`].
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`SigstoreVerifierErrorParams`] defaulting to [`SigstoreVerifierErrorKind::CosignSignatureVerificationFailed`] with no unconsumed ticket.
#[must_use]
pub fn build_sigstore_verifier_error_params(
    overrides: SigstoreVerifierErrorParamsOverrides,
) -> SigstoreVerifierErrorParams {
    SigstoreVerifierErrorParams {
        kind: overrides
            .kind
            .unwrap_or(SigstoreVerifierErrorKind::CosignSignatureVerificationFailed),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Builds a real move-only [`SigstoreVerifierError`] via [`SigstoreVerifierError::from_kind`].
#[must_use]
pub fn build_sigstore_verifier_error(
    overrides: SigstoreVerifierErrorParamsOverrides,
) -> SigstoreVerifierError {
    SigstoreVerifierError::from_kind(build_sigstore_verifier_error_params(overrides))
}

/// Optional field overrides for [`build_sigstore_verifier_error_ticket_split`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SigstoreVerifierErrorTicketSplitOverrides {
    /// Optional replacement intact [`SigstoreVerifierError`] carrying no unconsumed ticket.
    pub error_without_ticket: Option<SigstoreVerifierError>,
    /// Optional replacement optional unconsumed move-only [`SingleUseWrapper`].
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`SigstoreVerifierErrorTicketSplit`] pairing a default [`SigstoreVerifierError`] with a built [`SingleUseWrapper`].
#[must_use]
pub fn build_sigstore_verifier_error_ticket_split(
    overrides: SigstoreVerifierErrorTicketSplitOverrides,
) -> SigstoreVerifierErrorTicketSplit {
    SigstoreVerifierErrorTicketSplit {
        error_without_ticket: overrides.error_without_ticket.unwrap_or_else(|| {
            build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides::default())
        }),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or_else(|| {
            Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))
        }),
    }
}
