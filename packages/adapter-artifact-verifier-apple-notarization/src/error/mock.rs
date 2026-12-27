//! Reusable `test-support` owned-object `Overrides` structs and `build_*` builders for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};

use super::interface::{
    AppleNotarizationFailureDetail, AppleNotarizationVerifierError,
    AppleNotarizationVerifierErrorParams, AppleNotarizationVerifierErrorTicketSplit,
};

const DEFAULT_SINGLE_USE_TICKET_BYTES: usize = 32;

fn build_default_secret_verification_ticket() -> SingleUseWrapper {
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: DEFAULT_SINGLE_USE_TICKET_BYTES,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: None,
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

fn build_default_public_presence_ticket() -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: DEFAULT_SINGLE_USE_TICKET_BYTES,
        }),
        material: None,
    })
}

/// Optional field overrides for [`build_apple_notarization_verifier_error_params`].
#[derive(Debug, Default)]
pub struct AppleNotarizationVerifierErrorParamsOverrides {
    /// Optional replacement [`AppleNotarizationFailureDetail`].
    pub detail: Option<AppleNotarizationFailureDetail>,
    /// Optional replacement `Option<SingleUseWrapper>` (outer `Some` overrides presence).
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`AppleNotarizationVerifierErrorParams`] defaulting to [`AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid`] with a secret-backed verification ticket.
#[must_use]
pub fn build_apple_notarization_verifier_error_params(
    overrides: AppleNotarizationVerifierErrorParamsOverrides,
) -> AppleNotarizationVerifierErrorParams {
    AppleNotarizationVerifierErrorParams {
        detail: overrides
            .detail
            .unwrap_or(AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid),
        unconsumed_single_use_ticket: overrides
            .unconsumed_single_use_ticket
            .unwrap_or_else(|| Some(build_default_secret_verification_ticket())),
    }
}

/// Optional field overrides for [`build_apple_notarization_verifier_error`].
#[derive(Debug, Default)]
pub struct AppleNotarizationVerifierErrorOverrides {
    /// Optional replacement [`AppleNotarizationFailureDetail`].
    pub detail: Option<AppleNotarizationFailureDetail>,
    /// Optional replacement `Option<SingleUseWrapper>` (outer `Some` overrides presence).
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid real [`AppleNotarizationVerifierError`] via [`AppleNotarizationVerifierError::from_detail`], defaulting to [`AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid`] with no ticket.
#[must_use]
pub fn build_apple_notarization_verifier_error(
    overrides: AppleNotarizationVerifierErrorOverrides,
) -> AppleNotarizationVerifierError {
    AppleNotarizationVerifierError::from_detail(AppleNotarizationVerifierErrorParams {
        detail: overrides
            .detail
            .unwrap_or(AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    })
}

/// Optional field overrides for [`build_apple_notarization_verifier_error_ticket_split`].
#[derive(Debug, Default)]
pub struct AppleNotarizationVerifierErrorTicketSplitOverrides {
    /// Optional replacement ticket-free [`AppleNotarizationVerifierError`].
    pub error_without_ticket: Option<AppleNotarizationVerifierError>,
    /// Optional replacement `Option<SingleUseWrapper>` (outer `Some` overrides presence).
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`AppleNotarizationVerifierErrorTicketSplit`] pairing a ticket-free error with a default public presence-confirmation ticket.
#[must_use]
pub fn build_apple_notarization_verifier_error_ticket_split(
    overrides: AppleNotarizationVerifierErrorTicketSplitOverrides,
) -> AppleNotarizationVerifierErrorTicketSplit {
    AppleNotarizationVerifierErrorTicketSplit {
        error_without_ticket: overrides.error_without_ticket.unwrap_or_else(|| {
            build_apple_notarization_verifier_error(
                AppleNotarizationVerifierErrorOverrides::default(),
            )
        }),
        unconsumed_single_use_ticket: overrides
            .unconsumed_single_use_ticket
            .unwrap_or_else(|| Some(build_default_public_presence_ticket())),
    }
}
