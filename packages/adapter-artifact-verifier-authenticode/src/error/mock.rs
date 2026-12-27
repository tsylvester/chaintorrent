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
    AuthenticodeCryptoDetail, AuthenticodeVerifierError, AuthenticodeVerifierErrorParams,
    AuthenticodeVerifierErrorTicketSplit, AuthenticodeVerifierFailure,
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

fn default_authenticode_verifier_failure() -> AuthenticodeVerifierFailure {
    AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
        detail: AuthenticodeCryptoDetail::InvalidCryptographicSignature,
    }
}

/// Optional field overrides for [`build_authenticode_verifier_error_params`] and [`build_authenticode_verifier_error`].
#[derive(Debug, Default)]
pub struct AuthenticodeVerifierErrorParamsOverrides {
    /// Optional replacement [`AuthenticodeVerifierFailure`].
    pub failure: Option<AuthenticodeVerifierFailure>,
    /// Optional replacement `Option<SingleUseWrapper>` (outer `Some` overrides presence).
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`AuthenticodeVerifierErrorParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_authenticode_verifier_error_params(
    overrides: AuthenticodeVerifierErrorParamsOverrides,
) -> AuthenticodeVerifierErrorParams {
    AuthenticodeVerifierErrorParams {
        failure: overrides
            .failure
            .unwrap_or_else(default_authenticode_verifier_failure),
        unconsumed_single_use_ticket: overrides
            .unconsumed_single_use_ticket
            .unwrap_or_else(|| Some(build_default_secret_verification_ticket())),
    }
}

/// Builds a valid move-only [`AuthenticodeVerifierError`] instance via [`AuthenticodeVerifierError::new`].
#[must_use]
pub fn build_authenticode_verifier_error(
    overrides: AuthenticodeVerifierErrorParamsOverrides,
) -> AuthenticodeVerifierError {
    AuthenticodeVerifierError::new(build_authenticode_verifier_error_params(overrides))
}

/// Optional field overrides for [`build_authenticode_verifier_error_ticket_split`].
#[derive(Debug, Default)]
pub struct AuthenticodeVerifierErrorTicketSplitOverrides {
    /// Optional replacement ticket-free [`AuthenticodeVerifierError`].
    pub error_without_ticket: Option<AuthenticodeVerifierError>,
    /// Optional replacement `Option<SingleUseWrapper>` (outer `Some` overrides presence).
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid move-only [`AuthenticodeVerifierErrorTicketSplit`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_authenticode_verifier_error_ticket_split(
    overrides: AuthenticodeVerifierErrorTicketSplitOverrides,
) -> AuthenticodeVerifierErrorTicketSplit {
    AuthenticodeVerifierErrorTicketSplit {
        error_without_ticket: overrides.error_without_ticket.unwrap_or_else(|| {
            AuthenticodeVerifierError::without_ticket(default_authenticode_verifier_failure())
        }),
        unconsumed_single_use_ticket: overrides
            .unconsumed_single_use_ticket
            .unwrap_or_else(|| Some(build_default_public_presence_ticket())),
    }
}
