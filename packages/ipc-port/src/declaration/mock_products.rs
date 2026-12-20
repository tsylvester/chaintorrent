//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] boundary products, views, and receipt/raw-decode parameters.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseCommitReceiptOverrides,
    build_single_use_commit_receipt,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalViewOverrides, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalViewOverrides,
    build_evm_bytes20_principal_view, build_principal_id, build_protocol_bytes64_principal_view,
};

use super::interface::{
    IpcDeclarationError, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
    IpcPresenceNonceFormDescriptor, IpcPresenceReceiptConstructorParams,
    IpcPresenceReceiptFormDescriptor, IpcPresenceReceiptParams, IpcPresenceReceiptProduct,
    IpcPresenceReceiptView, MIN_PRESENCE_NONCE_BYTES, PresenceNonceReceiptParams,
    PresenceNonceView, RawIpcPresenceReceiptDecodeParams, RawPresenceNonceDecodeParams,
    SingleUsePresenceNonce, SingleUsePresenceNonceCommitError, SingleUsePresenceNonceCommitOutcome,
    SingleUsePresenceNonceConstructorParams,
};
use super::mock::{
    DEFAULT_PRESENCE_TTL_MILLIS, default_presence_nonce_form, default_presence_receipt_form,
};

pub(super) const DEFAULT_CORRELATION_ID_BYTE: u8 = 0x31;
pub(super) const DEFAULT_NONCE_BYTE: u8 = 0x5A;
pub(super) const DEFAULT_NONCE_DIGEST_BYTE: u8 = 0x7C;
pub(super) const DEFAULT_AUTH_TOKEN_BYTE: u8 = 0x9E;
pub(super) const DEFAULT_ISSUED_AT_UNIX_MILLIS: u64 = 1_700_000_000_000;
pub(super) const DEFAULT_CONFIRMED_AT_UNIX_MILLIS: u64 = 1_700_000_005_000;
pub(super) const DEFAULT_PAYLOAD_BODY: &[u8] = b"ipc-canonical-payload-body";

pub(super) fn build_principal_for_form(form: PrincipalIdFormDescriptor) -> PrincipalId {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(
                    build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides::default()),
                )),
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                view: Some(PrincipalIdView::ProtocolBytes64(
                    build_protocol_bytes64_principal_view(
                        ProtocolBytes64PrincipalViewOverrides::default(),
                    ),
                )),
            })
        }
    }
}

pub(super) fn build_control_auth_token_for_form(form: SecretFormDescriptor) -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(form),
        secret_bytes: Some(vec![DEFAULT_AUTH_TOKEN_BYTE; form.declared_byte_length()]),
    })
}

/// Optional field overrides for [`build_presence_nonce_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PresenceNonceViewOverrides {
    /// Optional replacement presence-required operation identifier.
    pub operation: Option<IpcOperationIdentifier>,
    /// Optional replacement `32`-byte correlation identifier.
    pub correlation_id: Option<[u8; CORRELATION_ID_BYTE_LENGTH]>,
    /// Optional replacement caller [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement daemon-owned interactive confirmation surface.
    pub allowed_surface: Option<IpcPresenceConfirmationSurface>,
    /// Optional replacement Unix issue timestamp in milliseconds.
    pub issued_at_unix_millis: Option<u64>,
    /// Optional replacement Unix expiry timestamp in milliseconds.
    pub expires_at_unix_millis: Option<u64>,
    /// Optional replacement raw presence nonce byte vector.
    pub nonce_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`PresenceNonceView`].
#[must_use]
pub fn build_presence_nonce_view(overrides: PresenceNonceViewOverrides) -> PresenceNonceView {
    let issued_at = overrides
        .issued_at_unix_millis
        .unwrap_or(DEFAULT_ISSUED_AT_UNIX_MILLIS);
    PresenceNonceView {
        operation: overrides
            .operation
            .unwrap_or(IpcOperationIdentifier::IdentityCreate),
        correlation_id: overrides
            .correlation_id
            .unwrap_or([DEFAULT_CORRELATION_ID_BYTE; CORRELATION_ID_BYTE_LENGTH]),
        principal: overrides
            .principal
            .unwrap_or_else(|| build_principal_for_form(PrincipalIdFormDescriptor::EvmBytes20)),
        allowed_surface: overrides
            .allowed_surface
            .unwrap_or(IpcPresenceConfirmationSurface::DaemonDesktopDialog),
        issued_at_unix_millis: issued_at,
        expires_at_unix_millis: overrides
            .expires_at_unix_millis
            .unwrap_or_else(|| issued_at.saturating_add(DEFAULT_PRESENCE_TTL_MILLIS)),
        nonce_bytes: overrides
            .nonce_bytes
            .unwrap_or_else(|| vec![DEFAULT_NONCE_BYTE; MIN_PRESENCE_NONCE_BYTES]),
    }
}

/// Optional field overrides for [`build_single_use_presence_nonce_constructor_params`] and [`build_single_use_presence_nonce`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUsePresenceNonceConstructorParamsOverrides {
    /// Optional replacement presence-nonce form descriptor.
    pub form_descriptor: Option<IpcPresenceNonceFormDescriptor>,
    /// Optional replacement presence-nonce view.
    pub view: Option<PresenceNonceView>,
}

/// Builds valid [`SingleUsePresenceNonceConstructorParams`].
#[must_use]
pub fn build_single_use_presence_nonce_constructor_params(
    overrides: SingleUsePresenceNonceConstructorParamsOverrides,
) -> SingleUsePresenceNonceConstructorParams {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or_else(default_presence_nonce_form);
    let IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length,
        max_ttl_millis,
        principal_form,
        allowed_surface,
    } = form_descriptor;
    let view = overrides.view.unwrap_or_else(|| {
        build_presence_nonce_view(PresenceNonceViewOverrides {
            principal: Some(build_principal_for_form(principal_form)),
            allowed_surface: Some(allowed_surface),
            issued_at_unix_millis: Some(DEFAULT_ISSUED_AT_UNIX_MILLIS),
            expires_at_unix_millis: Some(
                DEFAULT_ISSUED_AT_UNIX_MILLIS.saturating_add(max_ttl_millis),
            ),
            nonce_bytes: Some(vec![DEFAULT_NONCE_BYTE; nonce_byte_length]),
            ..Default::default()
        })
    });
    SingleUsePresenceNonceConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real move-only [`SingleUsePresenceNonce`] via [`SingleUsePresenceNonce::try_new`].
#[must_use]
pub fn build_single_use_presence_nonce(
    overrides: SingleUsePresenceNonceConstructorParamsOverrides,
) -> SingleUsePresenceNonce {
    SingleUsePresenceNonce::try_new(build_single_use_presence_nonce_constructor_params(
        overrides,
    ))
    .expect("built SingleUsePresenceNonceConstructorParams satisfy nonce invariants")
}

/// Optional field overrides for [`build_presence_nonce_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PresenceNonceReceiptParamsOverrides {
    /// Optional replacement accepted presence-nonce form descriptor.
    pub accepted_form: Option<IpcPresenceNonceFormDescriptor>,
}

/// Builds valid [`PresenceNonceReceiptParams`].
#[must_use]
pub fn build_presence_nonce_receipt_params(
    overrides: PresenceNonceReceiptParamsOverrides,
) -> PresenceNonceReceiptParams {
    PresenceNonceReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(default_presence_nonce_form),
    }
}

/// Optional field overrides for [`build_raw_presence_nonce_decode_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RawPresenceNonceDecodeParamsOverrides {
    /// Optional replacement accepted presence-nonce form descriptor.
    pub accepted_form: Option<IpcPresenceNonceFormDescriptor>,
}

/// Builds [`RawPresenceNonceDecodeParams`] over a caller-handed byte slice.
#[must_use]
pub fn build_raw_presence_nonce_decode_params<'a>(
    raw_bytes: &'a [u8],
    overrides: RawPresenceNonceDecodeParamsOverrides,
) -> RawPresenceNonceDecodeParams<'a> {
    RawPresenceNonceDecodeParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(default_presence_nonce_form),
        raw_bytes,
    }
}

/// Optional field overrides for [`build_single_use_presence_nonce_commit_outcome`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUsePresenceNonceCommitOutcomeOverrides {
    /// Optional replacement commit receipt.
    pub commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement decoded nonce view.
    pub view: Option<PresenceNonceView>,
}

/// Builds a valid [`SingleUsePresenceNonceCommitOutcome`].
#[must_use]
pub fn build_single_use_presence_nonce_commit_outcome(
    overrides: SingleUsePresenceNonceCommitOutcomeOverrides,
) -> SingleUsePresenceNonceCommitOutcome {
    let default_form = default_presence_nonce_form();
    let single_use_form = default_form
        .single_use_form_descriptor()
        .expect("default presence nonce form descriptor is valid");
    SingleUsePresenceNonceCommitOutcome {
        commit_receipt: overrides.commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(single_use_form),
                commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
            })
        }),
        view: overrides
            .view
            .unwrap_or_else(|| build_presence_nonce_view(Default::default())),
    }
}

/// Optional field overrides for [`build_single_use_presence_nonce_commit_error`].
#[derive(Debug, Default)]
pub struct SingleUsePresenceNonceCommitErrorOverrides {
    /// Optional replacement commit refusal error.
    pub reason: Option<IpcDeclarationError>,
    /// Optional replacement unconsumed move-only nonce.
    pub unconsumed: Option<SingleUsePresenceNonce>,
}

/// Builds a [`SingleUsePresenceNonceCommitError`] preserving an unconsumed [`SingleUsePresenceNonce`].
#[must_use]
pub fn build_single_use_presence_nonce_commit_error(
    overrides: SingleUsePresenceNonceCommitErrorOverrides,
) -> SingleUsePresenceNonceCommitError {
    SingleUsePresenceNonceCommitError {
        reason: Box::new(overrides.reason.unwrap_or(
            IpcDeclarationError::PresenceNonceCommitModeRefused {
                mode: SingleUseCommitMode::HolderAssistedGrantEmission,
            },
        )),
        unconsumed: Box::new(
            overrides
                .unconsumed
                .unwrap_or_else(|| build_single_use_presence_nonce(Default::default())),
        ),
    }
}

/// Optional field overrides for [`build_ipc_presence_receipt_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcPresenceReceiptViewOverrides {
    /// Optional replacement presence-required operation identifier.
    pub operation: Option<IpcOperationIdentifier>,
    /// Optional replacement `32`-byte correlation identifier.
    pub correlation_id: Option<[u8; CORRELATION_ID_BYTE_LENGTH]>,
    /// Optional replacement caller [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement confirmation surface.
    pub confirmation_surface: Option<IpcPresenceConfirmationSurface>,
    /// Optional replacement `64`-byte nonce digest.
    pub nonce_digest: Option<KeyedDigest>,
    /// Optional replacement Unix confirmation timestamp in milliseconds.
    pub confirmed_at_unix_millis: Option<u64>,
    /// Optional replacement consent-trace recorded flag.
    pub consent_trace_recorded: Option<bool>,
}

/// Builds a valid [`IpcPresenceReceiptView`].
#[must_use]
pub fn build_ipc_presence_receipt_view(
    overrides: IpcPresenceReceiptViewOverrides,
) -> IpcPresenceReceiptView {
    IpcPresenceReceiptView {
        operation: overrides
            .operation
            .unwrap_or(IpcOperationIdentifier::IdentityCreate),
        correlation_id: overrides
            .correlation_id
            .unwrap_or([DEFAULT_CORRELATION_ID_BYTE; CORRELATION_ID_BYTE_LENGTH]),
        principal: overrides
            .principal
            .unwrap_or_else(|| build_principal_for_form(PrincipalIdFormDescriptor::EvmBytes20)),
        confirmation_surface: overrides
            .confirmation_surface
            .unwrap_or(IpcPresenceConfirmationSurface::DaemonDesktopDialog),
        nonce_digest: overrides.nonce_digest.unwrap_or(KeyedDigest {
            bytes: [DEFAULT_NONCE_DIGEST_BYTE; KEYED_DIGEST_BYTE_LENGTH],
        }),
        confirmed_at_unix_millis: overrides
            .confirmed_at_unix_millis
            .unwrap_or(DEFAULT_CONFIRMED_AT_UNIX_MILLIS),
        consent_trace_recorded: overrides.consent_trace_recorded.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_ipc_presence_receipt_constructor_params`] and [`build_ipc_presence_receipt_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcPresenceReceiptConstructorParamsOverrides {
    /// Optional replacement presence-receipt form descriptor.
    pub form_descriptor: Option<IpcPresenceReceiptFormDescriptor>,
    /// Optional replacement presence-receipt view.
    pub view: Option<IpcPresenceReceiptView>,
}

/// Builds valid [`IpcPresenceReceiptConstructorParams`].
#[must_use]
pub fn build_ipc_presence_receipt_constructor_params(
    overrides: IpcPresenceReceiptConstructorParamsOverrides,
) -> IpcPresenceReceiptConstructorParams {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or_else(default_presence_receipt_form);
    let IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form,
        confirmation_surface,
    } = form_descriptor;
    let view = overrides.view.unwrap_or_else(|| {
        build_ipc_presence_receipt_view(IpcPresenceReceiptViewOverrides {
            principal: Some(build_principal_for_form(principal_form)),
            confirmation_surface: Some(confirmation_surface),
            ..Default::default()
        })
    });
    IpcPresenceReceiptConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`IpcPresenceReceiptProduct`] via [`IpcPresenceReceiptProduct::try_new`].
#[must_use]
pub fn build_ipc_presence_receipt_product(
    overrides: IpcPresenceReceiptConstructorParamsOverrides,
) -> IpcPresenceReceiptProduct {
    IpcPresenceReceiptProduct::try_new(build_ipc_presence_receipt_constructor_params(overrides))
        .expect("built IpcPresenceReceiptConstructorParams satisfy presence receipt invariants")
}

/// Optional field overrides for [`build_ipc_presence_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpcPresenceReceiptParamsOverrides {
    /// Optional replacement accepted presence-receipt form descriptor.
    pub accepted_form: Option<IpcPresenceReceiptFormDescriptor>,
}

/// Builds valid [`IpcPresenceReceiptParams`].
#[must_use]
pub fn build_ipc_presence_receipt_params(
    overrides: IpcPresenceReceiptParamsOverrides,
) -> IpcPresenceReceiptParams {
    IpcPresenceReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(default_presence_receipt_form),
    }
}

/// Optional field overrides for [`build_raw_ipc_presence_receipt_decode_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RawIpcPresenceReceiptDecodeParamsOverrides {
    /// Optional replacement accepted presence-receipt form descriptor.
    pub accepted_form: Option<IpcPresenceReceiptFormDescriptor>,
}

/// Builds [`RawIpcPresenceReceiptDecodeParams`] over a caller-handed byte slice.
#[must_use]
pub fn build_raw_ipc_presence_receipt_decode_params<'a>(
    raw_bytes: &'a [u8],
    overrides: RawIpcPresenceReceiptDecodeParamsOverrides,
) -> RawIpcPresenceReceiptDecodeParams<'a> {
    RawIpcPresenceReceiptDecodeParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(default_presence_receipt_form),
        raw_bytes,
    }
}
